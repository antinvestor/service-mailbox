// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pitabwire/frame/v3"
	fconfig "github.com/pitabwire/frame/v3/config"
	"github.com/pitabwire/frame/v3/datastore"
	framePool "github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/antinvestor/service-mailbox/apps/default/config"
	"github.com/antinvestor/service-mailbox/apps/default/service/business"
	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/providers"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

const testEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type EngineSuite struct {
	suite.Suite
	ctx   context.Context
	stop  func()
	store *repository.Store
	pool  framePool.Pool
	clock time.Time
}

func TestEngineSuite(t *testing.T) {
	suite.Run(t, new(EngineSuite))
}

func (s *EngineSuite) SetupSuite() {
	dsn := s.postgresDSN()
	cfg, err := fconfig.FromEnv[config.MailboxConfig]()
	if err != nil {
		cfg = config.MailboxConfig{}
	}
	cfg.ServerPort = ""
	cfg.DatabasePrimaryURL = []string{dsn}
	cfg.DatabaseReplicaURL = []string{}
	cfg.AuthorizationMode = fconfig.AuthorizationModeDisabled

	ctx, svc := frame.NewServiceWithContext(context.Background(),
		frame.WithName("mailbox-test"), frame.WithConfig(&cfg),
		frame.WithSystemPrincipalAllowGlobal(business.SystemPrincipalService),
		frame.WithDatastore())
	s.ctx = ctx
	s.stop = func() { svc.Stop(ctx) }
	mgr := svc.DatastoreManager()
	pool := mgr.GetPool(ctx, datastore.DefaultPoolName)
	require.NotNil(s.T(), pool)
	require.NoError(s.T(), mgr.Migrate(ctx, pool, "../../migrations/0001", models.All()...))
	s.store = repository.NewStore(pool)
	s.pool = pool
}

func (s *EngineSuite) postgresDSN() string {
	admin := os.Getenv("TEST_DATABASE_URL")
	if admin == "" {
		admin = "postgres://mailbox:mailbox@127.0.0.1:5432/mailbox_test?sslmode=disable"
	}
	if pingPostgres(admin) {
		return s.childDatabase(admin)
	}
	ctx := context.Background()
	ctr, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("mailbox"),
		postgres.WithUsername("mailbox"),
		postgres.WithPassword("mailbox"),
		postgres.BasicWaitStrategies(),
	)
	require.NoError(s.T(), err)
	s.T().Cleanup(func() { _ = ctr.Terminate(context.Background()) })
	dsn, err := ctr.ConnectionString(ctx, "sslmode=disable")
	require.NoError(s.T(), err)
	return dsn
}

func (s *EngineSuite) childDatabase(admin string) string {
	name := "m" + strings.ToLower(util.RandomAlphaNumericString(10))
	db, err := sql.Open("pgx", admin)
	require.NoError(s.T(), err)
	_, err = db.Exec("CREATE DATABASE " + name)
	require.NoError(s.T(), err)
	s.T().Cleanup(func() {
		_, _ = db.Exec("DROP DATABASE " + name + " WITH (FORCE)")
		_ = db.Close()
	})
	parsed, err := url.Parse(admin)
	require.NoError(s.T(), err)
	parsed.Path = "/" + name
	return parsed.String()
}

func pingPostgres(dsn string) bool {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return false
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return db.PingContext(ctx) == nil
}

func (s *EngineSuite) SetupTest() {
	s.clock = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	require.NoError(s.T(), s.pool.DB(business.SystemScope(context.Background(), "test truncate"), false).
		Exec("TRUNCATE TABLE mailbox_events, mailbox_messages, mailbox_oauth_states, mailbox_consumer_grants, mailbox_connections RESTART IDENTITY CASCADE").Error)
}

func (s *EngineSuite) TearDownSuite() {
	if s.stop != nil {
		s.stop()
	}
}

// fakeProvider is a controllable read-only provider for engine tests.
type fakeProvider struct {
	name        string
	address     string
	refresh     int
	lastToken   string
	listErr     error
	messages    []providers.Message
	bodies      map[string]string
	fetchCount  int
	scopes      []string
	draftCalls  int
	updateCalls int
	deleteCalls int
	draftErr    error
	lastDraft   providers.DraftInput
	lastDraftID string
	lastCaps    providers.Capability
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Capabilities() providers.Capability {
	return providers.CapabilityRead | providers.CapabilityDraft
}
func (f *fakeProvider) ScopesFor(caps providers.Capability) []string {
	if caps&providers.CapabilityDraft != 0 {
		return []string{providers.ScopeGmailRead, providers.ScopeGmailDraft}
	}
	return []string{providers.ScopeGmailRead}
}
func (f *fakeProvider) GrantSupports(granted []string, caps providers.Capability) bool {
	if caps&providers.CapabilityDraft != 0 {
		return providers.HasScope(granted, providers.ScopeGmailDraft)
	}
	return providers.HasScope(granted, providers.ScopeGmailRead)
}
func (f *fakeProvider) AuthURL(state, challenge, _ string, caps providers.Capability) string {
	f.lastCaps = caps
	return "https://provider.test/authorize?state=" + url.QueryEscape(state) + "&code_challenge=" + url.QueryEscape(challenge)
}
func (f *fakeProvider) Exchange(_ context.Context, code, _ string) (providers.Tokens, error) {
	scopes := f.scopes
	if len(scopes) == 0 {
		scopes = []string{providers.ScopeGmailRead}
	}
	return providers.Tokens{
		AccessToken:  "access-" + code,
		RefreshToken: "refresh-" + code,
		ExpiresAt:    time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC),
		Scopes:       scopes,
	}, nil
}
func (f *fakeProvider) Refresh(_ context.Context, refreshToken string) (providers.Tokens, error) {
	f.refresh++
	if refreshToken == "refresh-broken" {
		return providers.Tokens{}, errors.New("refresh denied")
	}
	scopes := f.scopes
	if len(scopes) == 0 {
		scopes = []string{providers.ScopeGmailRead}
	}
	return providers.Tokens{
		AccessToken:  "refreshed-access",
		RefreshToken: refreshToken,
		ExpiresAt:    time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		Scopes:       scopes,
	}, nil
}
func (f *fakeProvider) Profile(context.Context, string) (string, error) {
	return f.address, nil
}
func (f *fakeProvider) ListMessages(_ context.Context, accessToken, _ string, _ time.Time, _ int) (providers.ListResult, error) {
	f.lastToken = accessToken
	if f.listErr != nil {
		return providers.ListResult{}, f.listErr
	}
	return providers.ListResult{Messages: f.messages}, nil
}
func (f *fakeProvider) FetchBody(_ context.Context, _, providerMessageID string) (string, error) {
	f.fetchCount++
	if body, ok := f.bodies[providerMessageID]; ok {
		return body, nil
	}
	return "body for " + providerMessageID, nil
}
func (f *fakeProvider) CreateDraft(_ context.Context, _, _ string, in providers.DraftInput) (providers.DraftResult, error) {
	f.draftCalls++
	f.lastDraft = in
	if f.draftErr != nil {
		return providers.DraftResult{}, f.draftErr
	}
	return providers.DraftResult{ProviderDraftID: "pdraft-1", ProviderMessageID: "pmsg-1", ThreadID: func() string {
		if in.InReplyTo != nil {
			return in.InReplyTo.ThreadID
		}
		return ""
	}()}, nil
}
func (f *fakeProvider) UpdateDraft(_ context.Context, _, _, providerDraftID string, in providers.DraftInput) (providers.DraftResult, error) {
	f.updateCalls++
	f.lastDraft = in
	f.lastDraftID = providerDraftID
	if f.draftErr != nil {
		return providers.DraftResult{}, f.draftErr
	}
	return providers.DraftResult{ProviderDraftID: providerDraftID, ProviderMessageID: "pmsg-1", ThreadID: ""}, nil
}
func (f *fakeProvider) DeleteDraft(_ context.Context, _, providerDraftID string) error {
	f.deleteCalls++
	f.lastDraftID = providerDraftID
	return f.draftErr
}

type emittedEvent struct {
	Topic   string
	Payload business.EventEnvelope
}

type fakeEmitter struct {
	mu     sync.Mutex
	events []emittedEvent
	fail   bool
}

func (f *fakeEmitter) Emit(_ context.Context, topic string, payload any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("queue down")
	}
	env, ok := payload.(business.EventEnvelope)
	if !ok {
		return fmt.Errorf("unexpected payload %T", payload)
	}
	f.events = append(f.events, emittedEvent{Topic: topic, Payload: env})
	return nil
}

func (f *fakeEmitter) topics() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.events))
	for _, ev := range f.events {
		out = append(out, ev.Topic)
	}
	return out
}

func (f *fakeEmitter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.events)
}

func (f *fakeEmitter) snapshot() []emittedEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]emittedEvent, len(f.events))
	copy(out, f.events)
	return out
}

// memoryCredentialStore is the test double for the Settings Service secret
// store. Production uses business.SettingsCredentialStore.
type memoryCredentialStore struct {
	mu     sync.Mutex
	values map[string]string
}

func newMemoryCredentialStore() *memoryCredentialStore {
	return &memoryCredentialStore{values: map[string]string{}}
}

func memoryCredentialKey(conn *models.Connection) string {
	return conn.TenantID + "/" + conn.PartitionID + "/" + conn.ID
}

func (m *memoryCredentialStore) Put(_ context.Context, conn *models.Connection, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[memoryCredentialKey(conn)] = value
	return nil
}

func (m *memoryCredentialStore) Get(_ context.Context, conn *models.Connection) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.values[memoryCredentialKey(conn)]
	if !ok {
		return "", business.ErrCredentialNotFound
	}
	return value, nil
}

func (m *memoryCredentialStore) Delete(_ context.Context, conn *models.Connection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, memoryCredentialKey(conn))
	return nil
}

func (m *memoryCredentialStore) value(conn *models.Connection) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.values[memoryCredentialKey(conn)]
	return value, ok
}

func credentialStoreFor(t *testing.T, engine *business.Engine) *memoryCredentialStore {
	t.Helper()
	store, ok := engine.Credentials.(*memoryCredentialStore)
	require.True(t, ok)
	return store
}

func storedOAuth(t *testing.T, engine *business.Engine, conn *models.Connection) (string, string) {
	t.Helper()
	raw, ok := credentialStoreFor(t, engine).value(conn)
	require.True(t, ok, "oauth credential must be stored")
	var value map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &value))
	access, _ := value["access_token"].(string)
	refresh, _ := value["refresh_token"].(string)
	return access, refresh
}

func storedImapSecret(t *testing.T, engine *business.Engine, conn *models.Connection) providers.ImapSecret {
	t.Helper()
	raw, ok := credentialStoreFor(t, engine).value(conn)
	require.True(t, ok, "imap password must be stored")
	var secret providers.ImapSecret
	require.NoError(t, json.Unmarshal([]byte(raw), &secret))
	return secret
}

func (s *EngineSuite) newEngine(providersMap map[string]providers.Provider, emitter business.Emitter) *business.Engine {
	crypto, err := business.NewCrypto(testEncryptionKey)
	require.NoError(s.T(), err)
	clock := &s.clock
	return &business.Engine{
		Store:       s.store,
		Crypto:      crypto,
		Credentials: newMemoryCredentialStore(),
		Providers:   providersMap,
		Emitter:     emitter,
		Now:         func() time.Time { return *clock },
		Config: business.Config{
			ForwardingDomain:    "mailbox.test",
			BodyCacheTTL:        24 * time.Hour,
			DefaultBackfillDays: 90,
			MaxBackfillDays:     365,
			OAuthStateTTL:       15 * time.Minute,
			SyncInterval:        5 * time.Minute,
			SyncOverlap:         5 * time.Minute,
			SyncMaxMessages:     50,
			SyncBatchLimit:      20,
		},
	}
}

func (s *EngineSuite) actor(profile string) business.Actor {
	return business.Actor{
		ProfileID:   profile,
		Subject:     profile,
		TenantID:    "tenant-1",
		PartitionID: "partition-1",
	}
}

func (s *EngineSuite) serviceActor(subject string) business.Actor {
	return business.Actor{
		Subject:        subject,
		ServiceAccount: true,
		TenantID:       "tenant-1",
		PartitionID:    "partition-1",
	}
}

func (s *EngineSuite) connectGmail(t *testing.T, engine *business.Engine, profile, consumer string) string {
	return s.connectGmailScopes(t, engine, profile, consumer, nil)
}

func (s *EngineSuite) connectGmailScopes(t *testing.T, engine *business.Engine, profile, consumer string, scopes []string) string {
	ctx := context.Background()
	out, err := engine.StartConnection(ctx, s.serviceActor(consumer), business.StartConnectionInput{
		Provider:  models.ProviderGmail,
		ReturnURL: "https://stawicv.test/settings/email",
		Consumer:  consumer,
		Purpose:   "application updates",
		Scopes:    scopes,
		ProfileID: profile,
	})
	require.NoError(t, err)
	require.NotEmpty(t, out.AuthorizationURL)
	redirect, err := engine.CompleteOAuth(ctx, models.ProviderGmail, out.State, "code-"+profile, "")
	require.NoError(t, err)
	parsed, parseErr := url.Parse(redirect)
	require.NoError(t, parseErr)
	require.Equal(t, "connected", parsed.Query().Get("mailbox_status"))
	return parsed.Query().Get("connection_id")
}

func gmailFake() *fakeProvider {
	return &fakeProvider{
		name:    models.ProviderGmail,
		address: "candidate@example.com",
		bodies:  map[string]string{},
	}
}

func (s *EngineSuite) TestOAuthConnectionGrantAndAccess() {
	ctx := context.Background()
	prov := gmailFake()
	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderGmail: prov}, emitter)

	out, err := engine.StartConnection(ctx, s.serviceActor("svc-cv"), business.StartConnectionInput{
		Provider:           models.ProviderGmail,
		ReturnURL:          "https://stawicv.test/settings/email",
		Consumer:           "stawi-cv",
		Purpose:            "application updates",
		Scopes:             []string{business.ScopeMessagesRead, business.ScopeEventsConsume},
		BackfillWindowDays: 30,
		LoginHint:          "candidate@example.com",
		ProfileID:          "user-1",
	})
	require.NoError(s.T(), err)
	require.Contains(s.T(), out.AuthorizationURL, "state="+url.QueryEscape(out.State))
	require.Contains(s.T(), out.AuthorizationURL, "code_challenge=")
	require.NotEmpty(s.T(), out.State)
	require.False(s.T(), out.ExpiresAt.IsZero())

	redirect, err := engine.CompleteOAuth(ctx, models.ProviderGmail, out.State, "code-1", "")
	require.NoError(s.T(), err)
	parsed, err := url.Parse(redirect)
	require.NoError(s.T(), err)
	require.Equal(s.T(), "connected", parsed.Query().Get("mailbox_status"))
	require.Equal(s.T(), "stawi-cv", parsed.Query().Get("mailbox_consumer"))
	connID := parsed.Query().Get("connection_id")
	grantID := parsed.Query().Get("grant_id")
	require.NotEmpty(s.T(), connID)
	require.NotEmpty(s.T(), grantID)
	require.NotContains(s.T(), redirect, "access-code-1")
	require.NotContains(s.T(), redirect, "refresh-code-1")

	// The OAuth state is single-use.
	_, replayErr := engine.CompleteOAuth(ctx, models.ProviderGmail, out.State, "code-1", "")
	require.ErrorIs(s.T(), replayErr, business.ErrInvalid)

	conn, err := engine.GetConnection(ctx, s.actor("user-1"), connID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusActive, conn.Status)
	require.NotNil(s.T(), conn.VerifiedAt)
	require.Equal(s.T(), connID, conn.ID)
	require.Equal(s.T(), "candidate@example.com", conn.Address)
	access, refresh := storedOAuth(s.T(), engine, conn)
	require.Equal(s.T(), "access-code-1", access)
	require.Equal(s.T(), "refresh-code-1", refresh)

	// Grant is owner-bound and records purpose/scopes.
	grants, err := engine.ListGrants(ctx, s.actor("user-1"), "user-1", connID)
	require.NoError(s.T(), err)
	require.Len(s.T(), grants, 1)
	require.Equal(s.T(), "stawi-cv", grants[0].Consumer)
	require.Equal(s.T(), "application updates", grants[0].Purpose)
	require.Equal(s.T(), models.GrantActive, grants[0].Status)
	require.Equal(s.T(), "svc-cv", grants[0].OwnerSubject)

	// Other consumers and other users cannot use the connection.
	otherConns, err := engine.ListConnections(ctx, s.serviceActor("svc-other"), "user-1", false)
	require.NoError(s.T(), err)
	require.Empty(s.T(), otherConns)
	_, err = engine.GetConnection(ctx, s.serviceActor("svc-other"), connID)
	require.ErrorIs(s.T(), err, business.ErrForbidden)
	_, err = engine.GetConnection(ctx, s.actor("user-2"), connID)
	require.ErrorIs(s.T(), err, business.ErrForbidden)
	ownerConns, err := engine.ListConnections(ctx, s.actor("user-1"), "", false)
	require.NoError(s.T(), err)
	require.Len(s.T(), ownerConns, 1)

	// Without the connections.read scope the consumer can still consume, but
	// not manage/list the connection through the grant.
	_, err = engine.GetConnection(ctx, s.serviceActor("svc-cv"), connID)
	require.ErrorIs(s.T(), err, business.ErrForbidden)

	// Connected event was emitted exactly once.
	emitted := emitter.snapshot()
	require.Len(s.T(), emitted, 1)
	require.Equal(s.T(), "mailbox.v1.connection.connected", emitted[0].Topic)
	require.Equal(s.T(), connID, emitted[0].Payload.ConnectionID)
}

func (s *EngineSuite) TestSyncMessagesEventsAndConsumerIsolation() {
	ctx := context.Background()
	prov := gmailFake()
	receivedAt := s.clock.Add(-time.Hour)
	prov.messages = []providers.Message{
		{
			ProviderMessageID: "m1",
			ThreadID:          "t1",
			Direction:         providers.DirectionInbound,
			FromAddress:       "recruiter@employer.test",
			ToAddresses:       []string{"candidate@example.com"},
			Subject:           "Interview invite",
			Snippet:           "old snippet",
			Labels:            []string{"INBOX"},
			ReceivedAt:        receivedAt,
		},
		{
			ProviderMessageID: "m2",
			ThreadID:          "t2",
			Direction:         providers.DirectionOutbound,
			FromAddress:       "candidate@example.com",
			ToAddresses:       []string{"recruiter@employer.test"},
			Subject:           "Re: Interview invite",
			Snippet:           "Thanks, I confirm",
			Labels:            []string{"SENT"},
			ReceivedAt:        receivedAt.Add(10 * time.Minute),
		},
	}
	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderGmail: prov}, emitter)
	connID := s.connectGmail(s.T(), engine, "user-2", "svc-cv")
	initialEvents := emitter.count()

	summary, err := engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), int32(1), summary.Connections)
	require.Equal(s.T(), int32(2), summary.MessagesAdded)
	require.Equal(s.T(), int32(0), summary.MessagesUpdated)
	require.Empty(s.T(), summary.Errors)
	require.Equal(s.T(), "access-code-user-2", prov.lastToken)
	require.Equal(s.T(), initialEvents+2, emitter.count())
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.message.received")

	// Both the user and the granted consumer can read the stream; another
	// consumer sees nothing.
	ownerPage, err := engine.ListEvents(ctx, s.actor("user-2"), "user-2", "", 0, 100)
	require.NoError(s.T(), err)
	require.Len(s.T(), ownerPage.Events, 3)
	for i := 1; i < len(ownerPage.Events); i++ {
		require.Greater(s.T(), ownerPage.Events[i].Sequence, ownerPage.Events[i-1].Sequence)
	}
	consumerPage, err := engine.ListEvents(ctx, s.serviceActor("svc-cv"), "user-2", "", 0, 100)
	require.NoError(s.T(), err)
	require.Len(s.T(), consumerPage.Events, 3)
	require.Equal(s.T(), ownerPage.NextSequence, consumerPage.NextSequence)
	otherPage, err := engine.ListEvents(ctx, s.serviceActor("svc-other"), "user-2", "", 0, 100)
	require.NoError(s.T(), err)
	require.Empty(s.T(), otherPage.Events)
	_, err = engine.ListEvents(ctx, s.serviceActor("svc-other"), "user-2", connID, 0, 100)
	require.ErrorIs(s.T(), err, business.ErrForbidden)

	// Pagination by sequence.
	firstPage, err := engine.ListEvents(ctx, s.serviceActor("svc-cv"), "user-2", "", 0, 1)
	require.NoError(s.T(), err)
	require.Len(s.T(), firstPage.Events, 1)
	secondPage, err := engine.ListEvents(ctx, s.serviceActor("svc-cv"), "user-2", "", firstPage.NextSequence, 10)
	require.NoError(s.T(), err)
	require.GreaterOrEqual(s.T(), len(secondPage.Events), 1)

	messagePage, err := engine.ListMessages(ctx, s.serviceActor("svc-cv"), "user-2", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), messagePage.Messages, 2)
	require.Equal(s.T(), "m2", messagePage.Messages[0].ProviderMessageID)
	otherMessages, err := engine.ListMessages(ctx, s.serviceActor("svc-other"), "user-2", []string{connID}, 10, "")
	require.NoError(s.T(), err)
	require.Empty(s.T(), otherMessages.Messages)

	// Body is fetched only on explicit request and cached encrypted.
	msg, body, err := engine.GetMessage(ctx, s.serviceActor("svc-cv"), messagePage.Messages[1].ID, true)
	require.NoError(s.T(), err)
	require.Equal(s.T(), "m1", msg.ProviderMessageID)
	require.Equal(s.T(), "body for m1", body)
	require.Equal(s.T(), 1, prov.fetchCount)
	stored, err := engine.Store.Message(business.SystemScope(ctx, "test read"), msg.ID)
	require.NoError(s.T(), err)
	require.NotEmpty(s.T(), stored.BodyCipher)
	require.NotContains(s.T(), stored.BodyCipher, body)
	decrypted, err := engine.Crypto.Decrypt(stored.BodyCipher)
	require.NoError(s.T(), err)
	require.Equal(s.T(), body, decrypted)
	_, bodyAgain, err := engine.GetMessage(ctx, s.serviceActor("svc-cv"), msg.ID, true)
	require.NoError(s.T(), err)
	require.Equal(s.T(), body, bodyAgain)
	require.Equal(s.T(), 1, prov.fetchCount, "body cache avoids provider call")
	_, _, err = engine.GetMessage(ctx, s.serviceActor("svc-other"), msg.ID, true)
	require.ErrorIs(s.T(), err, business.ErrForbidden)

	// Replaying the same sync adds no messages and no duplicate events.
	beforeCount := emitter.count()
	summary, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), int32(0), summary.MessagesAdded)
	require.Equal(s.T(), int32(0), summary.MessagesUpdated)
	require.Equal(s.T(), beforeCount, emitter.count())

	// Provider metadata changes emit one message.updated event.
	prov.messages[0].Snippet = "new snippet"
	prov.messages[0].Labels = []string{"INBOX", "IMPORTANT"}
	summary, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), int32(0), summary.MessagesAdded)
	require.Equal(s.T(), int32(1), summary.MessagesUpdated)
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.message.updated")
	updatedCount := emitter.count()
	_, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), updatedCount, emitter.count())

	// Moving a message to trash marks it deleted and emits message.deleted.
	prov.messages[0].Deleted = true
	summary, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), int32(1), summary.MessagesUpdated)
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.message.deleted")
	deletedAtCount := emitter.count()
	_, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), deletedAtCount, emitter.count())
	messagePage, err = engine.ListMessages(ctx, s.serviceActor("svc-cv"), "user-2", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), messagePage.Messages, 1)
	require.Equal(s.T(), "m2", messagePage.Messages[0].ProviderMessageID)

	// Revoking the grant removes consumer access while keeping owner access.
	grants, err := engine.ListGrants(ctx, s.actor("user-2"), "user-2", "")
	require.NoError(s.T(), err)
	require.Len(s.T(), grants, 1)
	revoked, err := engine.RevokeGrant(ctx, s.actor("user-2"), grants[0].ID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.GrantRevoked, revoked.Status)
	revokedPage, err := engine.ListEvents(ctx, s.serviceActor("svc-cv"), "user-2", "", 0, 100)
	require.NoError(s.T(), err)
	require.Empty(s.T(), revokedPage.Events)
	_, _, err = engine.GetMessage(ctx, s.serviceActor("svc-cv"), messagePage.Messages[0].ID, false)
	require.ErrorIs(s.T(), err, business.ErrForbidden)
	_, _, err = engine.GetMessage(ctx, s.actor("user-2"), messagePage.Messages[0].ID, false)
	require.NoError(s.T(), err)
}

func (s *EngineSuite) TestConnectionLifecyclePauseResumeDisconnect() {
	ctx := context.Background()
	prov := gmailFake()
	prov.messages = []providers.Message{{
		ProviderMessageID: "m1", ThreadID: "t1", Direction: providers.DirectionInbound,
		FromAddress: "recruiter@employer.test", ToAddresses: []string{"candidate@example.com"},
		Subject: "Offer", Snippet: "We would like to offer", ReceivedAt: s.clock.Add(-time.Hour),
	}}
	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderGmail: prov}, emitter)
	connID := s.connectGmail(s.T(), engine, "user-3", "svc-cv")
	_, err := engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	page, err := engine.ListMessages(ctx, s.actor("user-3"), "", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), page.Messages, 1)
	_, _, err = engine.GetMessage(ctx, s.actor("user-3"), page.Messages[0].ID, true)
	require.NoError(s.T(), err)

	paused, err := engine.PauseConnection(ctx, s.serviceActor("svc-cv"), connID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusPaused, paused.Status)
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.connection.paused")
	summary, err := engine.RunSync(ctx, connID, 0)
	require.ErrorIs(s.T(), err, business.ErrConflict)
	require.Nil(s.T(), summary)

	resumed, err := engine.ResumeConnection(ctx, s.serviceActor("svc-cv"), connID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusActive, resumed.Status)
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.connection.resumed")

	disconnected, err := engine.DisconnectConnection(ctx, s.serviceActor("svc-cv"), connID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusRevoked, disconnected.Status)
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.connection.disconnected")
	stored, err := engine.Store.Connection(business.SystemScope(ctx, "test read"), connID)
	require.NoError(s.T(), err)
	_, stillStored := credentialStoreFor(s.T(), engine).value(stored)
	require.False(s.T(), stillStored, "disconnect erases credentials from the secret store")
	grants, err := engine.ListGrants(ctx, s.actor("user-3"), "user-3", "")
	require.NoError(s.T(), err)
	require.Len(s.T(), grants, 1, "grant history stays visible as revoked")
	require.Equal(s.T(), models.GrantRevoked, grants[0].Status)
	msg, err := engine.Store.Message(business.SystemScope(ctx, "test read"), page.Messages[0].ID)
	require.NoError(s.T(), err)
	require.Empty(s.T(), msg.BodyCipher)
	serviceConns, err := engine.ListConnections(ctx, s.serviceActor("svc-cv"), "user-3", true)
	require.NoError(s.T(), err)
	require.Empty(s.T(), serviceConns)
	ownerConns, err := engine.ListConnections(ctx, s.actor("user-3"), "", true)
	require.NoError(s.T(), err)
	require.Len(s.T(), ownerConns, 1)
	require.Equal(s.T(), models.StatusRevoked, ownerConns[0].Status)
}

func (s *EngineSuite) TestForwardingAliasIngestExportDelete() {
	ctx := context.Background()
	emitter := &fakeEmitter{}
	engine := s.newEngine(nil, emitter)
	out, err := engine.StartConnection(ctx, s.serviceActor("svc-cv"), business.StartConnectionInput{
		Provider:  models.ProviderForwarding,
		Consumer:  "stawi-cv",
		Purpose:   "application updates",
		ProfileID: "user-4",
	})
	require.NoError(s.T(), err)
	require.Empty(s.T(), out.AuthorizationURL)
	require.Contains(s.T(), out.ForwardingAddress, "@mailbox.test")
	require.NotEmpty(s.T(), out.ConnectionID)

	conn, err := engine.GetConnection(ctx, s.serviceActor("svc-cv"), out.ConnectionID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.ProviderForwarding, conn.Provider)
	require.Equal(s.T(), models.StatusActive, conn.Status)
	require.Nil(s.T(), conn.VerifiedAt)

	msg, duplicate, err := engine.IngestForwardingMessage(ctx, business.ForwardingIngestInput{
		ForwardingAddress: out.ForwardingAddress,
		ProviderMessageID: "fwd-1",
		FromAddress:       "Candidate@Example.com",
		Subject:           "Application received",
		BodyText:          "Thank you for applying.\nWe will be in touch.",
	})
	require.NoError(s.T(), err)
	require.False(s.T(), duplicate)
	require.NotNil(s.T(), msg)
	require.Equal(s.T(), "fwd-1", msg.ProviderMessageID)
	require.Equal(s.T(), "candidate@example.com", msg.FromAddress)
	require.Equal(s.T(), "Application received", msg.Subject)
	require.Equal(s.T(), "Thank you for applying. We will be in touch.", msg.Snippet)
	require.NotEmpty(s.T(), msg.BodyCipher)
	require.NotContains(s.T(), msg.BodyCipher, "Thank you for applying")
	decrypted, err := engine.Crypto.Decrypt(msg.BodyCipher)
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Thank you for applying.\nWe will be in touch.", decrypted)

	conn, err = engine.GetConnection(ctx, s.serviceActor("svc-cv"), out.ConnectionID)
	require.NoError(s.T(), err)
	require.NotNil(s.T(), conn.VerifiedAt)
	require.Contains(s.T(), emitter.topics(), "mailbox.v1.message.received")

	// Duplicate forwarding delivery is idempotent.
	eventCount := emitter.count()
	_, duplicate, err = engine.IngestForwardingMessage(ctx, business.ForwardingIngestInput{
		ForwardingAddress: out.ForwardingAddress,
		ProviderMessageID: "fwd-1",
		FromAddress:       "candidate@example.com",
		Subject:           "Application received",
		BodyText:          "Thank you for applying.\nWe will be in touch.",
	})
	require.NoError(s.T(), err)
	require.True(s.T(), duplicate)
	require.Equal(s.T(), eventCount, emitter.count())

	page, err := engine.ListMessages(ctx, s.serviceActor("svc-cv"), "user-4", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), page.Messages, 1)
	_, body, err := engine.GetMessage(ctx, s.serviceActor("svc-cv"), page.Messages[0].ID, true)
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Thank you for applying.\nWe will be in touch.", body)

	// Export includes connection, grant, metadata and events; not body or tokens.
	export, err := engine.ExportProfileData(ctx, s.actor("user-4"), "user-4")
	require.NoError(s.T(), err)
	require.Len(s.T(), export.Connections, 1)
	require.Len(s.T(), export.Grants, 1)
	require.Len(s.T(), export.Messages, 1)
	require.NotEmpty(s.T(), export.Events)
	require.Empty(s.T(), export.Messages[0].BodyCipher)
	_, err = engine.ExportProfileData(ctx, s.actor("user-5"), "user-4")
	require.ErrorIs(s.T(), err, business.ErrForbidden)

	// Erase removes all mailbox rows for the profile.
	counts, err := engine.DeleteProfileData(ctx, s.actor("user-4"), "user-4")
	require.NoError(s.T(), err)
	require.Equal(s.T(), int32(1), counts.Connections)
	require.Equal(s.T(), int32(1), counts.Grants)
	require.Equal(s.T(), int32(1), counts.Messages)
	require.GreaterOrEqual(s.T(), counts.Events, int32(2))
	conns, err := engine.ListConnections(ctx, s.actor("user-4"), "", true)
	require.NoError(s.T(), err)
	require.Empty(s.T(), conns)
	_, _, err = engine.GetMessage(ctx, s.actor("user-4"), page.Messages[0].ID, false)
	require.ErrorIs(s.T(), err, business.ErrNotFound)
}

func (s *EngineSuite) TestRunSyncRefreshAndErrors() {
	ctx := context.Background()
	prov := gmailFake()
	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderGmail: prov}, emitter)
	connID := s.connectGmail(s.T(), engine, "user-6", "svc-cv")

	// Advance past token expiry so sync refreshes before listing.
	s.clock = time.Date(2026, 12, 30, 11, 30, 0, 0, time.UTC)
	summary, err := engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Empty(s.T(), summary.Errors)
	require.Equal(s.T(), 1, prov.refresh)
	require.Equal(s.T(), "refreshed-access", prov.lastToken)
	conn, err := engine.GetConnection(ctx, s.serviceActor("svc-cv"), connID)
	require.NoError(s.T(), err)
	access, refresh := storedOAuth(s.T(), engine, conn)
	require.Equal(s.T(), "refreshed-access", access)
	require.Equal(s.T(), "refresh-code-user-6", refresh)

	// A provider auth rejection marks the connection errored and is reported.
	prov.listErr = &providers.StatusError{StatusCode: 401}
	s.clock = s.clock.Add(10 * time.Minute)
	summary, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Len(s.T(), summary.Errors, 1)
	conn, err = engine.GetConnection(ctx, s.actor("user-6"), connID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusError, conn.Status)
	require.Equal(s.T(), "provider_auth_rejected", conn.LastErrorCode)
	_, err = engine.RunSync(ctx, connID, 0)
	require.ErrorIs(s.T(), err, business.ErrConflict)

	// Resume clears the error and allows sync again.
	prov.listErr = nil
	resumed, err := engine.ResumeConnection(ctx, s.actor("user-6"), connID)
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusActive, resumed.Status)
	require.Empty(s.T(), resumed.LastErrorCode)
	s.clock = s.clock.Add(10 * time.Minute)
	summary, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	require.Empty(s.T(), summary.Errors)
}

// Keep the suite wiring check simple: this test is never run because the
// suite is registered above; it exists only to catch accidental duplicate
// Test functions if the file is edited later.

type engineTestLiteral struct{ *bytes.Reader }

func (l engineTestLiteral) Size() int64 { return int64(l.Len()) }

func startEngineIMAPServer(t *testing.T, username, password string) (string, int, *imapmemserver.User, *imapmemserver.Server) {
	t.Helper()
	memServer := imapmemserver.New()
	user := imapmemserver.NewUser(username, password)
	require.NoError(t, user.Create("INBOX", nil))
	require.NoError(t, user.Create("Drafts", nil))
	memServer.AddUser(user)
	srv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memServer.NewSession(), nil, nil
		},
		InsecureAuth: true,
		Caps: imap.CapSet{
			imap.CapIMAP4rev1: {},
			imap.CapIMAP4rev2: {},
			imap.CapUIDPlus:   {},
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, user, memServer
}

func (s *EngineSuite) TestIMAPConnectionCredentialLifecycle() {
	ctx := context.Background()
	host, port, user, memServer := startEngineIMAPServer(s.T(), "candidate@example.com", "app-password")
	seed := "From: Recruiter <Recruiter@Employer.Test>\r\n" +
		"To: candidate@example.com\r\n" +
		"Subject: Interview invite\r\n" +
		"Message-ID: <orig-imap@employer.test>\r\n" +
		"Date: Wed, 30 Dec 2026 09:00:00 +0000\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" +
		"Hello from IMAP"
	_, err := user.Append("INBOX", engineTestLiteral{bytes.NewReader([]byte(seed))}, &imap.AppendOptions{
		Time: s.clock.Add(-time.Hour),
	})
	require.NoError(s.T(), err)

	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderImap: providers.NewIMAP()}, emitter)
	engine.Config.AllowedImapHosts = []string{"127.0.0.1"}

	_, _, err = engine.ConnectImap(ctx, s.serviceActor("svc-cv"), business.ConnectImapInput{
		ProfileID: "user-imap", Consumer: "stawi-cv", Purpose: "application updates",
		IMAPHost: "blocked.example.com", Username: "candidate@example.com",
		Password: "app-password", EmailAddress: "candidate@example.com",
	})
	require.ErrorIs(s.T(), err, business.ErrInvalid)

	conn, grant, err := engine.ConnectImap(ctx, s.serviceActor("svc-cv"), business.ConnectImapInput{
		ProfileID: "user-imap", Consumer: "stawi-cv", Purpose: "application updates",
		Scopes:   []string{business.ScopeConnectionsRead, business.ScopeMessagesRead, business.ScopeEventsConsume, business.ScopeDraftsWrite},
		IMAPHost: host, IMAPPort: port, IMAPTLSMode: "none",
		Username: "candidate@example.com", Password: "app-password", EmailAddress: "candidate@example.com",
		BackfillWindowDays: 30,
	})
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.ProviderImap, conn.Provider)
	require.Equal(s.T(), "candidate@example.com", conn.Address)
	require.Equal(s.T(), models.StatusActive, conn.Status)
	require.Equal(s.T(), models.StatusActive, grant.Status)
	require.Equal(s.T(), "svc-cv", grant.OwnerSubject)
	require.Equal(s.T(), []string{"imap.read", "imap.draft"}, decodeAddresses(conn.ProviderScopes))
	require.NotContains(s.T(), conn.ImapConfig, "app-password")
	require.Contains(s.T(), conn.ImapConfig, host)
	require.Nil(s.T(), conn.TokenExpiresAt)
	require.Equal(s.T(), "app-password", storedImapSecret(s.T(), engine, conn).Password)
	require.Len(s.T(), emitter.snapshot(), 1, "new connection emits connected once")

	// Export never carries credentials.
	export, err := engine.ExportProfileData(ctx, s.actor("user-imap"), "user-imap")
	require.NoError(s.T(), err)
	require.Len(s.T(), export.Connections, 1)
	exportedJSON, err := json.Marshal(export)
	require.NoError(s.T(), err)
	require.NotContains(s.T(), string(exportedJSON), "app-password")

	// Sync and body fetch work through the generic adapter.
	summary, err := engine.RunSync(ctx, conn.ID, 0)
	require.NoError(s.T(), err)
	require.Equal(s.T(), int32(1), summary.MessagesAdded)
	page, err := engine.ListMessages(ctx, s.serviceActor("svc-cv"), "user-imap", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), page.Messages, 1)
	_, body, err := engine.GetMessage(ctx, s.serviceActor("svc-cv"), page.Messages[0].ID, true)
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Hello from IMAP", strings.TrimSpace(body))

	// Draft creation uses IMAP Drafts and reply headers, never sends.
	draft, _, err := engine.CreateDraft(ctx, s.serviceActor("svc-cv"), business.CreateDraftInput{
		ConnectionID: conn.ID, InReplyToMessageID: page.Messages[0].ID,
		BodyText: "Thanks, Tuesday works.", IdempotencyKey: "imap-reply-1",
	})
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Re: Interview invite", draft.Draft.Subject)
	require.True(s.T(), strings.HasPrefix(draft.Draft.ProviderDraftID, "<"))
	require.Equal(s.T(), "orig-imap@employer.test", draft.Draft.ThreadID)

	// Bad rotation is rejected without replacing credentials.
	_, err = engine.UpdateImapCredentials(ctx, s.actor("user-imap"), business.UpdateImapCredentialsInput{
		ConnectionID: conn.ID, Password: "wrong-password",
	})
	require.ErrorIs(s.T(), err, business.ErrProvider)
	require.Equal(s.T(), "app-password", storedImapSecret(s.T(), engine, conn).Password)

	// Rotating the app password re-encrypts and verifies against the server.
	rotatedServerUser := imapmemserver.NewUser("candidate@example.com", "rotated-password")
	require.NoError(s.T(), rotatedServerUser.Create("INBOX", nil))
	require.NoError(s.T(), rotatedServerUser.Create("Drafts", nil))
	memServer.AddUser(rotatedServerUser)
	rotated, err := engine.UpdateImapCredentials(ctx, s.actor("user-imap"), business.UpdateImapCredentialsInput{
		ConnectionID: conn.ID, Password: "rotated-password",
	})
	require.NoError(s.T(), err)
	require.Equal(s.T(), models.StatusActive, rotated.Status)
	require.NotContains(s.T(), rotated.ImapConfig, "rotated-password")
	require.Equal(s.T(), "rotated-password", storedImapSecret(s.T(), engine, rotated).Password)

	// Other users cannot rotate these credentials.
	_, err = engine.UpdateImapCredentials(ctx, s.actor("other-user"), business.UpdateImapCredentialsInput{
		ConnectionID: conn.ID, Password: "app-password",
	})
	require.ErrorIs(s.T(), err, business.ErrForbidden)

	// Reconnecting the same address in read-only mode reuses the connection and
	// narrows the provider scopes back to read-only; no duplicate row is made.
	reconnected, _, err := engine.ConnectImap(ctx, s.serviceActor("svc-cv"), business.ConnectImapInput{
		ProfileID: "user-imap", Consumer: "stawi-cv", Purpose: "application updates",
		Scopes:   []string{business.ScopeConnectionsRead, business.ScopeMessagesRead, business.ScopeEventsConsume},
		IMAPHost: host, IMAPPort: port, IMAPTLSMode: "none",
		Username: "candidate@example.com", Password: "rotated-password", EmailAddress: "candidate@example.com",
	})
	require.NoError(s.T(), err)
	require.Equal(s.T(), conn.ID, reconnected.ID)
	require.Equal(s.T(), []string{"imap.read"}, decodeAddresses(reconnected.ProviderScopes))
	allConns, err := engine.ListConnections(ctx, s.actor("user-imap"), "", true)
	require.NoError(s.T(), err)
	require.Len(s.T(), allConns, 1)

	// Disconnect clears the encrypted credential blob.
	_, err = engine.DisconnectConnection(ctx, s.actor("user-imap"), conn.ID)
	require.NoError(s.T(), err)
	disconnected, err := engine.Store.Connection(business.SystemScope(ctx, "test read"), conn.ID)
	require.NoError(s.T(), err)
	require.Nil(s.T(), engine.ImapSettings(disconnected))
	_, stillStored := credentialStoreFor(s.T(), engine).value(disconnected)
	require.False(s.T(), stillStored, "disconnect erases the IMAP password setting")
}

func (s *EngineSuite) TestSuiteIsWired() {
	require.NotNil(s.T(), s.store)
}

func (s *EngineSuite) TestDraftCreateReplyUpdateDeleteAndIsolation() {
	ctx := context.Background()
	prov := gmailFake()
	prov.scopes = []string{providers.ScopeGmailRead, providers.ScopeGmailDraft}
	prov.messages = []providers.Message{{
		ProviderMessageID: "m1", ThreadID: "t1", Direction: providers.DirectionInbound,
		FromAddress: "recruiter@employer.test", ToAddresses: []string{"candidate@example.com"},
		CcAddresses: []string{"manager@employer.test"},
		Subject:     "Interview invite", Snippet: "Can you meet", ReceivedAt: s.clock.Add(-time.Hour),
	}}
	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderGmail: prov}, emitter)
	connID := s.connectGmailScopes(s.T(), engine, "user-draft", "svc-cv",
		[]string{business.ScopeConnectionsRead, business.ScopeMessagesRead, business.ScopeEventsConsume, business.ScopeDraftsWrite})
	require.NotZero(s.T(), prov.lastCaps&providers.CapabilityDraft)
	_, err := engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	page, err := engine.ListMessages(ctx, s.serviceActor("svc-cv"), "user-draft", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), page.Messages, 1)
	originalID := page.Messages[0].ID

	draft, duplicate, err := engine.CreateDraft(ctx, s.serviceActor("svc-cv"), business.CreateDraftInput{
		ConnectionID:       connID,
		BodyText:           "Thanks, Tuesday works.",
		InReplyToMessageID: originalID,
		ReplyAll:           true,
		IdempotencyKey:     "draft-idem-1",
	})
	require.NoError(s.T(), err)
	require.False(s.T(), duplicate)
	require.NotEmpty(s.T(), draft.Draft.ID)
	require.Equal(s.T(), "pdraft-1", draft.Draft.ProviderDraftID)
	require.Equal(s.T(), "pmsg-1", draft.Draft.ProviderMessageID)
	require.Equal(s.T(), "t1", draft.Draft.ThreadID)
	require.Equal(s.T(), originalID, draft.Draft.InReplyToMessageID)
	require.Equal(s.T(), "Thanks, Tuesday works.", draft.BodyText)
	require.Equal(s.T(), "Re: Interview invite", draft.Draft.Subject)
	require.Equal(s.T(), []string{"recruiter@employer.test"}, decodeAddresses(draft.Draft.ToAddresses))
	require.Equal(s.T(), []string{"manager@employer.test"}, decodeAddresses(draft.Draft.CcAddresses))
	require.NotNil(s.T(), prov.lastDraft.InReplyTo)
	require.Equal(s.T(), "m1", prov.lastDraft.InReplyTo.ProviderMessageID)
	require.Equal(s.T(), "t1", prov.lastDraft.InReplyTo.ThreadID)
	require.Equal(s.T(), 1, prov.draftCalls)

	// The stored draft body is encrypted, not plaintext.
	stored, err := engine.Store.Draft(business.SystemScope(ctx, "test read"), draft.Draft.ID)
	require.NoError(s.T(), err)
	require.NotContains(s.T(), stored.BodyCipher, "Thanks, Tuesday works.")
	decrypted, err := engine.Crypto.Decrypt(stored.BodyCipher)
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Thanks, Tuesday works.", decrypted)

	// Replaying the idempotency key returns the existing draft without a new provider call.
	again, duplicate, err := engine.CreateDraft(ctx, s.serviceActor("svc-cv"), business.CreateDraftInput{
		ConnectionID:       connID,
		BodyText:           "Different text",
		InReplyToMessageID: originalID,
		IdempotencyKey:     "draft-idem-1",
	})
	require.NoError(s.T(), err)
	require.True(s.T(), duplicate)
	require.Equal(s.T(), draft.Draft.ID, again.Draft.ID)
	require.Equal(s.T(), "Thanks, Tuesday works.", again.BodyText)
	require.Equal(s.T(), 1, prov.draftCalls)

	// Another consumer can neither create nor read/change drafts on this connection.
	_, _, err = engine.CreateDraft(ctx, s.serviceActor("svc-other"), business.CreateDraftInput{
		ConnectionID: connID, ToAddresses: []string{"x@example.com"}, Subject: "x", BodyText: "x",
	})
	require.ErrorIs(s.T(), err, business.ErrForbidden)
	_, err = engine.UpdateDraft(ctx, s.serviceActor("svc-other"), business.UpdateDraftInput{
		DraftID: draft.Draft.ID, ToAddresses: []string{"x@example.com"}, Subject: "x", BodyText: "x",
	})
	require.ErrorIs(s.T(), err, business.ErrForbidden)
	otherDrafts, err := engine.ListDrafts(ctx, s.serviceActor("svc-other"), "user-draft", "", 10)
	require.NoError(s.T(), err)
	require.Empty(s.T(), otherDrafts)

	// Update a reply draft keeps the thread and body; list decrypts for owner and consumer.
	prov.lastDraft = providers.DraftInput{}
	updated, err := engine.UpdateDraft(ctx, s.serviceActor("svc-cv"), business.UpdateDraftInput{
		DraftID:     draft.Draft.ID,
		ToAddresses: []string{"recruiter@employer.test"},
		Subject:     "Re: Interview invite",
		BodyText:    "Edited reply.",
	})
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Edited reply.", updated.BodyText)
	require.Equal(s.T(), 1, prov.updateCalls)
	require.NotNil(s.T(), prov.lastDraft.InReplyTo)
	require.Equal(s.T(), "m1", prov.lastDraft.InReplyTo.ProviderMessageID)
	require.Equal(s.T(), "t1", prov.lastDraft.InReplyTo.ThreadID)
	require.Equal(s.T(), "Edited reply.", prov.lastDraft.BodyText)

	ownerDrafts, err := engine.ListDrafts(ctx, s.actor("user-draft"), "", "", 10)
	require.NoError(s.T(), err)
	require.Len(s.T(), ownerDrafts, 1)
	require.Equal(s.T(), "Edited reply.", ownerDrafts[0].BodyText)
	serviceDrafts, err := engine.ListDrafts(ctx, s.serviceActor("svc-cv"), "user-draft", connID, 10)
	require.NoError(s.T(), err)
	require.Len(s.T(), serviceDrafts, 1)

	// Delete removes the provider draft and the stored row.
	require.NoError(s.T(), engine.DeleteDraft(ctx, s.serviceActor("svc-cv"), draft.Draft.ID))
	require.Equal(s.T(), 1, prov.deleteCalls)
	require.Equal(s.T(), "pdraft-1", prov.lastDraftID)
	draftsAfter, err := engine.ListDrafts(ctx, s.actor("user-draft"), "", "", 10)
	require.NoError(s.T(), err)
	require.Empty(s.T(), draftsAfter)
	_, err = engine.UpdateDraft(ctx, s.actor("user-draft"), business.UpdateDraftInput{
		DraftID: draft.Draft.ID, ToAddresses: []string{"recruiter@employer.test"}, BodyText: "x",
	})
	require.ErrorIs(s.T(), err, business.ErrNotFound)

	// A provider failure creates no stored draft.
	prov.draftErr = errors.New("provider down")
	_, _, err = engine.CreateDraft(ctx, s.actor("user-draft"), business.CreateDraftInput{
		ConnectionID: connID, ToAddresses: []string{"recruiter@employer.test"}, Subject: "Hello", BodyText: "Hi",
	})
	require.ErrorIs(s.T(), err, business.ErrProvider)
	draftsAfter, err = engine.ListDrafts(ctx, s.actor("user-draft"), "", "", 10)
	require.NoError(s.T(), err)
	require.Empty(s.T(), draftsAfter)
}

func (s *EngineSuite) TestDraftRequiresProviderAndGrantPermission() {
	ctx := context.Background()
	// Read-only provider scopes: even with draft grant scope, provider refuses drafts.
	prov := gmailFake()
	emitter := &fakeEmitter{}
	engine := s.newEngine(map[string]providers.Provider{models.ProviderGmail: prov}, emitter)
	connID := s.connectGmailScopes(s.T(), engine, "user-readonly", "svc-cv",
		[]string{business.ScopeConnectionsRead, business.ScopeMessagesRead, business.ScopeDraftsWrite})
	require.NotZero(s.T(), prov.lastCaps&providers.CapabilityDraft)
	_, _, err := engine.CreateDraft(ctx, s.serviceActor("svc-cv"), business.CreateDraftInput{
		ConnectionID: connID, ToAddresses: []string{"recruiter@employer.test"}, Subject: "Hello", BodyText: "Hi",
	})
	require.ErrorIs(s.T(), err, business.ErrConflict)

	// Provider grants print permission, but the consumer grant lacks drafts.write.
	prov.scopes = []string{providers.ScopeGmailRead, providers.ScopeGmailDraft}
	connReadGrant := s.connectGmailScopes(s.T(), engine, "user-readgrant", "svc-cv", nil)
	require.Zero(s.T(), prov.lastCaps&providers.CapabilityDraft)
	_, _, err = engine.CreateDraft(ctx, s.serviceActor("svc-cv"), business.CreateDraftInput{
		ConnectionID: connReadGrant, ToAddresses: []string{"recruiter@employer.test"}, Subject: "Hello", BodyText: "Hi",
	})
	require.ErrorIs(s.T(), err, business.ErrForbidden)
}

func decodeAddresses(raw string) []string {
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (s *EngineSuite) TestArbitraryProviderAdapterUsesSameDraftFlow() {
	ctx := context.Background()
	prov := gmailFake()
	prov.name = "fastmail"
	prov.scopes = []string{providers.ScopeGmailRead, providers.ScopeGmailDraft}
	prov.messages = []providers.Message{{
		ProviderMessageID: "fm-1", ThreadID: "fm-t1", Direction: providers.DirectionInbound,
		FromAddress: "recruiter@employer.test", ToAddresses: []string{"candidate@example.com"},
		Subject: "Role", ReceivedAt: s.clock.Add(-time.Hour),
	}}
	engine := s.newEngine(map[string]providers.Provider{"fastmail": prov}, &fakeEmitter{})
	out, err := engine.StartConnection(ctx, s.serviceActor("svc-cv"), business.StartConnectionInput{
		Provider:  "fastmail",
		ReturnURL: "https://stawicv.test/settings/email",
		Consumer:  "stawi-cv",
		Purpose:   "drafts",
		Scopes:    []string{business.ScopeMessagesRead, business.ScopeEventsConsume, business.ScopeDraftsWrite},
		ProfileID: "user-fastmail",
	})
	require.NoError(s.T(), err)
	require.NotEmpty(s.T(), out.State)
	redirect, err := engine.CompleteOAuth(ctx, "fastmail", out.State, "code-fastmail", "")
	require.NoError(s.T(), err)
	require.Contains(s.T(), redirect, "mailbox_status=connected")
	connID := redirect[strings.Index(redirect, "connection_id=")+len("connection_id="):]
	if i := strings.Index(connID, "&"); i >= 0 {
		connID = connID[:i]
	}
	_, err = engine.RunSync(ctx, connID, 0)
	require.NoError(s.T(), err)
	page, err := engine.ListMessages(ctx, s.serviceActor("svc-cv"), "user-fastmail", nil, 10, "")
	require.NoError(s.T(), err)
	require.Len(s.T(), page.Messages, 1)
	draft, _, err := engine.CreateDraft(ctx, s.serviceActor("svc-cv"), business.CreateDraftInput{
		ConnectionID: connID, InReplyToMessageID: page.Messages[0].ID, BodyText: "Reply via any adapter",
	})
	require.NoError(s.T(), err)
	require.Equal(s.T(), "Re: Role", draft.Draft.Subject)
	require.Equal(s.T(), "fm-1", prov.lastDraft.InReplyTo.ProviderMessageID)
}
