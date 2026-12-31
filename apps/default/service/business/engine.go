// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pitabwire/util"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/providers"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

const (
	ScopeConnectionsRead = "mailbox.connections.read"
	ScopeMessagesRead    = "mailbox.messages.read"
	ScopeEventsConsume   = "mailbox.events.consume"
	ScopeDraftsWrite     = "mailbox.drafts.write"
)

var consumerPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// Emitter is the platform event bus. Nil is allowed for local tests.
type Emitter interface {
	Emit(ctx context.Context, name string, payload any) error
}

// Config is the domain-level configuration, already parsed from env.
type Config struct {
	ForwardingDomain    string
	BodyCacheTTL        time.Duration
	DefaultBackfillDays int
	MaxBackfillDays     int
	OAuthStateTTL       time.Duration
	SyncInterval        time.Duration
	SyncOverlap         time.Duration
	SyncMaxMessages     int
	SyncBatchLimit      int
	AllowedReturnHosts  []string
	AllowedImapHosts    []string
}

// Engine contains all mailbox business rules. It knows no consumer domain.
type Engine struct {
	Store       *repository.Store
	Crypto      *Crypto
	Credentials CredentialStore
	Providers   map[string]providers.Provider
	Emitter     Emitter
	Now         func() time.Time
	Config      Config
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) sys(ctx context.Context, reason string) context.Context {
	return SystemScope(ctx, reason)
}

func (e *Engine) provider(name string) (providers.Provider, bool) {
	if e.Providers == nil {
		return nil, false
	}
	p, ok := e.Providers[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

func (e *Engine) bodyTTL() time.Duration {
	if e.Config.BodyCacheTTL > 0 {
		return e.Config.BodyCacheTTL
	}
	return 24 * time.Hour
}

func (e *Engine) defaultBackfill() int {
	if e.Config.DefaultBackfillDays > 0 {
		return e.Config.DefaultBackfillDays
	}
	return 90
}

func (e *Engine) maxBackfill() int {
	if e.Config.MaxBackfillDays > 0 {
		return e.Config.MaxBackfillDays
	}
	return 365
}

func (e *Engine) stateTTL() time.Duration {
	if e.Config.OAuthStateTTL > 0 {
		return e.Config.OAuthStateTTL
	}
	return 15 * time.Minute
}

func (e *Engine) syncInterval() time.Duration {
	if e.Config.SyncInterval > 0 {
		return e.Config.SyncInterval
	}
	return 5 * time.Minute
}

func (e *Engine) syncOverlap() time.Duration {
	if e.Config.SyncOverlap > 0 {
		return e.Config.SyncOverlap
	}
	return 5 * time.Minute
}

func (e *Engine) syncMaxMessages() int {
	if e.Config.SyncMaxMessages > 0 {
		return e.Config.SyncMaxMessages
	}
	return 50
}

func (e *Engine) syncBatchLimit() int {
	if e.Config.SyncBatchLimit > 0 {
		return e.Config.SyncBatchLimit
	}
	return 20
}

func normalizeScopes(in []string) ([]string, string, error) {
	valid := map[string]bool{
		ScopeConnectionsRead: true,
		ScopeMessagesRead:    true,
		ScopeEventsConsume:   true,
		ScopeDraftsWrite:     true,
	}
	if len(in) == 0 {
		in = []string{ScopeConnectionsRead, ScopeMessagesRead, ScopeEventsConsume}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		scope := strings.TrimSpace(raw)
		if !valid[scope] {
			return nil, "", fmt.Errorf("%w: unsupported scope %q", ErrInvalid, scope)
		}
		if _, dup := seen[scope]; dup {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("%w: at least one scope is required", ErrInvalid)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, "", err
	}
	return out, string(raw), nil
}

func parseScopes(raw string) []string {
	out := make([]string, 0)
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func hasScope(rawScopes, scope string) bool {
	for _, s := range parseScopes(rawScopes) {
		if s == scope {
			return true
		}
	}
	return false
}

func hasScopeValue(scopes []string, wanted string) bool {
	for _, scope := range scopes {
		if scope == wanted {
			return true
		}
	}
	return false
}

func providerCapabilitiesForScopes(scopes []string) providers.Capability {
	caps := providers.CapabilityRead
	if hasScopeValue(scopes, ScopeDraftsWrite) {
		caps |= providers.CapabilityDraft
	}
	return caps
}

func randomToken(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (e *Engine) resolveProfile(actor Actor, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if actor.ServiceAccount {
		if requested == "" {
			return "", fmt.Errorf("%w: profile_id is required for service callers", ErrInvalid)
		}
		return requested, nil
	}
	if strings.TrimSpace(actor.ProfileID) == "" {
		return "", fmt.Errorf("%w: signed in profile required", ErrForbidden)
	}
	if requested != "" && requested != actor.ProfileID {
		return "", fmt.Errorf("%w: cannot access another profile", ErrForbidden)
	}
	return actor.ProfileID, nil
}

func (e *Engine) validateReturnURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%w: return_url is required", ErrInvalid)
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%w: return_url is not a valid absolute URL", ErrInvalid)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf("%w: return_url must use http or https", ErrInvalid)
	}
	host := strings.ToLower(parsed.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if parsed.Scheme == "http" && !loopback {
		return fmt.Errorf("%w: return_url must be https", ErrInvalid)
	}
	if len(e.Config.AllowedReturnHosts) > 0 && !loopback {
		allowed := false
		for _, candidate := range e.Config.AllowedReturnHosts {
			if host == strings.ToLower(strings.TrimSpace(candidate)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: return_url host is not allowed", ErrInvalid)
		}
	}
	return nil
}

func appendQuery(raw string, values url.Values) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	query := parsed.Query()
	for key, vals := range values {
		query.Del(key)
		for _, val := range vals {
			query.Add(key, val)
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

type StartConnectionInput struct {
	Provider           string
	ReturnURL          string
	Consumer           string
	Purpose            string
	Scopes             []string
	BackfillWindowDays int
	LoginHint          string
	ProfileID          string
}

type StartConnectionOutput struct {
	AuthorizationURL  string
	State             string
	ExpiresAt         time.Time
	ConnectionID      string
	ForwardingAddress string
}

// StartConnection begins OAuth consent for Gmail/Microsoft or creates a
// forwarding alias. A grant is created only after consent completes.
func (e *Engine) StartConnection(ctx context.Context, actor Actor, in StartConnectionInput) (*StartConnectionOutput, error) {
	profileID, err := e.resolveProfile(actor, in.ProfileID)
	if err != nil {
		return nil, err
	}
	providerName := strings.ToLower(strings.TrimSpace(in.Provider))
	consumer := strings.TrimSpace(in.Consumer)
	purpose := strings.TrimSpace(in.Purpose)
	if !consumerPattern.MatchString(consumer) {
		return nil, fmt.Errorf("%w: consumer must be a short lowercase service name", ErrInvalid)
	}
	if purpose == "" {
		return nil, fmt.Errorf("%w: purpose is required", ErrInvalid)
	}
	scopes, scopesJSON, err := normalizeScopes(in.Scopes)
	if err != nil {
		return nil, err
	}
	backfill := in.BackfillWindowDays
	if backfill == 0 {
		backfill = e.defaultBackfill()
	}
	if backfill < 1 || backfill > e.maxBackfill() {
		return nil, fmt.Errorf("%w: backfill_window_days must be between 1 and %d", ErrInvalid, e.maxBackfill())
	}
	now := e.now()
	actorName := actor.Subject
	if actorName == "" {
		actorName = profileID
	}

	switch providerName {
	case models.ProviderImap:
		return nil, fmt.Errorf("%w: use ConnectImap to connect an IMAP/SMTP mailbox", ErrInvalid)
	case models.ProviderForwarding:
		if hasScopeValue(scopes, ScopeDraftsWrite) {
			return nil, fmt.Errorf("%w: provider does not support drafts", ErrInvalid)
		}
		domain := strings.TrimSpace(e.Config.ForwardingDomain)
		if domain == "" {
			domain = "mailbox.stawi.org"
		}
		raw, randErr := randomToken(18)
		if randErr != nil {
			return nil, randErr
		}
		local := strings.ToLower(raw)
		local = strings.NewReplacer("_", "x", "-", "y").Replace(local)
		address := "mbx-" + local + "@" + domain
		conn := &models.Connection{
			BaseModel:          models.NewBase(repository.NewID(), actorName, actor.TenantID, actor.PartitionID, actor.AccessID, now),
			ProfileID:          profileID,
			Provider:           models.ProviderForwarding,
			Address:            address,
			Status:             models.StatusActive,
			ProviderScopes:     "[]",
			BackfillWindowDays: backfill,
		}
		if err := e.Store.CreateConnection(e.sys(ctx, "create forwarding connection"), conn); err != nil {
			return nil, err
		}
		if _, err := e.Store.UpsertGrant(e.sys(ctx, "create consumer grant"), conn, consumer, purpose, actor.Subject, scopesJSON, now); err != nil {
			return nil, err
		}
		e.addConnectionEvent(ctx, conn, models.EventConnectionConnected, fmt.Sprintf("%s:connected:%d", conn.ID, now.UnixNano()), map[string]any{
			"provider": conn.Provider, "consumer": consumer,
		}, now)
		return &StartConnectionOutput{
			ConnectionID:      conn.ID,
			ForwardingAddress: address,
		}, nil

	default:
		// Any OAuth-based provider registered in Engine.Providers can use the
		// same consent/PKCE flow; Gmail and Microsoft are simply the first two
		// adapters. Non-OAuth providers (for example a future IMAP/JMAP
		// adapter) can register their own provider implementation and branch
		// through its Provider/AuthURL contract without engine changes.
		if err := e.validateReturnURL(in.ReturnURL); err != nil {
			return nil, err
		}
		prov, ok := e.provider(providerName)
		if !ok {
			return nil, fmt.Errorf("%w: provider %s is not configured", ErrInvalid, providerName)
		}
		providerCaps := providerCapabilitiesForScopes(scopes)
		if providerCaps&providers.CapabilityDraft != 0 && prov.Capabilities()&providers.CapabilityDraft == 0 {
			return nil, fmt.Errorf("%w: provider does not support drafts", ErrInvalid)
		}
		state, err := randomToken(32)
		if err != nil {
			return nil, err
		}
		verifier, err := randomToken(48)
		if err != nil {
			return nil, err
		}
		challengeBytes := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
		verifierCipher, err := e.Crypto.Encrypt(verifier)
		if err != nil {
			return nil, err
		}
		expires := now.Add(e.stateTTL())
		stateRow := &models.OAuthState{
			BaseModel:          models.NewBase(repository.NewID(), actorName, actor.TenantID, actor.PartitionID, actor.AccessID, now),
			StateHash:          sha256Hex(state),
			ProfileID:          profileID,
			OwnerSubject:       actor.Subject,
			Provider:           providerName,
			Consumer:           consumer,
			Purpose:            purpose,
			Scopes:             scopesJSON,
			ReturnURL:          in.ReturnURL,
			BackfillWindowDays: backfill,
			LoginHint:          strings.TrimSpace(in.LoginHint),
			PKCEVerifierCipher: verifierCipher,
			ExpiresAt:          expires,
		}
		if err := e.Store.CreateOAuthState(e.sys(ctx, "create oauth state"), stateRow); err != nil {
			return nil, err
		}
		return &StartConnectionOutput{
			AuthorizationURL: prov.AuthURL(state, challenge, stateRow.LoginHint, providerCaps),
			State:            state,
			ExpiresAt:        expires,
		}, nil
	}
}

// ConnectImapInput carries app-specific IMAP/SMTP credentials. Password fields
// are write-only and are never returned or logged.
type ConnectImapInput struct {
	ProfileID          string
	Consumer           string
	Purpose            string
	Scopes             []string
	BackfillWindowDays int
	IMAPHost           string
	IMAPPort           int
	IMAPTLSMode        string
	Username           string
	Password           string
	EmailAddress       string
	SMTPHost           string
	SMTPPort           int
	SMTPTLSMode        string
	SMTPUsername       string
	SMTPPassword       string
}

type UpdateImapCredentialsInput struct {
	ConnectionID string
	IMAPHost     string
	IMAPPort     int
	IMAPTLSMode  string
	Username     string
	Password     string
	EmailAddress string
	SMTPHost     string
	SMTPPort     int
	SMTPTLSMode  string
	SMTPUsername string
	SMTPPassword string
}

func hostAllowed(host string, allowlist []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if len(allowlist) == 0 {
		return true
	}
	for _, raw := range allowlist {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := entry[1:]
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
			continue
		}
		if host == entry {
			return true
		}
	}
	return false
}

func (e *Engine) checkImapHosts(creds *providers.ImapCredentials) error {
	if !hostAllowed(creds.IMAPHost, e.Config.AllowedImapHosts) {
		return fmt.Errorf("%w: imap_host is not allowed", ErrInvalid)
	}
	if creds.SMTPHost != "" && !hostAllowed(creds.SMTPHost, e.Config.AllowedImapHosts) {
		return fmt.Errorf("%w: smtp_host is not allowed", ErrInvalid)
	}
	return nil
}

func imapProviderScopes(prov providers.Provider, caps providers.Capability) ([]string, error) {
	scopes := prov.ScopesFor(caps)
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: provider does not support requested capabilities", ErrInvalid)
	}
	return scopes, nil
}

func (e *Engine) resolveImapProvider(scopes []string) (providers.Provider, string, error) {
	prov, ok := e.provider(models.ProviderImap)
	if !ok {
		return nil, "", fmt.Errorf("%w: provider imap is not configured", ErrInvalid)
	}
	caps := providerCapabilitiesForScopes(scopes)
	if caps&providers.CapabilityDraft != 0 && prov.Capabilities()&providers.CapabilityDraft == 0 {
		return nil, "", fmt.Errorf("%w: provider does not support drafts", ErrInvalid)
	}
	providerScopes, err := imapProviderScopes(prov, caps)
	if err != nil {
		return nil, "", err
	}
	providerScopesJSON, err := json.Marshal(providerScopes)
	if err != nil {
		return nil, "", err
	}
	return prov, string(providerScopesJSON), nil
}

func (e *Engine) verifyImapCredentials(
	ctx context.Context,
	prov providers.Provider,
	creds *providers.ImapCredentials,
) (string, *providers.ImapCredentials, error) {
	if err := creds.Validate(); err != nil {
		return "", nil, fmt.Errorf("%w: %s", ErrInvalid, err.Error())
	}
	if err := e.checkImapHosts(creds); err != nil {
		return "", nil, err
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		return "", nil, err
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	address, err := prov.Profile(verifyCtx, string(raw))
	if err != nil {
		util.Log(ctx).WithError(err).WithField("provider", models.ProviderImap).Warn("mailbox imap credential check failed")
		return "", nil, fmt.Errorf("%w: imap credential verification failed", ErrProvider)
	}
	address = strings.ToLower(strings.TrimSpace(address))
	if address == "" {
		return "", nil, fmt.Errorf("%w: provider returned no address", ErrProvider)
	}
	creds.EmailAddress = address
	return address, creds, nil
}

func encodeImapConfig(creds *providers.ImapCredentials) (string, error) {
	raw, err := json.Marshal(creds.Public())
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func encodeImapSecret(creds *providers.ImapCredentials) (string, error) {
	raw, err := json.Marshal(creds.Secret())
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func decodeImapConfig(conn *models.Connection) (*providers.ImapPublicConfig, error) {
	if conn == nil || strings.TrimSpace(conn.ImapConfig) == "" || strings.TrimSpace(conn.ImapConfig) == "{}" {
		return nil, ErrCredentialNotFound
	}
	var config providers.ImapPublicConfig
	if err := json.Unmarshal([]byte(conn.ImapConfig), &config); err != nil {
		return nil, fmt.Errorf("invalid imap configuration")
	}
	return &config, nil
}

func decodeImapSecret(raw string) (providers.ImapSecret, error) {
	var secret providers.ImapSecret
	if strings.TrimSpace(raw) == "" {
		return secret, ErrCredentialNotFound
	}
	if err := json.Unmarshal([]byte(raw), &secret); err != nil {
		return secret, fmt.Errorf("invalid imap credentials")
	}
	return secret, nil
}

func (e *Engine) upsertImapConnection(
	sys context.Context,
	actor Actor,
	profileID, address, providerScopesJSON, imapConfig, secretJSON string,
	backfill int,
	now time.Time,
) (*models.Connection, bool, error) {
	conn, findErr := e.Store.FindActiveConnectionByAddress(sys, profileID, models.ProviderImap, address)
	if findErr != nil && !errors.Is(findErr, repository.ErrNotFound) {
		return nil, false, findErr
	}
	if errors.Is(findErr, repository.ErrNotFound) {
		actorName := actor.Subject
		if actorName == "" {
			actorName = profileID
		}
		conn = &models.Connection{
			BaseModel:          models.NewBase(repository.NewID(), actorName, actor.TenantID, actor.PartitionID, actor.AccessID, now),
			ProfileID:          profileID,
			Provider:           models.ProviderImap,
			Address:            address,
			Status:             models.StatusActive,
			ProviderScopes:     providerScopesJSON,
			BackfillWindowDays: backfill,
			ImapConfig:         imapConfig,
			VerifiedAt:         &now,
		}
		if err := e.putCredential(sys, conn, secretJSON); err != nil {
			return nil, false, err
		}
		if createErr := e.Store.CreateConnection(sys, conn); createErr != nil {
			_ = e.deleteCredential(sys, conn)
			if errors.Is(createErr, repository.ErrDuplicate) {
				return nil, false, fmt.Errorf("%w: connection already exists", ErrConflict)
			}
			return nil, false, createErr
		}
		return conn, true, nil
	}
	oldSecret, oldSecretErr := e.loadCredential(sys, conn)
	if err := e.putCredential(sys, conn, secretJSON); err != nil {
		return nil, false, err
	}
	emitConnected := conn.Status != models.StatusActive
	fields := map[string]any{
		"imap_config":          imapConfig,
		"provider_scopes":      providerScopesJSON,
		"status":               models.StatusActive,
		"last_error_code":      "",
		"verified_at":          now,
		"token_expires_at":     nil,
		"backfill_window_days": backfill,
	}
	if updateErr := e.Store.UpdateConnection(sys, conn.ID, now, fields); updateErr != nil {
		if oldSecretErr == nil {
			_ = e.putCredential(sys, conn, oldSecret)
		} else {
			_ = e.deleteCredential(sys, conn)
		}
		return nil, false, updateErr
	}
	conn.ImapConfig = imapConfig
	conn.ProviderScopes = providerScopesJSON
	conn.Status = models.StatusActive
	conn.LastErrorCode = ""
	conn.VerifiedAt = &now
	conn.TokenExpiresAt = nil
	conn.BackfillWindowDays = backfill
	conn.ModifiedAt = now
	return conn, emitConnected, nil
}

// ConnectImap validates and verifies an app-password IMAP/SMTP mailbox, stores
// the non-secret configuration on the connection and the write-only passwords
// as a secret setting in the Settings Service, and creates/updates the
// consumer grant. Reconnecting the same address reuses the connection.
func (e *Engine) ConnectImap(ctx context.Context, actor Actor, in ConnectImapInput) (*models.Connection, *models.Grant, error) {
	profileID, err := e.resolveProfile(actor, in.ProfileID)
	if err != nil {
		return nil, nil, err
	}
	consumer := strings.TrimSpace(in.Consumer)
	if !consumerPattern.MatchString(consumer) {
		return nil, nil, fmt.Errorf("%w: consumer must be a short lowercase service name", ErrInvalid)
	}
	if strings.TrimSpace(in.Purpose) == "" {
		return nil, nil, fmt.Errorf("%w: purpose is required", ErrInvalid)
	}
	scopes, scopesJSON, err := normalizeScopes(in.Scopes)
	if err != nil {
		return nil, nil, err
	}
	backfill := in.BackfillWindowDays
	if backfill == 0 {
		backfill = e.defaultBackfill()
	}
	if backfill < 1 || backfill > e.maxBackfill() {
		return nil, nil, fmt.Errorf("%w: backfill_window_days must be between 1 and %d", ErrInvalid, e.maxBackfill())
	}
	prov, providerScopesJSON, err := e.resolveImapProvider(scopes)
	if err != nil {
		return nil, nil, err
	}
	creds := &providers.ImapCredentials{
		IMAPHost:     in.IMAPHost,
		IMAPPort:     in.IMAPPort,
		IMAPTLSMode:  in.IMAPTLSMode,
		Username:     in.Username,
		Password:     in.Password,
		EmailAddress: in.EmailAddress,
		SMTPHost:     in.SMTPHost,
		SMTPPort:     in.SMTPPort,
		SMTPTLSMode:  in.SMTPTLSMode,
		SMTPUsername: in.SMTPUsername,
		SMTPPassword: in.SMTPPassword,
	}
	address, creds, err := e.verifyImapCredentials(ctx, prov, creds)
	if err != nil {
		return nil, nil, err
	}
	imapConfig, err := encodeImapConfig(creds)
	if err != nil {
		return nil, nil, err
	}
	secretJSON, err := encodeImapSecret(creds)
	if err != nil {
		return nil, nil, err
	}
	now := e.now()
	sys := e.sys(ctx, "connect imap mailbox")
	conn, emitConnected, err := e.upsertImapConnection(
		sys, actor, profileID, address, providerScopesJSON, imapConfig, secretJSON, backfill, now,
	)
	if err != nil {
		return nil, nil, err
	}
	grant, err := e.Store.UpsertGrant(sys, conn, consumer, strings.TrimSpace(in.Purpose), actor.Subject, scopesJSON, now)
	if err != nil {
		return nil, nil, err
	}
	if emitConnected {
		e.addConnectionEvent(ctx, conn, models.EventConnectionConnected, fmt.Sprintf("%s:connected:%d", conn.ID, now.UnixNano()), map[string]any{
			"provider": conn.Provider, "consumer": grant.Consumer,
		}, now)
	}
	return conn, grant, nil
}

func mergeImapCredentials(creds *providers.ImapCredentials, in UpdateImapCredentialsInput) {
	oldUsername, oldPassword := creds.Username, creds.Password
	if strings.TrimSpace(in.IMAPHost) != "" {
		creds.IMAPHost = in.IMAPHost
	}
	if in.IMAPPort != 0 {
		creds.IMAPPort = in.IMAPPort
	}
	if strings.TrimSpace(in.IMAPTLSMode) != "" {
		creds.IMAPTLSMode = in.IMAPTLSMode
	}
	if strings.TrimSpace(in.Username) != "" {
		creds.Username = in.Username
	}
	if in.Password != "" {
		creds.Password = in.Password
	}
	if strings.TrimSpace(in.EmailAddress) != "" {
		creds.EmailAddress = in.EmailAddress
	}
	if strings.TrimSpace(in.SMTPHost) != "" {
		if !strings.EqualFold(strings.TrimSpace(in.SMTPHost), strings.TrimSpace(creds.SMTPHost)) && in.SMTPPort == 0 {
			creds.SMTPPort = 0
		}
		creds.SMTPHost = in.SMTPHost
	}
	if in.SMTPPort != 0 {
		creds.SMTPPort = in.SMTPPort
	}
	if strings.TrimSpace(in.SMTPTLSMode) != "" {
		creds.SMTPTLSMode = in.SMTPTLSMode
	}
	if strings.TrimSpace(in.SMTPUsername) != "" {
		creds.SMTPUsername = in.SMTPUsername
	} else if creds.SMTPUsername == oldUsername && creds.Username != oldUsername {
		creds.SMTPUsername = creds.Username
	}
	if in.SMTPPassword != "" {
		creds.SMTPPassword = in.SMTPPassword
	} else if creds.SMTPPassword == oldPassword && creds.Password != oldPassword {
		creds.SMTPPassword = creds.Password
	}
	if creds.SMTPHost != "" && creds.SMTPUsername == "" {
		creds.SMTPUsername = creds.Username
	}
	if creds.SMTPHost != "" && creds.SMTPPassword == "" {
		creds.SMTPPassword = creds.Password
	}
}

// UpdateImapCredentials rotates IMAP/SMTP settings or passwords after verifying
// the new login. Empty fields keep the existing values; passwords stay
// write-only in the Settings Service.
func (e *Engine) UpdateImapCredentials(ctx context.Context, actor Actor, in UpdateImapCredentialsInput) (*models.Connection, error) {
	if strings.TrimSpace(in.ConnectionID) == "" {
		return nil, fmt.Errorf("%w: connection_id is required", ErrInvalid)
	}
	conn, err := e.connectionForActor(ctx, in.ConnectionID, actor, ScopeConnectionsRead)
	if err != nil {
		return nil, err
	}
	if conn.Provider != models.ProviderImap {
		return nil, fmt.Errorf("%w: connection is not an IMAP mailbox", ErrConflict)
	}
	if conn.Status == models.StatusRevoked {
		return nil, fmt.Errorf("%w: a disconnected mailbox cannot be updated; reconnect it instead", ErrConflict)
	}
	prov, ok := e.provider(models.ProviderImap)
	if !ok {
		return nil, fmt.Errorf("%w: provider imap is not configured", ErrInvalid)
	}
	config, cfgErr := decodeImapConfig(conn)
	if cfgErr != nil {
		return nil, fmt.Errorf("%w: stored imap configuration unreadable", ErrProvider)
	}
	oldSecretRaw, secretErr := e.loadCredential(ctx, conn)
	if secretErr != nil {
		if errors.Is(secretErr, ErrCredentialNotFound) {
			return nil, fmt.Errorf("%w: stored imap credentials unreadable", ErrProvider)
		}
		return nil, secretErr
	}
	secret, decErr := decodeImapSecret(oldSecretRaw)
	if decErr != nil {
		return nil, fmt.Errorf("%w: stored imap credentials unreadable", ErrProvider)
	}
	creds := config.WithSecret(secret)
	mergeImapCredentials(&creds, in)
	address, verifiedCreds, err := e.verifyImapCredentials(ctx, prov, &creds)
	if err != nil {
		return nil, err
	}
	creds = *verifiedCreds
	if !strings.EqualFold(address, conn.Address) {
		existing, findErr := e.Store.FindActiveConnectionByAddress(e.sys(ctx, "check imap address"), conn.ProfileID, models.ProviderImap, address)
		if findErr == nil && existing.ID != conn.ID {
			return nil, fmt.Errorf("%w: another connection already uses this address", ErrConflict)
		}
		if findErr != nil && !errors.Is(findErr, repository.ErrNotFound) {
			return nil, findErr
		}
	}
	imapConfig, err := encodeImapConfig(&creds)
	if err != nil {
		return nil, err
	}
	secretJSON, err := encodeImapSecret(&creds)
	if err != nil {
		return nil, err
	}
	now := e.now()
	sys := e.sys(ctx, "update imap credentials")
	if err = e.putCredential(sys, conn, secretJSON); err != nil {
		return nil, err
	}
	wasStatus := conn.Status
	fields := map[string]any{
		"imap_config":      imapConfig,
		"token_expires_at": nil,
		"address":          address,
		"status":           models.StatusActive,
		"last_error_code":  "",
		"verified_at":      now,
	}
	if updateErr := e.Store.UpdateConnection(sys, conn.ID, now, fields); updateErr != nil {
		if restoreErr := e.putCredential(sys, conn, oldSecretRaw); restoreErr != nil {
			util.Log(ctx).WithError(restoreErr).Warn("failed to restore imap credentials after connection update failure")
		}
		return nil, updateErr
	}
	conn.ImapConfig = imapConfig
	conn.TokenExpiresAt = nil
	conn.Address = address
	conn.Status = models.StatusActive
	conn.LastErrorCode = ""
	conn.VerifiedAt = &now
	conn.ModifiedAt = now
	if wasStatus != models.StatusActive {
		e.addConnectionEvent(ctx, conn, models.EventConnectionResumed, fmt.Sprintf("%s:credentials_updated:%d", conn.ID, now.UnixNano()), map[string]any{"provider": conn.Provider}, now)
	}
	return conn, nil
}

// ImapConnectionSettings is the non-secret server configuration for an IMAP
// connection, safe to show to its owner in a settings UI.
type ImapConnectionSettings struct {
	IMAPHost     string
	IMAPPort     int
	IMAPTLSMode  string
	Username     string
	SMTPHost     string
	SMTPPort     int
	SMTPTLSMode  string
	SMTPUsername string
}

// ImapSettings returns only the non-secret configuration stored on the
// connection. Passwords live in the Settings Service and are never included.
func (e *Engine) ImapSettings(conn *models.Connection) *ImapConnectionSettings {
	config, err := decodeImapConfig(conn)
	if err != nil {
		return nil
	}
	return &ImapConnectionSettings{
		IMAPHost:     config.IMAPHost,
		IMAPPort:     config.IMAPPort,
		IMAPTLSMode:  config.IMAPTLSMode,
		Username:     config.Username,
		SMTPHost:     config.SMTPHost,
		SMTPPort:     config.SMTPPort,
		SMTPTLSMode:  config.SMTPTLSMode,
		SMTPUsername: config.SMTPUsername,
	}
}

// CompleteOAuth consumes a provider callback, stores encrypted tokens and
// creates the user-granted consumer grant. It never returns tokens.
func (e *Engine) CompleteOAuth(ctx context.Context, providerName, state, code, oauthErr string) (string, error) {
	if strings.TrimSpace(state) == "" {
		return "", fmt.Errorf("%w: state is required", ErrInvalid)
	}
	now := e.now()
	stateRow, err := e.Store.ConsumeOAuthState(e.sys(ctx, "consume oauth state"), sha256Hex(state), now)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return "", fmt.Errorf("%w: state is invalid, expired or already used", ErrInvalid)
		}
		util.Log(ctx).WithError(err).Warn("mailbox consume oauth state failed")
		return "", err
	}
	redirectBase := stateRow.ReturnURL
	if strings.TrimSpace(oauthErr) != "" {
		return oauthErrorRedirect(redirectBase, "authorization_denied"), fmt.Errorf("%w: provider authorization denied", ErrInvalid)
	}
	providerName = strings.ToLower(strings.TrimSpace(providerName))
	if providerName != "" && providerName != stateRow.Provider {
		return "", fmt.Errorf("%w: provider mismatch", ErrInvalid)
	}
	if strings.TrimSpace(code) == "" {
		return "", fmt.Errorf("%w: authorization code is missing", ErrInvalid)
	}
	prov, ok := e.provider(stateRow.Provider)
	if !ok {
		return "", fmt.Errorf("%w: provider %s is not configured", ErrInvalid, stateRow.Provider)
	}
	verifier, verifyErr := e.Crypto.Decrypt(stateRow.PKCEVerifierCipher)
	if verifyErr != nil {
		return "", fmt.Errorf("%w: state cannot be verified", ErrInvalid)
	}
	tokens, exchangeErr := prov.Exchange(ctx, code, verifier)
	if exchangeErr != nil {
		util.Log(ctx).WithError(exchangeErr).WithField("provider", stateRow.Provider).Warn("mailbox oauth exchange failed")
		return oauthErrorRedirect(redirectBase, "exchange_failed"), fmt.Errorf("%w: token exchange failed", ErrProvider)
	}
	address, profileErr := prov.Profile(ctx, tokens.AccessToken)
	if profileErr != nil {
		util.Log(ctx).WithError(profileErr).WithField("provider", stateRow.Provider).Warn("mailbox oauth profile lookup failed")
		return oauthErrorRedirect(redirectBase, "profile_failed"), fmt.Errorf("%w: profile lookup failed", ErrProvider)
	}
	address = strings.ToLower(strings.TrimSpace(address))
	if address == "" {
		return "", fmt.Errorf("%w: provider returned no address", ErrProvider)
	}
	credentialJSON, encryptErr := encodeOAuthCredential(tokens.AccessToken, tokens.RefreshToken)
	if encryptErr != nil {
		return "", encryptErr
	}
	scopeRaw, _ := json.Marshal(tokens.Scopes)
	if len(tokens.Scopes) == 0 {
		scopeRaw = []byte("[]")
	}
	sys := e.sys(ctx, "complete oauth connection")
	conn, emitConnected, upsertErr := e.upsertOAuthConnection(sys, stateRow, address, tokens, credentialJSON, scopeRaw, now)
	if upsertErr != nil {
		return "", upsertErr
	}
	grant, grantErr := e.Store.UpsertGrant(sys, conn, stateRow.Consumer, stateRow.Purpose, stateRow.OwnerSubject, stateRow.Scopes, now)
	if grantErr != nil {
		return "", grantErr
	}
	if emitConnected {
		e.addConnectionEvent(ctx, conn, models.EventConnectionConnected, fmt.Sprintf("%s:connected:%d", conn.ID, now.UnixNano()), map[string]any{
			"provider": conn.Provider, "consumer": grant.Consumer,
		}, now)
	}
	return appendQuery(redirectBase, url.Values{
		"mailbox_status":   {"connected"},
		"connection_id":    {conn.ID},
		"grant_id":         {grant.ID},
		"mailbox_consumer": {grant.Consumer},
	}), nil
}

func oauthErrorRedirect(returnURL, code string) string {
	return appendQuery(returnURL, url.Values{
		"mailbox_status": {"error"},
		"mailbox_error":  {code},
	})
}

func (e *Engine) upsertOAuthConnection(
	sys context.Context,
	stateRow *models.OAuthState,
	address string,
	tokens providers.Tokens,
	credentialJSON string,
	scopeRaw []byte,
	now time.Time,
) (*models.Connection, bool, error) {
	conn, findErr := e.Store.FindActiveConnectionByAddress(sys, stateRow.ProfileID, stateRow.Provider, address)
	if findErr != nil && !errors.Is(findErr, repository.ErrNotFound) {
		return nil, false, findErr
	}
	if errors.Is(findErr, repository.ErrNotFound) {
		conn = &models.Connection{
			BaseModel:          models.NewBase(repository.NewID(), stateRow.CreatedBy, stateRow.TenantID, stateRow.PartitionID, stateRow.AccessID, now),
			ProfileID:          stateRow.ProfileID,
			Provider:           stateRow.Provider,
			Address:            address,
			Status:             models.StatusActive,
			ProviderScopes:     string(scopeRaw),
			BackfillWindowDays: stateRow.BackfillWindowDays,
			VerifiedAt:         &now,
		}
		if !tokens.ExpiresAt.IsZero() {
			expires := tokens.ExpiresAt.UTC()
			conn.TokenExpiresAt = &expires
		}
		if err := e.putCredential(sys, conn, credentialJSON); err != nil {
			return nil, false, err
		}
		if createErr := e.Store.CreateConnection(sys, conn); createErr != nil {
			_ = e.deleteCredential(sys, conn)
			return nil, false, createErr
		}
		return conn, true, nil
	}
	if err := e.putCredential(sys, conn, credentialJSON); err != nil {
		return nil, false, err
	}
	emitConnected := conn.Status != models.StatusActive
	fields := map[string]any{
		"provider_scopes":      string(scopeRaw),
		"status":               models.StatusActive,
		"last_error_code":      "",
		"verified_at":          conn.VerifiedAt,
		"backfill_window_days": stateRow.BackfillWindowDays,
	}
	if tokens.ExpiresAt.IsZero() {
		fields["token_expires_at"] = nil
		conn.TokenExpiresAt = nil
	} else {
		expires := tokens.ExpiresAt.UTC()
		fields["token_expires_at"] = expires
		conn.TokenExpiresAt = &expires
	}
	if conn.VerifiedAt == nil {
		fields["verified_at"] = now
		conn.VerifiedAt = &now
	}
	if updateErr := e.Store.UpdateConnection(sys, conn.ID, now, fields); updateErr != nil {
		return nil, false, updateErr
	}
	conn.ProviderScopes = string(scopeRaw)
	conn.Status = models.StatusActive
	conn.LastErrorCode = ""
	conn.BackfillWindowDays = stateRow.BackfillWindowDays
	return conn, emitConnected, nil
}

func (e *Engine) authorizedConnection(ctx context.Context, conn *models.Connection, actor Actor, scope string) error {
	if !actor.ServiceAccount {
		if actor.ProfileID != "" && actor.ProfileID == conn.ProfileID {
			return nil
		}
		return fmt.Errorf("%w: connection is not yours", ErrForbidden)
	}
	if strings.TrimSpace(actor.Subject) == "" {
		return fmt.Errorf("%w: service subject missing", ErrForbidden)
	}
	grants, err := e.Store.ActiveGrantsByConnection(e.sys(ctx, "authorize connection"), conn.ID)
	if err != nil {
		return err
	}
	for _, grant := range grants {
		if grant.OwnerSubject == actor.Subject && hasScope(grant.Scopes, scope) {
			return nil
		}
	}
	return fmt.Errorf("%w: no active grant for this consumer", ErrForbidden)
}

func (e *Engine) connectionForActor(ctx context.Context, connectionID string, actor Actor, scope string) (*models.Connection, error) {
	if strings.TrimSpace(connectionID) == "" {
		return nil, fmt.Errorf("%w: connection_id is required", ErrInvalid)
	}
	conn, err := e.Store.Connection(e.sys(ctx, "load connection"), connectionID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: connection not found", ErrNotFound)
		}
		return nil, err
	}
	if err := e.authorizedConnection(ctx, conn, actor, scope); err != nil {
		return nil, err
	}
	return conn, nil
}

func (e *Engine) ListConnections(ctx context.Context, actor Actor, profileID string, includeRevoked bool) ([]models.Connection, error) {
	target, err := e.resolveProfile(actor, profileID)
	if err != nil {
		return nil, err
	}
	rows, err := e.Store.ConnectionsByProfile(e.sys(ctx, "list connections"), target, includeRevoked)
	if err != nil {
		return nil, err
	}
	if !actor.ServiceAccount {
		return rows, nil
	}
	out := make([]models.Connection, 0, len(rows))
	for i := range rows {
		if err := e.authorizedConnection(ctx, &rows[i], actor, ScopeConnectionsRead); err == nil {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

func (e *Engine) GetConnection(ctx context.Context, actor Actor, connectionID string) (*models.Connection, error) {
	return e.connectionForActor(ctx, connectionID, actor, ScopeConnectionsRead)
}

func (e *Engine) PauseConnection(ctx context.Context, actor Actor, connectionID string) (*models.Connection, error) {
	conn, err := e.connectionForActor(ctx, connectionID, actor, ScopeConnectionsRead)
	if err != nil {
		return nil, err
	}
	if conn.Status == models.StatusPaused {
		return conn, nil
	}
	if conn.Status != models.StatusActive {
		return nil, fmt.Errorf("%w: only an active connection can be paused", ErrConflict)
	}
	now := e.now()
	if err := e.Store.UpdateConnection(e.sys(ctx, "pause connection"), conn.ID, now, map[string]any{"status": models.StatusPaused}); err != nil {
		return nil, err
	}
	conn.Status = models.StatusPaused
	e.addConnectionEvent(ctx, conn, models.EventConnectionPaused, fmt.Sprintf("%s:paused:%d", conn.ID, now.UnixNano()), map[string]any{"provider": conn.Provider}, now)
	return conn, nil
}

func (e *Engine) ResumeConnection(ctx context.Context, actor Actor, connectionID string) (*models.Connection, error) {
	conn, err := e.connectionForActor(ctx, connectionID, actor, ScopeConnectionsRead)
	if err != nil {
		return nil, err
	}
	if conn.Status == models.StatusActive {
		return conn, nil
	}
	if conn.Status != models.StatusPaused && conn.Status != models.StatusError {
		return nil, fmt.Errorf("%w: connection cannot be resumed", ErrConflict)
	}
	now := e.now()
	if err := e.Store.UpdateConnection(e.sys(ctx, "resume connection"), conn.ID, now, map[string]any{
		"status": models.StatusActive, "last_error_code": "",
	}); err != nil {
		return nil, err
	}
	conn.Status = models.StatusActive
	conn.LastErrorCode = ""
	e.addConnectionEvent(ctx, conn, models.EventConnectionResumed, fmt.Sprintf("%s:resumed:%d", conn.ID, now.UnixNano()), map[string]any{"provider": conn.Provider}, now)
	return conn, nil
}

func (e *Engine) DisconnectConnection(ctx context.Context, actor Actor, connectionID string) (*models.Connection, error) {
	conn, err := e.connectionForActor(ctx, connectionID, actor, ScopeConnectionsRead)
	if err != nil {
		return nil, err
	}
	if conn.Status == models.StatusRevoked {
		return conn, nil
	}
	now := e.now()
	sys := e.sys(ctx, "disconnect mailbox")
	if err := e.deleteCredential(sys, conn); err != nil {
		return nil, err
	}
	if err := e.Store.RevokeConnection(sys, conn.ID, now); err != nil {
		return nil, err
	}
	conn.Status = models.StatusRevoked
	conn.ImapConfig = ""
	conn.TokenExpiresAt = nil
	conn.SyncCursor = ""
	e.addConnectionEvent(ctx, conn, models.EventConnectionDisconnected, fmt.Sprintf("%s:disconnected:%d", conn.ID, now.UnixNano()), map[string]any{"provider": conn.Provider}, now)
	return conn, nil
}

func (e *Engine) ListGrants(ctx context.Context, actor Actor, profileID, connectionID string) ([]models.Grant, error) {
	if connectionID != "" {
		conn, err := e.connectionForActor(ctx, connectionID, actor, ScopeConnectionsRead)
		if err != nil {
			return nil, err
		}
		grants, err := e.Store.GrantsByConnection(e.sys(ctx, "list grants"), conn.ID)
		if err != nil {
			return nil, err
		}
		if actor.ServiceAccount {
			mine := make([]models.Grant, 0, len(grants))
			for _, g := range grants {
				if g.OwnerSubject == actor.Subject {
					mine = append(mine, g)
				}
			}
			return mine, nil
		}
		return grants, nil
	}
	target, err := e.resolveProfile(actor, profileID)
	if err != nil {
		return nil, err
	}
	all, err := e.Store.GrantsForProfile(e.sys(ctx, "list profile grants"), target)
	if err != nil {
		return nil, err
	}
	if !actor.ServiceAccount {
		return all, nil
	}
	// Service callers see only their own grants on connections they can read.
	out := make([]models.Grant, 0)
	for _, g := range all {
		if g.OwnerSubject != actor.Subject {
			continue
		}
		conn, cErr := e.Store.Connection(e.sys(ctx, "load grant connection"), g.ConnectionID)
		if cErr != nil {
			continue
		}
		if authErr := e.authorizedConnection(ctx, conn, actor, ScopeConnectionsRead); authErr != nil {
			continue
		}
		out = append(out, g)
	}
	return out, nil
}

func (e *Engine) RevokeGrant(ctx context.Context, actor Actor, grantID string) (*models.Grant, error) {
	if strings.TrimSpace(grantID) == "" {
		return nil, fmt.Errorf("%w: grant_id is required", ErrInvalid)
	}
	grant, err := e.Store.Grant(e.sys(ctx, "load grant"), grantID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: grant not found", ErrNotFound)
		}
		return nil, err
	}
	if actor.ServiceAccount {
		if grant.OwnerSubject != actor.Subject {
			return nil, fmt.Errorf("%w: grant belongs to another consumer", ErrForbidden)
		}
		conn, cErr := e.Store.Connection(e.sys(ctx, "load grant connection"), grant.ConnectionID)
		if cErr != nil {
			return nil, cErr
		}
		if authErr := e.authorizedConnection(ctx, conn, actor, ScopeConnectionsRead); authErr != nil {
			return nil, authErr
		}
	} else {
		conn, cErr := e.Store.Connection(e.sys(ctx, "load grant connection"), grant.ConnectionID)
		if cErr != nil {
			return nil, cErr
		}
		if actor.ProfileID == "" || actor.ProfileID != conn.ProfileID {
			return nil, fmt.Errorf("%w: connection is not yours", ErrForbidden)
		}
	}
	updated, err := e.Store.RevokeGrant(e.sys(ctx, "revoke grant"), grant.ID, e.now())
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: grant not found", ErrNotFound)
		}
		return nil, err
	}
	return updated, nil
}
