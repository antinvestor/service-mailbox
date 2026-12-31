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
}

// Engine contains all mailbox business rules. It knows no consumer domain.
type Engine struct {
	Store     *repository.Store
	Crypto    *Crypto
	Providers map[string]providers.Provider
	Emitter   Emitter
	Now       func() time.Time
	Config    Config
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
	accessCipher, encryptErr := e.Crypto.Encrypt(tokens.AccessToken)
	if encryptErr != nil {
		return "", encryptErr
	}
	refreshCipher, encryptRefreshErr := e.Crypto.Encrypt(tokens.RefreshToken)
	if encryptRefreshErr != nil {
		return "", encryptRefreshErr
	}
	scopeRaw, _ := json.Marshal(tokens.Scopes)
	if len(tokens.Scopes) == 0 {
		scopeRaw = []byte("[]")
	}
	sys := e.sys(ctx, "complete oauth connection")
	conn, emitConnected, upsertErr := e.upsertOAuthConnection(sys, stateRow, address, tokens, accessCipher, refreshCipher, scopeRaw, now)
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
	accessCipher, refreshCipher string,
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
			AccessTokenCipher:  accessCipher,
			RefreshTokenCipher: refreshCipher,
			VerifiedAt:         &now,
		}
		if !tokens.ExpiresAt.IsZero() {
			expires := tokens.ExpiresAt.UTC()
			conn.TokenExpiresAt = &expires
		}
		if createErr := e.Store.CreateConnection(sys, conn); createErr != nil {
			return nil, false, createErr
		}
		return conn, true, nil
	}
	emitConnected := conn.Status != models.StatusActive
	fields := map[string]any{
		"access_token_cipher":  accessCipher,
		"provider_scopes":      string(scopeRaw),
		"status":               models.StatusActive,
		"last_error_code":      "",
		"verified_at":          conn.VerifiedAt,
		"backfill_window_days": stateRow.BackfillWindowDays,
	}
	if refreshCipher != "" {
		fields["refresh_token_cipher"] = refreshCipher
		conn.RefreshTokenCipher = refreshCipher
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
	conn.AccessTokenCipher = accessCipher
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
	if err := e.Store.RevokeConnection(e.sys(ctx, "disconnect mailbox"), conn.ID, now); err != nil {
		return nil, err
	}
	conn.Status = models.StatusRevoked
	conn.AccessTokenCipher = ""
	conn.RefreshTokenCipher = ""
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
