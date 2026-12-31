// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
//
// Package providers contains provider-specific OAuth, read-only sync and
// permissioned draft adapters. Nothing here knows about Stawi CV or any
// consumer's domain, and the service core never switches on a provider name.
package providers

import (
	"context"
	"strings"
	"time"
)

const (
	DirectionInbound  = "inbound"
	DirectionOutbound = "outbound"

	ScopeGmailRead = "https://www.googleapis.com/auth/gmail.readonly"
	// ScopeGmailDraft is the narrowest Gmail scope that can create drafts. It
	// also permits sending in Gmail, so this service never exposes a send RPC;
	// the user still reviews and sends drafts from their mail client.
	ScopeGmailDraft = "https://www.googleapis.com/auth/gmail.compose"

	ScopeMicrosoftRead = "offline_access User.Read Mail.Read"
	// ScopeMicrosoftDraft permits drafts but not sending (Mail.Send is separate).
	ScopeMicrosoftDraft = "offline_access User.Read Mail.ReadWrite"
)

// Capability is a provider feature bit.
type Capability uint8

const (
	CapabilityRead Capability = 1 << iota
	CapabilityDraft
	CapabilitySend
)

// Tokens is the OAuth token set returned by a provider.
type Tokens struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
	Scopes       []string
}

// Message is normalised provider metadata. BodyText is normally empty during
// metadata sync; providers fetch body content separately when requested.
type Message struct {
	ProviderMessageID string
	ThreadID          string
	Direction         string
	FromAddress       string
	ToAddresses       []string
	CcAddresses       []string
	Subject           string
	Snippet           string
	Labels            []string
	AttachmentCount   int
	ReceivedAt        time.Time
	Deleted           bool
	BodyText          string
}

// ListResult is one bounded provider sync page.
type ListResult struct {
	Messages   []Message
	NextCursor string
}

// ReplyRef describes the stored message a reply draft responds to.
type ReplyRef struct {
	ProviderMessageID string
	ThreadID          string
	FromAddress       string
	Subject           string
}

// DraftInput is a provider-neutral draft or reply-draft request.
type DraftInput struct {
	ToAddresses  []string
	CcAddresses  []string
	BccAddresses []string
	Subject      string
	BodyText     string
	InReplyTo    *ReplyRef
}

// DraftResult identifies the draft in the provider mailbox.
type DraftResult struct {
	ProviderDraftID   string
	ProviderMessageID string
	ThreadID          string
}

// DraftClient is implemented by providers that support creating drafts and
// reply drafts. It deliberately has no send operation; send is a separate
// capability and consent granted only to providers that implement Sender.
type DraftClient interface {
	CreateDraft(ctx context.Context, accessToken, mailboxAddress string, in DraftInput) (DraftResult, error)
	UpdateDraft(ctx context.Context, accessToken, mailboxAddress, providerDraftID string, in DraftInput) (DraftResult, error)
	DeleteDraft(ctx context.Context, accessToken, providerDraftID string) error
}

// Sender is reserved for a later, explicitly consented send capability. No
// v1 provider implements it.
type Sender interface {
	SendDraft(ctx context.Context, accessToken, providerDraftID string) error
}

// Provider is the read adapter implemented by each mail provider.
type Provider interface {
	// Name is the stable provider identifier stored on connections.
	Name() string
	// Capabilities reports which operations this adapter supports.
	Capabilities() Capability
	// ScopesFor returns the provider scopes required for the requested
	// capabilities. Capabilities outside this provider's support return nil.
	ScopesFor(caps Capability) []string
	// GrantSupports reports whether a granted provider scope set covers caps.
	GrantSupports(granted []string, caps Capability) bool
	// AuthURL builds the provider consent URL with S256 PKCE for caps.
	AuthURL(state, codeChallenge, loginHint string, caps Capability) string
	// Exchange trades an authorization code for tokens using the PKCE verifier.
	Exchange(ctx context.Context, code, codeVerifier string) (Tokens, error)
	// Refresh exchanges a refresh token for a fresh token set.
	Refresh(ctx context.Context, refreshToken string) (Tokens, error)
	// Profile returns the connected address (email) for the token.
	Profile(ctx context.Context, accessToken string) (string, error)
	// ListMessages fetches message metadata since the supplied time (or cursor).
	ListMessages(ctx context.Context, accessToken, cursor string, since time.Time, limit int) (ListResult, error)
	// FetchBody fetches the text body of one message on explicit request.
	FetchBody(ctx context.Context, accessToken, providerMessageID string) (string, error)
}

// SplitScopes turns a provider scope response into a normalised set. Providers
// return scopes space-separated; tests may pass duplicates.
func SplitScopes(raw string) []string {
	out := make([]string, 0)
	seen := make(map[string]struct{})
	for _, scope := range strings.Fields(raw) {
		lower := strings.ToLower(strings.TrimSpace(scope))
		if lower == "" {
			continue
		}
		if _, dup := seen[lower]; dup {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, scope)
	}
	return out
}

// HasScope reports whether granted contains scope (case-insensitive).
func HasScope(granted []string, scope string) bool {
	scope = strings.ToLower(strings.TrimSpace(scope))
	for _, item := range granted {
		if strings.ToLower(strings.TrimSpace(item)) == scope {
			return true
		}
	}
	return false
}
