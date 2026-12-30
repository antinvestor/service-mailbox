// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
//
// Package providers contains provider-specific OAuth and read-only sync
// adapters. Nothing here knows about Stawi CV or any consumer's domain.
package providers

import (
	"context"
	"time"
)

const (
	DirectionInbound  = "inbound"
	DirectionOutbound = "outbound"

	ScopeGmail     = "https://www.googleapis.com/auth/gmail.readonly"
	ScopeMicrosoft = "offline_access User.Read Mail.Read"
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

// Provider is the read-only adapter implemented by each mail provider.
type Provider interface {
	// Name is the stable provider identifier stored on connections.
	Name() string
	// AuthURL builds the provider consent URL with S256 PKCE.
	AuthURL(state, codeChallenge string, loginHint string) string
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
