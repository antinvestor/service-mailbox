// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
//
// Package mailbox is the small consumer client for the shared Mailbox Service.
// Consumers request an explicit user grant, then read the granted message
// stream or fetch a message body through the service.
package mailbox

import (
	"context"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	mailboxv1 "github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1"
	"github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1/mailboxv1connect"
)

// Config points one consumer backend at the shared Mailbox Service.
type Config struct {
	BaseURL string
	// AuthToken is the consumer service's bearer token. The grant created by
	// StartConnection is bound to that service subject.
	AuthToken string
	// ProfileID is the target user when a service acts on their behalf.
	ProfileID string
	// Consumer is the lowercase consumer name stored on the grant, e.g.
	// "stawi-cv".
	Consumer string
	// Purpose is shown with the user's consent.
	Purpose string
	// HTTP should already carry the client-level timeout.
	HTTP *http.Client
}

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (b *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

// Client calls MailboxService and MailboxSyncService.
type Client struct {
	cfg   Config
	api   mailboxv1connect.MailboxServiceClient
	syncs mailboxv1connect.MailboxSyncServiceClient
}

// New builds a client with a bearer token transport when configured.
func New(cfg Config) *Client {
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	httpClient := cfg.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	if cfg.AuthToken != "" {
		copied := *httpClient
		base := copied.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		copied.Transport = &bearerTransport{base: base, token: cfg.AuthToken}
		httpClient = &copied
	}
	conn := connect.NewClient(connecthttp.NewTransport(httpClient, cfg.BaseURL))
	return &Client{
		cfg:   cfg,
		api:   mailboxv1connect.NewMailboxServiceClient(conn),
		syncs: mailboxv1connect.NewMailboxSyncServiceClient(conn),
	}
}

// StartConnection begins Google/Microsoft OAuth or creates a forwarding alias.
// The returned AuthorizationUrl is sent to the user's browser; the callback is
// handled by the Mailbox Service and redirects to return_url.
func (c *Client) StartConnection(ctx context.Context, provider mailboxv1.Provider, returnURL string) (*mailboxv1.StartConnectionResponse, error) {
	return c.api.StartConnection(ctx, &mailboxv1.StartConnectionRequest{
		Provider:  provider,
		ReturnUrl: returnURL,
		Consumer:  c.cfg.Consumer,
		Purpose:   c.cfg.Purpose,
		ProfileId: c.cfg.ProfileID,
	})
}

// ConnectImap connects an app-password IMAP/SMTP mailbox. It fills the caller's
// configured profile/consumer/purpose defaults when the request leaves them
// empty. Passwords are write-only and never returned by the service.
func (c *Client) ConnectImap(ctx context.Context, req *mailboxv1.ConnectImapRequest) (*mailboxv1.ConnectImapResponse, error) {
	if req == nil {
		req = &mailboxv1.ConnectImapRequest{}
	}
	if req.GetProfileId() == "" {
		req.ProfileId = c.cfg.ProfileID
	}
	if req.GetConsumer() == "" {
		req.Consumer = c.cfg.Consumer
	}
	if req.GetPurpose() == "" {
		req.Purpose = c.cfg.Purpose
	}
	return c.api.ConnectImap(ctx, req)
}

// UpdateImapCredentials rotates server settings or app passwords for an IMAP
// connection. Empty fields keep their current values.
func (c *Client) UpdateImapCredentials(ctx context.Context, req *mailboxv1.UpdateImapCredentialsRequest) (*mailboxv1.UpdateImapCredentialsResponse, error) {
	if req == nil {
		req = &mailboxv1.UpdateImapCredentialsRequest{}
	}
	return c.api.UpdateImapCredentials(ctx, req)
}

func (c *Client) ListConnections(ctx context.Context, includeRevoked bool) (*mailboxv1.ListConnectionsResponse, error) {
	return c.api.ListConnections(ctx, &mailboxv1.ListConnectionsRequest{
		ProfileId: c.cfg.ProfileID, IncludeRevoked: includeRevoked,
	})
}

func (c *Client) PauseConnection(ctx context.Context, connectionID string) (*mailboxv1.PauseConnectionResponse, error) {
	return c.api.PauseConnection(ctx, &mailboxv1.PauseConnectionRequest{ConnectionId: connectionID})
}

func (c *Client) ResumeConnection(ctx context.Context, connectionID string) (*mailboxv1.ResumeConnectionResponse, error) {
	return c.api.ResumeConnection(ctx, &mailboxv1.ResumeConnectionRequest{ConnectionId: connectionID})
}

func (c *Client) DisconnectConnection(ctx context.Context, connectionID string) (*mailboxv1.DisconnectConnectionResponse, error) {
	return c.api.DisconnectConnection(ctx, &mailboxv1.DisconnectConnectionRequest{ConnectionId: connectionID})
}

func (c *Client) ListGrants(ctx context.Context, connectionID string) (*mailboxv1.ListGrantsResponse, error) {
	return c.api.ListGrants(ctx, &mailboxv1.ListGrantsRequest{
		ProfileId: c.cfg.ProfileID, ConnectionId: connectionID,
	})
}

func (c *Client) RevokeGrant(ctx context.Context, grantID string) (*mailboxv1.RevokeGrantResponse, error) {
	return c.api.RevokeGrant(ctx, &mailboxv1.RevokeGrantRequest{GrantId: grantID})
}

// ListEvents pulls ordered events after the sequence cursor. Consumers should
// persist NextSequence and advance only after processing a page.
func (c *Client) ListEvents(ctx context.Context, connectionID string, afterSequence int64, limit int32) (*mailboxv1.ListEventsResponse, error) {
	return c.api.ListEvents(ctx, &mailboxv1.ListEventsRequest{
		ProfileId: c.cfg.ProfileID, ConnectionId: connectionID,
		AfterSequence: afterSequence, Limit: limit,
	})
}

func (c *Client) ListMessages(ctx context.Context, connectionIDs []string, limit int32, cursor string) (*mailboxv1.ListMessagesResponse, error) {
	return c.api.ListMessages(ctx, &mailboxv1.ListMessagesRequest{
		ProfileId: c.cfg.ProfileID, ConnectionIds: connectionIDs, Limit: limit, Cursor: cursor,
	})
}

// GetMessage returns message metadata. Set includeBody only when the consumer
// needs content for its domain; the service fetches and caches it briefly.
func (c *Client) GetMessage(ctx context.Context, messageID string, includeBody bool) (*mailboxv1.GetMessageResponse, error) {
	return c.api.GetMessage(ctx, &mailboxv1.GetMessageRequest{MessageId: messageID, IncludeBody: includeBody})
}

// CreateDraft creates a provider-side draft or reply draft. The consumer must
// hold mailbox.drafts.write for the connection; the service never sends drafts.
func (c *Client) CreateDraft(
	ctx context.Context,
	connectionID string,
	to, cc, bcc []string,
	subject, bodyText, inReplyToMessageID string,
	replyAll bool,
	idempotencyKey string,
) (*mailboxv1.CreateDraftResponse, error) {
	return c.api.CreateDraft(ctx, &mailboxv1.CreateDraftRequest{
		ProfileId:          c.cfg.ProfileID,
		ConnectionId:       connectionID,
		ToAddresses:        to,
		CcAddresses:        cc,
		BccAddresses:       bcc,
		Subject:            subject,
		BodyText:           bodyText,
		InReplyToMessageId: inReplyToMessageID,
		ReplyAll:           replyAll,
		IdempotencyKey:     idempotencyKey,
	})
}

func (c *Client) UpdateDraft(
	ctx context.Context,
	draftID string,
	to, cc, bcc []string,
	subject, bodyText string,
) (*mailboxv1.UpdateDraftResponse, error) {
	return c.api.UpdateDraft(ctx, &mailboxv1.UpdateDraftRequest{
		DraftId:      draftID,
		ToAddresses:  to,
		CcAddresses:  cc,
		BccAddresses: bcc,
		Subject:      subject,
		BodyText:     bodyText,
	})
}

func (c *Client) DeleteDraft(ctx context.Context, draftID string) (*mailboxv1.DeleteDraftResponse, error) {
	return c.api.DeleteDraft(ctx, &mailboxv1.DeleteDraftRequest{DraftId: draftID})
}

func (c *Client) ListDrafts(ctx context.Context, connectionID string, limit int32) (*mailboxv1.ListDraftsResponse, error) {
	return c.api.ListDrafts(ctx, &mailboxv1.ListDraftsRequest{
		ProfileId: c.cfg.ProfileID, ConnectionId: connectionID, Limit: limit,
	})
}

func (c *Client) ExportProfileData(ctx context.Context) (*mailboxv1.ExportProfileDataResponse, error) {
	return c.api.ExportProfileData(ctx, &mailboxv1.ExportProfileDataRequest{ProfileId: c.cfg.ProfileID})
}

func (c *Client) DeleteProfileData(ctx context.Context) (*mailboxv1.DeleteProfileDataResponse, error) {
	return c.api.DeleteProfileData(ctx, &mailboxv1.DeleteProfileDataRequest{ProfileId: c.cfg.ProfileID})
}

// RunSync is used by a scheduled job runner or provider webhook worker. Normal
// consumers never call it.
func (c *Client) RunSync(ctx context.Context, connectionID string, limit int32) (*mailboxv1.RunSyncResponse, error) {
	return c.syncs.RunSync(ctx, &mailboxv1.RunSyncRequest{ConnectionId: connectionID, Limit: limit})
}
