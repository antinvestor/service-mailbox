// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

type MessagePage struct {
	Messages   []models.Message
	NextCursor string
}

type EventPage struct {
	Events       []models.Event
	NextSequence int64
}

type ForwardingIngestInput struct {
	ForwardingAddress string
	ProviderMessageID string
	ThreadID          string
	FromAddress       string
	ToAddresses       []string
	CcAddresses       []string
	Subject           string
	Snippet           string
	BodyText          string
	ReceivedAt        time.Time
	MessageID         string
}

type ExportResult struct {
	ProfileID   string
	Connections []models.Connection
	Grants      []models.Grant
	Messages    []models.Message
	Drafts      []models.Draft
	Events      []models.Event
}

type messageCursor struct {
	ReceivedAt string `json:"r"`
	ID         string `json:"id"`
}

func encodeMessageCursor(msg models.Message) string {
	raw, _ := json.Marshal(messageCursor{ReceivedAt: msg.ReceivedAt.UTC().Format(time.RFC3339Nano), ID: msg.ID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeMessageCursor(cursor string) (*time.Time, string, error) {
	if strings.TrimSpace(cursor) == "" {
		return nil, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid cursor", ErrInvalid)
	}
	var parsed messageCursor
	if unmarshalErr := json.Unmarshal(raw, &parsed); unmarshalErr != nil {
		return nil, "", fmt.Errorf("%w: invalid cursor", ErrInvalid)
	}
	when, err := time.Parse(time.RFC3339Nano, parsed.ReceivedAt)
	if err != nil || parsed.ID == "" {
		return nil, "", fmt.Errorf("%w: invalid cursor", ErrInvalid)
	}
	return &when, parsed.ID, nil
}

func (e *Engine) targetProfileForRead(ctx context.Context, actor Actor, requested string, connectionIDs []string) (string, error) {
	if strings.TrimSpace(requested) == "" && actor.ServiceAccount && len(connectionIDs) > 0 {
		conn, err := e.Store.Connection(e.sys(ctx, "resolve connection profile"), strings.TrimSpace(connectionIDs[0]))
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return "", fmt.Errorf("%w: connection not found", ErrNotFound)
			}
			return "", err
		}
		return conn.ProfileID, nil
	}
	return e.resolveProfile(actor, requested)
}

func (e *Engine) authorizedConnections(ctx context.Context, actor Actor, profileID string, requestedIDs []string, scope string) ([]models.Connection, error) {
	if len(requestedIDs) > 0 {
		out := make([]models.Connection, 0, len(requestedIDs))
		for _, rawID := range requestedIDs {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			conn, err := e.Store.Connection(e.sys(ctx, "load connection"), id)
			if err != nil {
				if errors.Is(err, repository.ErrNotFound) {
					return nil, fmt.Errorf("%w: connection not found", ErrNotFound)
				}
				return nil, err
			}
			if conn.ProfileID != profileID {
				continue
			}
			if err := e.authorizedConnection(ctx, conn, actor, scope); err != nil {
				continue
			}
			out = append(out, *conn)
		}
		return out, nil
	}
	rows, err := e.Store.ConnectionsByProfile(e.sys(ctx, "list connections for access"), profileID, false)
	if err != nil {
		return nil, err
	}
	out := make([]models.Connection, 0, len(rows))
	for i := range rows {
		if err := e.authorizedConnection(ctx, &rows[i], actor, scope); err == nil {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

func (e *Engine) ListMessages(ctx context.Context, actor Actor, profileID string, connectionIDs []string, limit int, cursor string) (*MessagePage, error) {
	target, err := e.targetProfileForRead(ctx, actor, profileID, connectionIDs)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	before, beforeID, err := decodeMessageCursor(cursor)
	if err != nil {
		return nil, err
	}
	conns, err := e.authorizedConnections(ctx, actor, target, connectionIDs, ScopeMessagesRead)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(conns))
	for _, conn := range conns {
		ids = append(ids, conn.ID)
	}
	rows, err := e.Store.ListMessagesByConnections(e.sys(ctx, "list messages"), ids, before, beforeID, limit)
	if err != nil {
		return nil, err
	}
	page := &MessagePage{Messages: rows}
	if len(rows) == limit && len(rows) > 0 {
		page.NextCursor = encodeMessageCursor(rows[len(rows)-1])
	}
	return page, nil
}

// GetMessage returns a message and, on explicit request, its decrypted body
// fetched from the provider only when the short-lived cache is cold.
func (e *Engine) GetMessage(ctx context.Context, actor Actor, messageID string, includeBody bool) (*models.Message, string, error) {
	if strings.TrimSpace(messageID) == "" {
		return nil, "", fmt.Errorf("%w: message_id is required", ErrInvalid)
	}
	msg, err := e.Store.Message(e.sys(ctx, "load message"), messageID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, "", fmt.Errorf("%w: message not found", ErrNotFound)
		}
		return nil, "", err
	}
	conn, err := e.Store.Connection(e.sys(ctx, "load message connection"), msg.ConnectionID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, "", fmt.Errorf("%w: connection not found", ErrNotFound)
		}
		return nil, "", err
	}
	if authErr := e.authorizedConnection(ctx, conn, actor, ScopeMessagesRead); authErr != nil {
		return nil, "", authErr
	}
	if !includeBody {
		return msg, "", nil
	}
	now := e.now()
	if msg.BodyCipher != "" && (msg.BodyExpiresAt == nil || msg.BodyExpiresAt.After(now)) {
		body, decErr := e.Crypto.Decrypt(msg.BodyCipher)
		if decErr != nil {
			return nil, "", decErr
		}
		return msg, body, nil
	}
	if conn.Provider == models.ProviderForwarding || conn.Status != models.StatusActive {
		return msg, "", nil
	}
	prov, ok := e.provider(conn.Provider)
	if !ok {
		return msg, "", nil
	}
	accessToken, _, err := e.accessTokenFor(ctx, conn)
	if err != nil {
		return nil, "", err
	}
	body, err := prov.FetchBody(ctx, accessToken, msg.ProviderMessageID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: body fetch failed", ErrProvider)
	}
	if body == "" {
		return msg, "", nil
	}
	cipher, err := e.Crypto.Encrypt(body)
	if err != nil {
		return nil, "", err
	}
	expires := now.Add(e.bodyTTL())
	if err := e.Store.SetMessageBodyCache(e.sys(ctx, "cache message body"), msg.ID, cipher, expires, now); err != nil {
		return nil, "", err
	}
	msg.BodyCipher = cipher
	msg.BodyExpiresAt = &expires
	return msg, body, nil
}

func (e *Engine) ListThreadMessages(ctx context.Context, actor Actor, connectionID, threadID string, limit int) ([]models.Message, error) {
	if strings.TrimSpace(threadID) == "" {
		return nil, fmt.Errorf("%w: thread_id is required", ErrInvalid)
	}
	conn, err := e.connectionForActor(ctx, connectionID, actor, ScopeMessagesRead)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	return e.Store.ListMessagesByThread(e.sys(ctx, "list thread messages"), conn.ID, threadID, limit)
}

func (e *Engine) ListEvents(ctx context.Context, actor Actor, profileID, connectionID string, afterSequence int64, limit int) (*EventPage, error) {
	var requested []string
	if strings.TrimSpace(connectionID) != "" {
		requested = []string{connectionID}
	}
	target, err := e.targetProfileForRead(ctx, actor, profileID, requested)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if afterSequence < 0 {
		afterSequence = 0
	}
	var conns []models.Connection
	if strings.TrimSpace(connectionID) != "" {
		conn, cErr := e.connectionForActor(ctx, connectionID, actor, ScopeEventsConsume)
		if cErr != nil {
			return nil, cErr
		}
		if conn.ProfileID != target {
			return nil, fmt.Errorf("%w: connection not found", ErrNotFound)
		}
		conns = []models.Connection{*conn}
	} else {
		rows, cErr := e.Store.ConnectionsByProfile(e.sys(ctx, "list event connections"), target, true)
		if cErr != nil {
			return nil, cErr
		}
		conns = make([]models.Connection, 0, len(rows))
		for i := range rows {
			if authErr := e.authorizedConnection(ctx, &rows[i], actor, ScopeEventsConsume); authErr == nil {
				conns = append(conns, rows[i])
			}
		}
	}
	ids := make([]string, 0, len(conns))
	for _, conn := range conns {
		ids = append(ids, conn.ID)
	}
	rows, err := e.Store.EventsByProfile(e.sys(ctx, "list events"), target, ids, afterSequence, limit)
	if err != nil {
		return nil, err
	}
	next := afterSequence
	if len(rows) > 0 {
		next = rows[len(rows)-1].Sequence
	}
	return &EventPage{Events: rows, NextSequence: next}, nil
}

// IngestForwardingMessage consumes one verified forwarded message. The
// caller is an internal forwarding bridge; the alias token identifies the
// connection. It is idempotent by message ID.
func (e *Engine) IngestForwardingMessage(ctx context.Context, in ForwardingIngestInput) (*models.Message, bool, error) {
	address := strings.ToLower(strings.TrimSpace(in.ForwardingAddress))
	from := strings.ToLower(strings.TrimSpace(in.FromAddress))
	if address == "" {
		return nil, false, fmt.Errorf("%w: forwarding_address is required", ErrInvalid)
	}
	if from == "" {
		return nil, false, fmt.Errorf("%w: from_address is required", ErrInvalid)
	}
	sys := e.sys(ctx, "ingest forwarding message")
	conn, err := e.Store.FindConnectionByProviderAddress(sys, models.ProviderForwarding, address)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, false, fmt.Errorf("%w: forwarding address not found", ErrNotFound)
		}
		return nil, false, err
	}
	if conn.Status != models.StatusActive {
		return nil, false, fmt.Errorf("%w: connection is not active", ErrConflict)
	}
	now := e.now()
	receivedAt := in.ReceivedAt.UTC()
	if receivedAt.IsZero() {
		receivedAt = now
	}
	providerMessageID := strings.TrimSpace(in.ProviderMessageID)
	if providerMessageID == "" {
		providerMessageID = strings.TrimSpace(in.MessageID)
	}
	if providerMessageID == "" {
		providerMessageID = repository.NewID()
	}
	threadID := strings.TrimSpace(in.ThreadID)
	if threadID == "" {
		threadID = providerMessageID
	}
	to := make([]string, 0, len(in.ToAddresses))
	for _, addr := range in.ToAddresses {
		if trimmed := strings.ToLower(strings.TrimSpace(addr)); trimmed != "" {
			to = append(to, trimmed)
		}
	}
	if len(to) == 0 {
		to = append(to, conn.Address)
	}
	cc := make([]string, 0, len(in.CcAddresses))
	for _, addr := range in.CcAddresses {
		if trimmed := strings.ToLower(strings.TrimSpace(addr)); trimmed != "" {
			cc = append(cc, trimmed)
		}
	}
	body := in.BodyText
	snippet := strings.TrimSpace(in.Snippet)
	if snippet == "" {
		snippet = deriveSnippet(body)
	}
	toJSON, _ := json.Marshal(to)
	ccJSON, _ := json.Marshal(cc)
	labelJSON, _ := json.Marshal([]string{"forwarding"})
	bodyCipher := ""
	var bodyExpires *time.Time
	if body != "" {
		cipher, encErr := e.Crypto.Encrypt(body)
		if encErr != nil {
			return nil, false, encErr
		}
		expires := now.Add(e.bodyTTL())
		bodyCipher = cipher
		bodyExpires = &expires
	}
	row := models.Message{
		ProviderMessageID: providerMessageID,
		ThreadID:          threadID,
		Direction:         models.DirectionInbound,
		FromAddress:       from,
		ToAddresses:       string(toJSON),
		CcAddresses:       string(ccJSON),
		Subject:           strings.TrimSpace(in.Subject),
		Snippet:           snippet,
		Labels:            string(labelJSON),
		AttachmentCount:   0,
		ReceivedAt:        receivedAt,
		BodyCipher:        bodyCipher,
		BodyExpiresAt:     bodyExpires,
	}
	result, err := e.Store.ApplySyncMessages(sys, conn, []models.Message{row}, now)
	if err != nil {
		return nil, false, err
	}
	for i := range result.Events {
		e.publishEvent(ctx, &result.Events[i])
	}
	if conn.VerifiedAt == nil {
		if updateErr := e.Store.UpdateConnection(sys, conn.ID, now, map[string]any{"verified_at": now}); updateErr != nil {
			return nil, false, updateErr
		}
	}
	stored, err := e.Store.MessageByProviderID(sys, conn.ID, providerMessageID)
	if err != nil {
		return nil, false, err
	}
	return stored, result.Inserted == 0, nil
}

func (e *Engine) ExportProfileData(ctx context.Context, actor Actor, profileID string) (*ExportResult, error) {
	target, err := e.resolveProfile(actor, profileID)
	if err != nil {
		return nil, err
	}
	sys := e.sys(ctx, "export mailbox profile")
	connections, err := e.Store.ConnectionsByProfile(sys, target, true)
	if err != nil {
		return nil, err
	}
	grants, err := e.Store.GrantsForProfile(sys, target)
	if err != nil {
		return nil, err
	}
	messages, err := e.Store.AllMessagesByProfile(sys, target, 10000)
	if err != nil {
		return nil, err
	}
	for i := range connections {
		// Never export provider credentials or refresh state. Non-secret
		// IMAP server settings stay on the connection; passwords and tokens
		// live only in the Settings Service.
		connections[i].TokenExpiresAt = nil
	}
	for i := range messages {
		// Export metadata and derived signals; never export the transient body cache or tokens.
		messages[i].BodyCipher = ""
		messages[i].BodyExpiresAt = nil
	}
	drafts, err := e.Store.AllDraftsByProfile(sys, target, 10000)
	if err != nil {
		return nil, err
	}
	for i := range drafts {
		drafts[i].BodyCipher = ""
	}
	events, err := e.Store.AllEventsByProfile(sys, target, 10000)
	if err != nil {
		return nil, err
	}
	return &ExportResult{
		ProfileID: target, Connections: connections, Grants: grants,
		Messages: messages, Drafts: drafts, Events: events,
	}, nil
}

func (e *Engine) DeleteProfileData(ctx context.Context, actor Actor, profileID string) (repository.DeleteCounts, error) {
	target, err := e.resolveProfile(actor, profileID)
	if err != nil {
		return repository.DeleteCounts{}, err
	}
	sys := e.sys(ctx, "erase mailbox profile")
	connections, err := e.Store.ConnectionsByProfile(sys, target, true)
	if err != nil {
		return repository.DeleteCounts{}, err
	}
	// Delete the secret settings first: if the Settings Service cannot erase
	// them, keep the local rows so the caller can retry and nothing is left
	// orphaned. Deleting an absent credential is idempotent.
	for i := range connections {
		if err = e.deleteCredential(sys, &connections[i]); err != nil {
			return repository.DeleteCounts{}, err
		}
	}
	return e.Store.DeleteProfileData(sys, target)
}

func deriveSnippet(body string) string {
	collapsed := strings.Join(strings.Fields(body), " ")
	runes := []rune(collapsed)
	if len(runes) > 240 {
		return string(runes[:240])
	}
	return collapsed
}
