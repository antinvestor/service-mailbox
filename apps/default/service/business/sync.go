// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/providers"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

type SyncSummary struct {
	Connections     int32
	MessagesAdded   int32
	MessagesUpdated int32
	EventsPublished int32
	Errors          []string
}

// RunSync runs a bounded provider sync pass and retries unpublished outbox
// events. Scheduling is external (a Trustage workflow or job runner).
func (e *Engine) RunSync(ctx context.Context, connectionID string, limit int) (*SyncSummary, error) {
	sys := e.sys(ctx, "run mailbox sync")
	now := e.now()
	summary := &SyncSummary{}
	if _, err := e.Store.ClearExpiredMessageBodies(sys, now); err != nil {
		summary.Errors = append(summary.Errors, "body cache cleanup failed")
	}

	var connections []models.Connection
	if strings.TrimSpace(connectionID) != "" {
		conn, err := e.Store.Connection(sys, strings.TrimSpace(connectionID))
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return nil, fmt.Errorf("%w: connection not found", ErrNotFound)
			}
			return nil, err
		}
		if conn.Status != models.StatusActive {
			return nil, fmt.Errorf("%w: connection is not active", ErrConflict)
		}
		connections = []models.Connection{*conn}
	} else {
		if limit <= 0 {
			limit = e.syncBatchLimit()
		}
		if limit > 200 {
			limit = 200
		}
		rows, err := e.Store.ActiveConnectionsDue(sys, now, e.syncInterval(), limit)
		if err != nil {
			return nil, err
		}
		connections = rows
	}

	for i := range connections {
		conn := connections[i]
		summary.Connections++
		added, updated, syncErr := e.syncConnection(sys, &conn, now)
		if syncErr != nil {
			summary.Errors = append(summary.Errors, conn.ID+": "+syncErr.Error())
			continue
		}
		summary.MessagesAdded += int32(added)
		summary.MessagesUpdated += int32(updated)
	}
	summary.EventsPublished = int32(e.PublishPending(ctx, 200))
	return summary, nil
}

func (e *Engine) syncConnection(ctx context.Context, conn *models.Connection, now time.Time) (int, int, error) {
	prov, ok := e.provider(conn.Provider)
	if !ok {
		e.markConnectionError(ctx, conn, now, models.StatusActive, "unsupported_provider")
		return 0, 0, fmt.Errorf("unsupported provider")
	}
	accessToken, conn, err := e.accessTokenFor(ctx, conn)
	if err != nil {
		// accessTokenFor records the connection error/status.
		return 0, 0, err
	}
	since := now.AddDate(0, 0, -conn.BackfillWindowDays)
	if conn.BackfillWindowDays <= 0 {
		since = now.AddDate(0, 0, -e.defaultBackfill())
	}
	if conn.LastSyncAt != nil {
		since = conn.LastSyncAt.Add(-e.syncOverlap())
	}
	result, err := prov.ListMessages(ctx, accessToken, conn.SyncCursor, since, e.syncMaxMessages())
	if err != nil {
		status := models.StatusActive
		code := "provider_sync_failed"
		var httpErr *providers.StatusError
		if errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden) {
			status = models.StatusError
			code = "provider_auth_rejected"
		}
		e.markConnectionError(ctx, conn, now, status, code)
		return 0, 0, fmt.Errorf("provider sync failed")
	}

	rows := make([]models.Message, 0, len(result.Messages))
	for _, pm := range result.Messages {
		if strings.TrimSpace(pm.ProviderMessageID) == "" {
			continue
		}
		direction := models.DirectionInbound
		if pm.Direction == providers.DirectionOutbound || strings.EqualFold(strings.TrimSpace(pm.FromAddress), strings.TrimSpace(conn.Address)) {
			direction = models.DirectionOutbound
		}
		toJSON, _ := json.Marshal(nonNilStrings(pm.ToAddresses))
		ccJSON, _ := json.Marshal(nonNilStrings(pm.CcAddresses))
		labels := pm.Labels
		if labels == nil {
			labels = []string{}
		}
		labelsJSON, _ := json.Marshal(labels)
		receivedAt := pm.ReceivedAt.UTC()
		if receivedAt.IsZero() {
			receivedAt = now
		}
		row := models.Message{
			ProviderMessageID: strings.TrimSpace(pm.ProviderMessageID),
			ThreadID:          strings.TrimSpace(pm.ThreadID),
			Direction:         direction,
			FromAddress:       strings.ToLower(strings.TrimSpace(pm.FromAddress)),
			ToAddresses:       string(toJSON),
			CcAddresses:       string(ccJSON),
			Subject:           pm.Subject,
			Snippet:           pm.Snippet,
			Labels:            string(labelsJSON),
			AttachmentCount:   pm.AttachmentCount,
			ReceivedAt:        receivedAt,
			IsDeleted:         pm.Deleted,
		}
		if pm.BodyText != "" {
			cipher, encErr := e.Crypto.Encrypt(pm.BodyText)
			if encErr == nil {
				expires := now.Add(e.bodyTTL())
				row.BodyCipher = cipher
				row.BodyExpiresAt = &expires
			}
		}
		rows = append(rows, row)
	}
	applied, err := e.Store.ApplySyncMessages(ctx, conn, rows, now)
	if err != nil {
		e.markConnectionError(ctx, conn, now, models.StatusActive, "store_failed")
		return 0, 0, fmt.Errorf("store sync messages failed")
	}
	for i := range applied.Events {
		e.publishEvent(ctx, &applied.Events[i])
	}
	fields := map[string]any{
		"last_sync_at":    now,
		"last_error_code": "",
	}
	if strings.TrimSpace(result.NextCursor) != "" {
		fields["sync_cursor"] = result.NextCursor
		conn.SyncCursor = result.NextCursor
	}
	if err := e.Store.UpdateConnection(ctx, conn.ID, now, fields); err != nil {
		return applied.Inserted, applied.Updated, fmt.Errorf("update sync state failed")
	}
	conn.LastSyncAt = &now
	conn.LastErrorCode = ""
	return applied.Inserted, applied.Updated, nil
}

func (e *Engine) markConnectionError(ctx context.Context, conn *models.Connection, now time.Time, status, code string) {
	fields := map[string]any{"last_error_code": code}
	if status != "" && status != conn.Status {
		fields["status"] = status
		conn.Status = status
	}
	if err := e.Store.UpdateConnection(e.sys(ctx, "mark connection error"), conn.ID, now, fields); err != nil {
		_ = err
	}
	conn.LastErrorCode = code
}

// accessTokenFor decrypts the access token and refreshes it when near expiry.
func (e *Engine) accessTokenFor(ctx context.Context, conn *models.Connection) (string, *models.Connection, error) {
	now := e.now()
	access, err := e.Crypto.Decrypt(conn.AccessTokenCipher)
	if err != nil {
		return "", conn, fmt.Errorf("%w: stored token unreadable", ErrProvider)
	}
	expiring := access == "" || (conn.TokenExpiresAt != nil && !conn.TokenExpiresAt.After(now.Add(time.Minute)))
	if expiring && conn.RefreshTokenCipher != "" {
		refresh, decErr := e.Crypto.Decrypt(conn.RefreshTokenCipher)
		if decErr != nil || refresh == "" {
			e.markConnectionError(ctx, conn, now, models.StatusError, "auth_refresh_failed")
			return "", conn, fmt.Errorf("%w: refresh token unreadable", ErrProvider)
		}
		prov, ok := e.provider(conn.Provider)
		if !ok {
			e.markConnectionError(ctx, conn, now, models.StatusActive, "unsupported_provider")
			return "", conn, fmt.Errorf("%w: provider not configured", ErrProvider)
		}
		tokens, refreshErr := prov.Refresh(ctx, refresh)
		if refreshErr != nil {
			e.markConnectionError(ctx, conn, now, models.StatusError, "auth_refresh_failed")
			return "", conn, fmt.Errorf("%w: token refresh failed", ErrProvider)
		}
		accessCipher, encErr := e.Crypto.Encrypt(tokens.AccessToken)
		if encErr != nil {
			return "", conn, encErr
		}
		fields := map[string]any{"access_token_cipher": accessCipher}
		if !tokens.ExpiresAt.IsZero() {
			expires := tokens.ExpiresAt.UTC()
			fields["token_expires_at"] = expires
			conn.TokenExpiresAt = &expires
		} else {
			fields["token_expires_at"] = nil
			conn.TokenExpiresAt = nil
		}
		if tokens.RefreshToken != "" {
			refreshCipher, encRefreshErr := e.Crypto.Encrypt(tokens.RefreshToken)
			if encRefreshErr == nil {
				fields["refresh_token_cipher"] = refreshCipher
				conn.RefreshTokenCipher = refreshCipher
			}
		}
		if len(tokens.Scopes) > 0 {
			raw, _ := json.Marshal(tokens.Scopes)
			fields["provider_scopes"] = string(raw)
			conn.ProviderScopes = string(raw)
		}
		if err := e.Store.UpdateConnection(e.sys(ctx, "refresh mailbox token"), conn.ID, now, fields); err != nil {
			return "", conn, err
		}
		conn.AccessTokenCipher = accessCipher
		access = tokens.AccessToken
	}
	if access == "" {
		e.markConnectionError(ctx, conn, now, models.StatusError, "auth_refresh_failed")
		return "", conn, fmt.Errorf("%w: no access token", ErrProvider)
	}
	return access, conn, nil
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
