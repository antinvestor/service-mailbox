// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
//
// Store is plain GORM with explicit profile/connection predicates and
// idempotent constraints. Every decision that can race uses a conditional
// update or a unique index, never a row lock.
package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
)

var (
	ErrDuplicate = errors.New("duplicate")
	ErrNotFound  = errors.New("not found")
)

// Store is the mailbox database layer.
type Store struct {
	pool pool.Pool
}

// NewStore builds a store on a frame pool.
func NewStore(p pool.Pool) *Store { return &Store{pool: p} }

func NewID() string { return util.IDString() }

func (s *Store) fresh(ctx context.Context, readOnly bool) *gorm.DB {
	return s.pool.DB(ctx, readOnly).Session(&gorm.Session{NewDB: true})
}

func (s *Store) write(ctx context.Context) *gorm.DB { return s.fresh(ctx, false) }
func (s *Store) read(ctx context.Context) *gorm.DB  { return s.fresh(ctx, true) }

func isDup(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func miss(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return err
}

// ---- OAuth states ----

func (s *Store) CreateOAuthState(ctx context.Context, state *models.OAuthState) error {
	if err := s.write(ctx).Create(state).Error; err != nil {
		if isDup(err) {
			return ErrDuplicate
		}
		return fmt.Errorf("create oauth state: %w", err)
	}
	return nil
}

// ConsumeOAuthState atomically marks a live state consumed and returns it.
func (s *Store) ConsumeOAuthState(ctx context.Context, stateHash string, now time.Time) (*models.OAuthState, error) {
	row := &models.OAuthState{}
	if err := s.read(ctx).Where("state_hash = ? AND consumed_at IS NULL AND expires_at > ?", stateHash, now).First(row).Error; err != nil {
		return nil, miss(err)
	}
	tag := s.write(ctx).Exec(
		`UPDATE mailbox_oauth_states SET consumed_at = ?, modified_at = ?, version = version + 1
		 WHERE id = ? AND consumed_at IS NULL AND expires_at > ? AND deleted_at IS NULL`,
		now, now, row.ID, now,
	)
	if tag.Error != nil {
		return nil, fmt.Errorf("consume oauth state: %w", tag.Error)
	}
	if tag.RowsAffected != 1 {
		return nil, ErrNotFound
	}
	row.ConsumedAt = &now
	return row, nil
}

// ---- Connections ----

func (s *Store) CreateConnection(ctx context.Context, conn *models.Connection) error {
	if err := s.write(ctx).Create(conn).Error; err != nil {
		if isDup(err) {
			return ErrDuplicate
		}
		return fmt.Errorf("create connection: %w", err)
	}
	return nil
}

func (s *Store) Connection(ctx context.Context, id string) (*models.Connection, error) {
	row := &models.Connection{}
	if err := s.read(ctx).Where("id = ?", id).First(row).Error; err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) FindActiveConnectionByAddress(ctx context.Context, profileID, provider, address string) (*models.Connection, error) {
	row := &models.Connection{}
	err := s.read(ctx).
		Where("profile_id = ? AND provider = ? AND lower(address) = lower(?) AND status <> ?", profileID, provider, address, models.StatusRevoked).
		First(row).Error
	if err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) FindConnectionByProviderAddress(ctx context.Context, provider, address string) (*models.Connection, error) {
	row := &models.Connection{}
	err := s.read(ctx).
		Where("provider = ? AND lower(address) = lower(?) AND status <> ?", provider, address, models.StatusRevoked).
		Order("created_at DESC").First(row).Error
	if err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) ConnectionsByProfile(ctx context.Context, profileID string, includeRevoked bool) ([]models.Connection, error) {
	rows := make([]models.Connection, 0)
	query := s.read(ctx).Where("profile_id = ?", profileID)
	if !includeRevoked {
		query = query.Where("status <> ?", models.StatusRevoked)
	}
	err := query.Order("created_at ASC").Find(&rows).Error
	return rows, err
}

func (s *Store) ActiveConnectionsDue(ctx context.Context, now time.Time, interval time.Duration, limit int) ([]models.Connection, error) {
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	rows := make([]models.Connection, 0, limit)
	cutoff := now.Add(-interval)
	err := s.read(ctx).
		Where("status = ? AND (last_sync_at IS NULL OR last_sync_at < ?)", models.StatusActive, cutoff).
		Order("last_sync_at ASC NULLS FIRST").Limit(limit).Find(&rows).Error
	return rows, err
}

func (s *Store) UpdateConnection(ctx context.Context, id string, now time.Time, fields map[string]any) error {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["modified_at"] = now
	fields["version"] = gorm.Expr("version + 1")
	res := s.write(ctx).Table("mailbox_connections").Where("id = ?", id).Updates(fields)
	if res.Error != nil {
		return fmt.Errorf("update connection: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeConnection disconnects a mailbox, revokes every active grant and
// clears cached bodies. Connection metadata is retained as revoked for audit
// and export until the profile is erased.
func (s *Store) RevokeConnection(ctx context.Context, id string, now time.Time) error {
	return s.write(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Table("mailbox_connections").Where("id = ? AND status <> ?", id, models.StatusRevoked).
			Updates(map[string]any{
				"status":               models.StatusRevoked,
				"access_token_cipher":  "",
				"refresh_token_cipher": "",
				"token_expires_at":     nil,
				"sync_cursor":          "",
				"modified_at":          now,
				"version":              gorm.Expr("version + 1"),
			})
		if res.Error != nil {
			return fmt.Errorf("revoke connection: %w", res.Error)
		}
		if res.RowsAffected == 0 {
			existing := &models.Connection{}
			if err := tx.Where("id = ?", id).First(existing).Error; err != nil {
				return miss(err)
			}
		}
		if err := tx.Table("mailbox_consumer_grants").
			Where("connection_id = ? AND status = ?", id, models.GrantActive).
			Updates(map[string]any{
				"status":      models.GrantRevoked,
				"revoked_at":  now,
				"modified_at": now,
				"version":     gorm.Expr("version + 1"),
			}).Error; err != nil {
			return fmt.Errorf("revoke grants: %w", err)
		}
		if err := tx.Table("mailbox_messages").
			Where("connection_id = ? AND body_cipher <> ''", id).
			Updates(map[string]any{
				"body_cipher":     "",
				"body_expires_at": nil,
				"modified_at":     now,
				"version":         gorm.Expr("version + 1"),
			}).Error; err != nil {
			return fmt.Errorf("clear connection bodies: %w", err)
		}
		return nil
	})
}

// ---- Grants ----

func (s *Store) UpsertGrant(ctx context.Context, conn *models.Connection, consumer, purpose, ownerSubject, scopesJSON string, now time.Time) (*models.Grant, error) {
	existing := &models.Grant{}
	err := s.read(ctx).
		Where("connection_id = ? AND consumer = ? AND owner_subject = ? AND status = ?", conn.ID, consumer, ownerSubject, models.GrantActive).
		First(existing).Error
	if err == nil {
		res := s.write(ctx).Table("mailbox_consumer_grants").Where("id = ?", existing.ID).
			Updates(map[string]any{
				"purpose":     purpose,
				"scopes":      scopesJSON,
				"modified_at": now,
				"version":     gorm.Expr("version + 1"),
			})
		if res.Error != nil {
			return nil, fmt.Errorf("update grant: %w", res.Error)
		}
		existing.Purpose = purpose
		existing.Scopes = scopesJSON
		existing.ModifiedAt = now
		return existing, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("find grant: %w", err)
	}

	grant := &models.Grant{
		BaseModel:    models.NewBase(NewID(), conn.ProfileID, conn.TenantID, conn.PartitionID, conn.AccessID, now),
		ConnectionID: conn.ID,
		Consumer:     consumer,
		Purpose:      purpose,
		Scopes:       scopesJSON,
		Status:       models.GrantActive,
		OwnerSubject: ownerSubject,
	}
	if err := s.write(ctx).Create(grant).Error; err != nil {
		if isDup(err) {
			// A concurrent consent won the unique active grant; return it.
			row := &models.Grant{}
			if rErr := s.read(ctx).Where(
				"connection_id = ? AND consumer = ? AND owner_subject = ? AND status = ?",
				conn.ID, consumer, ownerSubject, models.GrantActive,
			).First(row).Error; rErr == nil {
				return row, nil
			}
		}
		return nil, fmt.Errorf("create grant: %w", err)
	}
	return grant, nil
}

func (s *Store) Grant(ctx context.Context, id string) (*models.Grant, error) {
	row := &models.Grant{}
	if err := s.read(ctx).Where("id = ?", id).First(row).Error; err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) GrantsByConnection(ctx context.Context, connectionID string) ([]models.Grant, error) {
	rows := make([]models.Grant, 0)
	err := s.read(ctx).Where("connection_id = ?", connectionID).Order("created_at ASC").Find(&rows).Error
	return rows, err
}

func (s *Store) ActiveGrantsByConnection(ctx context.Context, connectionID string) ([]models.Grant, error) {
	rows := make([]models.Grant, 0)
	err := s.read(ctx).Where("connection_id = ? AND status = ?", connectionID, models.GrantActive).
		Order("created_at ASC").Find(&rows).Error
	return rows, err
}

func (s *Store) GrantsForProfile(ctx context.Context, profileID string) ([]models.Grant, error) {
	rows := make([]models.Grant, 0)
	err := s.read(ctx).
		Where("connection_id IN (?)", s.read(ctx).Model(&models.Connection{}).Select("id").Where("profile_id = ?", profileID)).
		Order("created_at ASC").Find(&rows).Error
	return rows, err
}

func (s *Store) RevokeGrant(ctx context.Context, id string, now time.Time) (*models.Grant, error) {
	res := s.write(ctx).Table("mailbox_consumer_grants").
		Where("id = ? AND status = ?", id, models.GrantActive).
		Updates(map[string]any{
			"status":      models.GrantRevoked,
			"revoked_at":  now,
			"modified_at": now,
			"version":     gorm.Expr("version + 1"),
		})
	if res.Error != nil {
		return nil, fmt.Errorf("revoke grant: %w", res.Error)
	}
	row, err := s.Grant(ctx, id)
	if err != nil {
		return nil, err
	}
	return row, nil
}

// ---- Drafts ----

func (s *Store) CreateDraft(ctx context.Context, draft *models.Draft) error {
	if err := s.write(ctx).Create(draft).Error; err != nil {
		if isDup(err) {
			return ErrDuplicate
		}
		return fmt.Errorf("create draft: %w", err)
	}
	return nil
}

func (s *Store) Draft(ctx context.Context, id string) (*models.Draft, error) {
	row := &models.Draft{}
	if err := s.read(ctx).Where("id = ?", id).First(row).Error; err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) DraftByIdempotencyKey(ctx context.Context, profileID, key string) (*models.Draft, error) {
	if strings.TrimSpace(key) == "" {
		return nil, ErrNotFound
	}
	row := &models.Draft{}
	if err := s.read(ctx).Where("profile_id = ? AND idempotency_key = ?", profileID, key).First(row).Error; err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) UpdateDraft(ctx context.Context, id string, now time.Time, fields map[string]any) error {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["modified_at"] = now
	fields["version"] = gorm.Expr("version + 1")
	res := s.write(ctx).Table("mailbox_drafts").Where("id = ?", id).Updates(fields)
	if res.Error != nil {
		return fmt.Errorf("update draft: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteDraft(ctx context.Context, id string, now time.Time) error {
	res := s.write(ctx).Exec(
		`UPDATE mailbox_drafts SET deleted_at = ?, modified_at = ?, version = version + 1
		 WHERE id = ? AND deleted_at IS NULL`, now, now, id,
	)
	if res.Error != nil {
		return fmt.Errorf("delete draft: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DraftsByConnections(ctx context.Context, connectionIDs []string, limit int) ([]models.Draft, error) {
	if len(connectionIDs) == 0 {
		return []models.Draft{}, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows := make([]models.Draft, 0, limit)
	err := s.read(ctx).
		Where("connection_id IN ?", connectionIDs).
		Order("created_at DESC, id DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

func (s *Store) AllDraftsByProfile(ctx context.Context, profileID string, limit int) ([]models.Draft, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows := make([]models.Draft, 0, limit)
	err := s.read(ctx).Where("profile_id = ?", profileID).
		Order("created_at DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

// ---- Events ----

func (s *Store) AddEvent(ctx context.Context, ev *models.Event) (bool, *models.Event, error) {
	db := s.write(ctx)
	if ev.ID == "" {
		ev.ID = NewID()
	}
	if err := db.Raw("SELECT nextval('mailbox_event_seq')").Scan(&ev.Sequence).Error; err != nil {
		return false, nil, fmt.Errorf("allocate event sequence: %w", err)
	}
	res := db.Clauses(clause.OnConflict{DoNothing: true}).Create(ev)
	if res.Error != nil {
		return false, nil, fmt.Errorf("create event: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return false, ev, nil
	}
	return true, ev, nil
}

func insertEventTx(tx *gorm.DB, ev *models.Event) (bool, error) {
	if ev.ID == "" {
		ev.ID = NewID()
	}
	if err := tx.Raw("SELECT nextval('mailbox_event_seq')").Scan(&ev.Sequence).Error; err != nil {
		return false, fmt.Errorf("allocate event sequence: %w", err)
	}
	res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(ev)
	if res.Error != nil {
		return false, fmt.Errorf("create event: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return false, nil
	}
	return true, nil
}

func (s *Store) UnpublishedEvents(ctx context.Context, limit int) ([]models.Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows := make([]models.Event, 0, limit)
	err := s.read(ctx).Where("published_at IS NULL").Order("sequence ASC").Limit(limit).Find(&rows).Error
	return rows, err
}

func (s *Store) MarkEventsPublished(ctx context.Context, ids []string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	return s.write(ctx).Table("mailbox_events").
		Where("id IN ? AND published_at IS NULL", ids).
		Updates(map[string]any{"published_at": now, "modified_at": now, "version": gorm.Expr("version + 1")}).Error
}

func (s *Store) EventsByProfile(ctx context.Context, profileID string, connectionIDs []string, afterSequence int64, limit int) ([]models.Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if len(connectionIDs) == 0 {
		return []models.Event{}, nil
	}
	rows := make([]models.Event, 0, limit)
	err := s.read(ctx).
		Where("profile_id = ? AND connection_id IN ? AND sequence > ?", profileID, connectionIDs, afterSequence).
		Order("sequence ASC").Limit(limit).Find(&rows).Error
	return rows, err
}

// ---- Messages ----

func (s *Store) Message(ctx context.Context, id string) (*models.Message, error) {
	row := &models.Message{}
	if err := s.read(ctx).Where("id = ?", id).First(row).Error; err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) MessageByProviderID(ctx context.Context, connectionID, providerMessageID string) (*models.Message, error) {
	row := &models.Message{}
	err := s.read(ctx).Where("connection_id = ? AND provider_message_id = ?", connectionID, providerMessageID).First(row).Error
	if err != nil {
		return nil, miss(err)
	}
	return row, nil
}

func (s *Store) ListMessagesByConnections(ctx context.Context, connectionIDs []string, before *time.Time, beforeID string, limit int) ([]models.Message, error) {
	if len(connectionIDs) == 0 {
		return []models.Message{}, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows := make([]models.Message, 0, limit)
	query := s.read(ctx).
		Joins("JOIN mailbox_connections c ON c.id = mailbox_messages.connection_id AND c.deleted_at IS NULL").
		Where("mailbox_messages.connection_id IN ?", connectionIDs).
		Where("mailbox_messages.is_deleted = false")
	if before != nil && beforeID != "" {
		query = query.Where("(mailbox_messages.received_at < ? OR (mailbox_messages.received_at = ? AND mailbox_messages.id < ?))", *before, *before, beforeID)
	}
	err := query.Order("mailbox_messages.received_at DESC, mailbox_messages.id DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

func (s *Store) ListMessagesByThread(ctx context.Context, connectionID, threadID string, limit int) ([]models.Message, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows := make([]models.Message, 0, limit)
	err := s.read(ctx).
		Where("connection_id = ? AND thread_id = ? AND is_deleted = false", connectionID, threadID).
		Order("received_at ASC, id ASC").Limit(limit).Find(&rows).Error
	return rows, err
}

type SyncResult struct {
	Inserted int
	Updated  int
	Events   []models.Event
}

// ApplySyncMessages inserts or updates provider messages and records durable
// stream events in the same transaction. Duplicate listings are idempotent.
func (s *Store) ApplySyncMessages(ctx context.Context, conn *models.Connection, incoming []models.Message, now time.Time) (SyncResult, error) {
	result := SyncResult{}
	if len(incoming) == 0 {
		return result, nil
	}
	err := s.write(ctx).Transaction(func(tx *gorm.DB) error {
		for i := range incoming {
			if applyErr := applyOneMessage(tx, conn, &incoming[i], now, &result); applyErr != nil {
				return applyErr
			}
		}
		return nil
	})
	return result, err
}

func applyOneMessage(tx *gorm.DB, conn *models.Connection, msg *models.Message, now time.Time, result *SyncResult) error {
	existing := &models.Message{}
	findErr := tx.Where("connection_id = ? AND provider_message_id = ?", conn.ID, msg.ProviderMessageID).First(existing).Error
	if errors.Is(findErr, gorm.ErrRecordNotFound) {
		return insertSyncedMessage(tx, conn, msg, now, result)
	}
	if findErr != nil {
		return fmt.Errorf("find message: %w", findErr)
	}
	return updateSyncedMessage(tx, conn, msg, existing, now, result)
}

func insertSyncedMessage(tx *gorm.DB, conn *models.Connection, msg *models.Message, now time.Time, result *SyncResult) error {
	msg.ID = NewID()
	msg.ConnectionID = conn.ID
	msg.ProfileID = conn.ProfileID
	msg.CreatedAt = now
	msg.ModifiedAt = now
	msg.CreatedBy = conn.ProfileID
	msg.ModifiedBy = conn.ProfileID
	msg.TenantID = conn.TenantID
	msg.PartitionID = conn.PartitionID
	msg.AccessID = conn.AccessID
	if createErr := tx.Create(msg).Error; createErr != nil {
		if isDup(createErr) {
			return nil
		}
		return fmt.Errorf("insert message: %w", createErr)
	}
	event := newMessageEvent(conn, msg, models.EventMessageReceived, "msg:"+msg.ProviderMessageID+":received", now)
	created, eventErr := insertEventTx(tx, event)
	if eventErr != nil {
		return eventErr
	}
	result.Inserted++
	if created {
		result.Events = append(result.Events, *event)
	}
	return nil
}

func updateSyncedMessage(tx *gorm.DB, conn *models.Connection, msg, existing *models.Message, now time.Time, result *SyncResult) error {
	updates := map[string]any{}
	changed := false
	if msg.IsDeleted != existing.IsDeleted {
		updates["is_deleted"] = msg.IsDeleted
		changed = true
	}
	eventType := models.EventMessageUpdated
	dedupe := ""
	if msg.IsDeleted && !existing.IsDeleted {
		eventType = models.EventMessageDeleted
		dedupe = "msg:" + existing.ProviderMessageID + ":deleted"
	}
	metadataChanged := messageMetadataChanged(msg, existing)
	if metadataChanged {
		for key, value := range map[string]any{
			"thread_id": msg.ThreadID, "direction": msg.Direction, "from_address": msg.FromAddress,
			"to_addresses": msg.ToAddresses, "cc_addresses": msg.CcAddresses, "subject": msg.Subject,
			"snippet": msg.Snippet, "labels": msg.Labels, "attachment_count": msg.AttachmentCount,
			"received_at": msg.ReceivedAt,
		} {
			updates[key] = value
		}
		changed = true
		if dedupe == "" {
			dedupe = "msg:" + existing.ProviderMessageID + ":updated:" + dedupeFingerprint(*msg)
		}
	}
	if msg.BodyCipher != "" {
		updates["body_cipher"] = msg.BodyCipher
		updates["body_expires_at"] = msg.BodyExpiresAt
		changed = true
	}
	if !changed {
		return nil
	}
	updates["modified_at"] = now
	updates["version"] = gorm.Expr("version + 1")
	if updateErr := tx.Table("mailbox_messages").Where("id = ?", existing.ID).Updates(updates).Error; updateErr != nil {
		return fmt.Errorf("update message: %w", updateErr)
	}
	result.Updated++
	if !metadataChanged && (!msg.IsDeleted || existing.IsDeleted) {
		return nil
	}
	existing.IsDeleted = msg.IsDeleted
	existing.ThreadID = msg.ThreadID
	existing.Subject = msg.Subject
	if dedupe == "" {
		dedupe = "msg:" + existing.ProviderMessageID + ":updated:" + dedupeFingerprint(*msg)
	}
	event := newMessageEvent(conn, existing, eventType, dedupe, now)
	created, eventErr := insertEventTx(tx, event)
	if eventErr != nil {
		return eventErr
	}
	if created {
		result.Events = append(result.Events, *event)
	}
	return nil
}

func messageMetadataChanged(msg, existing *models.Message) bool {
	return msg.ThreadID != existing.ThreadID ||
		msg.Direction != existing.Direction ||
		msg.FromAddress != existing.FromAddress ||
		!jsonEquivalent(msg.ToAddresses, existing.ToAddresses) ||
		!jsonEquivalent(msg.CcAddresses, existing.CcAddresses) ||
		msg.Subject != existing.Subject ||
		msg.Snippet != existing.Snippet ||
		!jsonEquivalent(msg.Labels, existing.Labels) ||
		msg.AttachmentCount != existing.AttachmentCount ||
		!msg.ReceivedAt.Equal(existing.ReceivedAt)
}

func jsonEquivalent(a, b string) bool {
	if a == b {
		return true
	}
	var left any
	var right any
	if err := json.Unmarshal([]byte(a), &left); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(b), &right); err != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}

func dedupeFingerprint(msg models.Message) string {
	raw := strings.Join([]string{
		msg.ThreadID, msg.Direction, msg.FromAddress, msg.ToAddresses, msg.CcAddresses,
		msg.Subject, msg.Snippet, msg.Labels, fmt.Sprintf("%d", msg.AttachmentCount),
		msg.ReceivedAt.UTC().Format(time.RFC3339Nano), fmt.Sprintf("%t", msg.IsDeleted),
	}, "|")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

func newMessageEvent(conn *models.Connection, msg *models.Message, eventType, dedupe string, now time.Time) *models.Event {
	return &models.Event{
		BaseModel:    models.NewBase(NewID(), conn.ProfileID, conn.TenantID, conn.PartitionID, conn.AccessID, now),
		ConnectionID: conn.ID,
		ProfileID:    conn.ProfileID,
		Type:         eventType,
		MessageID:    msg.ID,
		ThreadID:     msg.ThreadID,
		OccurredAt:   now,
		DedupeKey:    dedupe,
		DataJSON:     fmt.Sprintf(`{"provider_message_id":%q}`, msg.ProviderMessageID),
	}
}

func (s *Store) SetMessageBodyCache(ctx context.Context, id, cipher string, expiresAt, now time.Time) error {
	res := s.write(ctx).Table("mailbox_messages").Where("id = ?", id).Updates(map[string]any{
		"body_cipher":     cipher,
		"body_expires_at": expiresAt,
		"modified_at":     now,
		"version":         gorm.Expr("version + 1"),
	})
	if res.Error != nil {
		return fmt.Errorf("set message body: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ClearExpiredMessageBodies(ctx context.Context, now time.Time) (int64, error) {
	res := s.write(ctx).Table("mailbox_messages").
		Where("body_cipher <> '' AND body_expires_at IS NOT NULL AND body_expires_at <= ?", now).
		Updates(map[string]any{
			"body_cipher":     "",
			"body_expires_at": nil,
			"modified_at":     now,
			"version":         gorm.Expr("version + 1"),
		})
	return res.RowsAffected, res.Error
}

// ---- Profile export / erase ----

func (s *Store) AllMessagesByProfile(ctx context.Context, profileID string, limit int) ([]models.Message, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows := make([]models.Message, 0, limit)
	err := s.read(ctx).Where("profile_id = ?", profileID).Order("received_at DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

func (s *Store) AllEventsByProfile(ctx context.Context, profileID string, limit int) ([]models.Event, error) {
	if limit <= 0 || limit > 10000 {
		limit = 10000
	}
	rows := make([]models.Event, 0, limit)
	err := s.read(ctx).Where("profile_id = ?", profileID).Order("sequence ASC").Limit(limit).Find(&rows).Error
	return rows, err
}

type DeleteCounts struct {
	Connections int32
	Grants      int32
	Messages    int32
	Drafts      int32
	Events      int32
}

// DeleteProfileData hard-deletes every mailbox row for a profile.
func (s *Store) DeleteProfileData(ctx context.Context, profileID string) (DeleteCounts, error) {
	counts := DeleteCounts{}
	err := s.write(ctx).Transaction(func(tx *gorm.DB) error {
		connIDs := make([]string, 0)
		if err := tx.Model(&models.Connection{}).Where("profile_id = ?", profileID).Pluck("id", &connIDs).Error; err != nil {
			return err
		}
		eventRes := tx.Unscoped().Where("profile_id = ?", profileID).Delete(&models.Event{})
		if eventRes.Error != nil {
			return eventRes.Error
		}
		counts.Events = int32(eventRes.RowsAffected)
		msgRes := tx.Unscoped().Where("profile_id = ?", profileID).Delete(&models.Message{})
		if msgRes.Error != nil {
			return msgRes.Error
		}
		counts.Messages = int32(msgRes.RowsAffected)
		draftRes := tx.Unscoped().Where("profile_id = ?", profileID).Delete(&models.Draft{})
		if draftRes.Error != nil {
			return draftRes.Error
		}
		counts.Drafts = int32(draftRes.RowsAffected)
		if len(connIDs) > 0 {
			grantRes := tx.Unscoped().Where("connection_id IN ?", connIDs).Delete(&models.Grant{})
			if grantRes.Error != nil {
				return grantRes.Error
			}
			counts.Grants = int32(grantRes.RowsAffected)
		}
		stateRes := tx.Unscoped().Where("profile_id = ?", profileID).Delete(&models.OAuthState{})
		if stateRes.Error != nil {
			return stateRes.Error
		}
		connRes := tx.Unscoped().Where("profile_id = ?", profileID).Delete(&models.Connection{})
		if connRes.Error != nil {
			return connRes.Error
		}
		counts.Connections = int32(connRes.RowsAffected)
		return nil
	})
	return counts, err
}
