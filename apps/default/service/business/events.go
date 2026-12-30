// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"
	"encoding/json"
	"time"

	"github.com/pitabwire/util"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

// EventEnvelope is the JSON payload emitted on mailbox.v1.* topics. Consumers
// can use it for push processing and ListEvents for durable pull consumption.
type EventEnvelope struct {
	ID           string         `json:"id"`
	Sequence     int64          `json:"sequence"`
	Type         string         `json:"type"`
	ConnectionID string         `json:"connection_id"`
	ProfileID    string         `json:"profile_id"`
	MessageID    string         `json:"message_id,omitempty"`
	ThreadID     string         `json:"thread_id,omitempty"`
	OccurredAt   time.Time      `json:"occurred_at"`
	DedupeKey    string         `json:"dedupe_key,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
}

// TopicForEventType maps a mailbox event kind to its platform topic.
func TopicForEventType(eventType string) string {
	return "mailbox.v1." + eventType
}

func (e *Engine) addConnectionEvent(
	ctx context.Context,
	conn *models.Connection,
	eventType, dedupe string,
	data map[string]any,
	occurredAt time.Time,
) {
	raw := []byte("{}")
	if len(data) > 0 {
		if encoded, err := json.Marshal(data); err == nil {
			raw = encoded
		}
	}
	ev := &models.Event{
		BaseModel:    models.NewBase(repository.NewID(), conn.ProfileID, conn.TenantID, conn.PartitionID, conn.AccessID, occurredAt),
		ConnectionID: conn.ID,
		ProfileID:    conn.ProfileID,
		Type:         eventType,
		ThreadID:     "",
		OccurredAt:   occurredAt,
		DedupeKey:    dedupe,
		DataJSON:     string(raw),
	}
	created, saved, err := e.Store.AddEvent(e.sys(ctx, "record mailbox event"), ev)
	if err != nil {
		util.Log(ctx).WithError(err).WithField("type", eventType).Warn("mailbox event not recorded")
		return
	}
	if !created {
		return
	}
	e.publishEvent(ctx, saved)
}

// publishEvent emits the generic event to the platform queue and marks the
// durable outbox row published. A failed emit leaves the row for retry.
func (e *Engine) publishEvent(ctx context.Context, ev *models.Event) bool {
	if e.Emitter == nil || ev == nil {
		return false
	}
	data := map[string]any{}
	if ev.DataJSON != "" {
		_ = json.Unmarshal([]byte(ev.DataJSON), &data)
	}
	envelope := EventEnvelope{
		ID:           ev.ID,
		Sequence:     ev.Sequence,
		Type:         ev.Type,
		ConnectionID: ev.ConnectionID,
		ProfileID:    ev.ProfileID,
		MessageID:    ev.MessageID,
		ThreadID:     ev.ThreadID,
		OccurredAt:   ev.OccurredAt.UTC(),
		DedupeKey:    ev.DedupeKey,
		Data:         data,
	}
	if err := e.Emitter.Emit(ctx, TopicForEventType(ev.Type), envelope); err != nil {
		util.Log(ctx).WithError(err).WithField("type", ev.Type).Debug("mailbox event publish deferred")
		return false
	}
	if err := e.Store.MarkEventsPublished(e.sys(ctx, "mark mailbox event published"), []string{ev.ID}, e.now()); err != nil {
		util.Log(ctx).WithError(err).WithField("event_id", ev.ID).Warn("mailbox event publish marker failed")
	}
	return true
}

// PublishPending retries unpublished outbox events in sequence order.
func (e *Engine) PublishPending(ctx context.Context, limit int) int {
	if e.Emitter == nil {
		return 0
	}
	rows, err := e.Store.UnpublishedEvents(e.sys(ctx, "load unpublished mailbox events"), limit)
	if err != nil {
		util.Log(ctx).WithError(err).Warn("mailbox unpublished events lookup failed")
		return 0
	}
	published := 0
	for i := range rows {
		if e.publishEvent(ctx, &rows[i]) {
			published++
		}
	}
	return published
}
