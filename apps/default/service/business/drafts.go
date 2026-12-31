// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strings"

	"github.com/pitabwire/util"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/providers"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

// CreateDraftInput asks for a new draft or a reply draft on a granted
// connection. The service creates a provider-side draft and never sends it.
type CreateDraftInput struct {
	ProfileID          string
	ConnectionID       string
	ToAddresses        []string
	CcAddresses        []string
	BccAddresses       []string
	Subject            string
	BodyText           string
	InReplyToMessageID string
	ReplyAll           bool
	IdempotencyKey     string
}

type UpdateDraftInput struct {
	DraftID      string
	ToAddresses  []string
	CcAddresses  []string
	BccAddresses []string
	Subject      string
	BodyText     string
}

// DraftView pairs a stored draft with its decrypted user-visible body.
type DraftView struct {
	Draft    models.Draft
	BodyText string
}

func cleanDraftAddresses(addresses []string) ([]string, error) {
	out := make([]string, 0, len(addresses))
	seen := make(map[string]struct{}, len(addresses))
	for _, raw := range addresses {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, "\r\n") {
			return nil, fmt.Errorf("%w: invalid email address", ErrInvalid)
		}
		parsed, err := mail.ParseAddress(trimmed)
		if err != nil || strings.TrimSpace(parsed.Address) == "" {
			return nil, fmt.Errorf("%w: invalid email address", ErrInvalid)
		}
		key := strings.ToLower(strings.TrimSpace(parsed.Address))
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out, nil
}

func addressesJSON(addresses []string) string {
	if addresses == nil {
		addresses = []string{}
	}
	raw, _ := json.Marshal(addresses)
	return string(raw)
}

func addAddress(out []string, seen map[string]struct{}, address, exclude string) []string {
	address = strings.ToLower(strings.TrimSpace(address))
	if address == "" || address == strings.ToLower(strings.TrimSpace(exclude)) {
		return out
	}
	if _, dup := seen[address]; dup {
		return out
	}
	seen[address] = struct{}{}
	return append(out, address)
}

func replyDefaults(msg *models.Message, mailboxAddress string, replyAll bool) (to []string, cc []string) {
	seenTo := make(map[string]struct{})
	to = addAddress(to, seenTo, msg.FromAddress, mailboxAddress)
	if replyAll {
		for _, address := range parseScopes(msg.ToAddresses) {
			to = addAddress(to, seenTo, address, mailboxAddress)
		}
	}
	seenCc := make(map[string]struct{})
	for key := range seenTo {
		seenCc[key] = struct{}{}
	}
	if replyAll {
		for _, address := range parseScopes(msg.CcAddresses) {
			cc = addAddress(cc, seenCc, address, mailboxAddress)
		}
	}
	return to, cc
}

func replySubject(subject string) string {
	trimmed := strings.TrimSpace(subject)
	if trimmed == "" {
		return "Re:"
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "re:") {
		return trimmed
	}
	return "Re: " + trimmed
}

func (e *Engine) draftProvider(conn *models.Connection) (providers.DraftClient, error) {
	prov, ok := e.provider(conn.Provider)
	if !ok {
		return nil, fmt.Errorf("%w: provider %s is not configured", ErrInvalid, conn.Provider)
	}
	if prov.Capabilities()&providers.CapabilityDraft == 0 {
		return nil, fmt.Errorf("%w: provider does not support drafts", ErrConflict)
	}
	granted := parseScopes(conn.ProviderScopes)
	if !prov.GrantSupports(granted, providers.CapabilityDraft) {
		return nil, fmt.Errorf("%w: connection has no draft permission; reconnect requesting mailbox.drafts.write", ErrConflict)
	}
	draftClient, ok := prov.(providers.DraftClient)
	if !ok {
		return nil, fmt.Errorf("%w: provider does not support drafts", ErrConflict)
	}
	return draftClient, nil
}

func (e *Engine) draftView(row *models.Draft) (*DraftView, error) {
	body, err := e.Crypto.Decrypt(row.BodyCipher)
	if err != nil {
		return nil, err
	}
	return &DraftView{Draft: *row, BodyText: body}, nil
}

func (e *Engine) replyRefForMessage(ctx context.Context, conn *models.Connection, messageID string) (*providers.ReplyRef, *models.Message, error) {
	msg, err := e.Store.Message(e.sys(ctx, "load draft reply message"), messageID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: message not found", ErrNotFound)
		}
		return nil, nil, err
	}
	if msg.ConnectionID != conn.ID {
		return nil, nil, fmt.Errorf("%w: message does not belong to connection", ErrNotFound)
	}
	if msg.IsDeleted {
		return nil, nil, fmt.Errorf("%w: message was deleted", ErrConflict)
	}
	return &providers.ReplyRef{
		ProviderMessageID: msg.ProviderMessageID,
		ThreadID:          msg.ThreadID,
		FromAddress:       msg.FromAddress,
		Subject:           msg.Subject,
	}, msg, nil
}

func (e *Engine) resolveDraftFields(
	ctx context.Context,
	conn *models.Connection,
	in CreateDraftInput,
) (to, cc, bcc []string, subject string, replyRef *providers.ReplyRef, err error) {
	to, err = cleanDraftAddresses(in.ToAddresses)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	cc, err = cleanDraftAddresses(in.CcAddresses)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	bcc, err = cleanDraftAddresses(in.BccAddresses)
	if err != nil {
		return nil, nil, nil, "", nil, err
	}
	subject = strings.TrimSpace(in.Subject)
	if strings.TrimSpace(in.InReplyToMessageID) != "" {
		var original *models.Message
		replyRef, original, err = e.replyRefForMessage(ctx, conn, in.InReplyToMessageID)
		if err != nil {
			return nil, nil, nil, "", nil, err
		}
		defaultTo, defaultCc := replyDefaults(original, conn.Address, in.ReplyAll)
		if len(to) == 0 {
			to = defaultTo
		}
		if in.ReplyAll && len(cc) == 0 {
			cc = defaultCc
		}
		if subject == "" {
			subject = replySubject(original.Subject)
		}
	}
	if len(to) == 0 {
		return nil, nil, nil, "", nil, fmt.Errorf("%w: at least one recipient is required", ErrInvalid)
	}
	return to, cc, bcc, subject, replyRef, nil
}

// CreateDraft creates a provider-side draft or reply draft. It never sends the
// message; the connected user reviews and sends it from their mail client.
func (e *Engine) CreateDraft(ctx context.Context, actor Actor, in CreateDraftInput) (*DraftView, bool, error) {
	conn, err := e.connectionForActor(ctx, in.ConnectionID, actor, ScopeDraftsWrite)
	if err != nil {
		return nil, false, err
	}
	if conn.Status != models.StatusActive {
		return nil, false, fmt.Errorf("%w: connection is not active", ErrConflict)
	}
	idempotencyKey := strings.TrimSpace(in.IdempotencyKey)
	if idempotencyKey != "" {
		existing, findErr := e.Store.DraftByIdempotencyKey(e.sys(ctx, "draft idempotency lookup"), conn.ProfileID, idempotencyKey)
		if findErr == nil {
			view, viewErr := e.draftView(existing)
			return view, true, viewErr
		}
		if !errors.Is(findErr, repository.ErrNotFound) {
			return nil, false, findErr
		}
	}

	draftClient, err := e.draftProvider(conn)
	if err != nil {
		return nil, false, err
	}
	to, cc, bcc, subject, replyRef, err := e.resolveDraftFields(ctx, conn, in)
	if err != nil {
		return nil, false, err
	}
	body := in.BodyText
	bodyCipher, err := e.Crypto.Encrypt(body)
	if err != nil {
		return nil, false, err
	}
	accessToken, _, err := e.accessTokenFor(ctx, conn)
	if err != nil {
		return nil, false, err
	}
	result, err := draftClient.CreateDraft(ctx, accessToken, conn.Address, providers.DraftInput{
		ToAddresses:  to,
		CcAddresses:  cc,
		BccAddresses: bcc,
		Subject:      subject,
		BodyText:     body,
		InReplyTo:    replyRef,
	})
	if err != nil {
		util.Log(ctx).WithError(err).WithField("connection_id", conn.ID).Warn("mailbox draft create failed")
		return nil, false, fmt.Errorf("%w: draft creation failed", ErrProvider)
	}
	now := e.now()
	actorName := actor.Subject
	if actorName == "" {
		actorName = conn.ProfileID
	}
	row := &models.Draft{
		BaseModel:          models.NewBase(repository.NewID(), actorName, conn.TenantID, conn.PartitionID, conn.AccessID, now),
		ConnectionID:       conn.ID,
		ProfileID:          conn.ProfileID,
		ProviderDraftID:    result.ProviderDraftID,
		ProviderMessageID:  result.ProviderMessageID,
		ThreadID:           result.ThreadID,
		InReplyToMessageID: strings.TrimSpace(in.InReplyToMessageID),
		ToAddresses:        addressesJSON(to),
		CcAddresses:        addressesJSON(cc),
		BccAddresses:       addressesJSON(bcc),
		Subject:            subject,
		BodyCipher:         bodyCipher,
		IdempotencyKey:     idempotencyKey,
	}
	if err := e.Store.CreateDraft(e.sys(ctx, "create draft"), row); err != nil {
		if errors.Is(err, repository.ErrDuplicate) && idempotencyKey != "" {
			existing, findErr := e.Store.DraftByIdempotencyKey(e.sys(ctx, "draft idempotency lookup"), conn.ProfileID, idempotencyKey)
			if findErr == nil {
				view, viewErr := e.draftView(existing)
				return view, true, viewErr
			}
		}
		return nil, false, err
	}
	return &DraftView{Draft: *row, BodyText: body}, false, nil
}

func (e *Engine) UpdateDraft(ctx context.Context, actor Actor, in UpdateDraftInput) (*DraftView, error) {
	if strings.TrimSpace(in.DraftID) == "" {
		return nil, fmt.Errorf("%w: draft_id is required", ErrInvalid)
	}
	draft, err := e.Store.Draft(e.sys(ctx, "load draft"), in.DraftID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: draft not found", ErrNotFound)
		}
		return nil, err
	}
	conn, err := e.Store.Connection(e.sys(ctx, "load draft connection"), draft.ConnectionID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: connection not found", ErrNotFound)
		}
		return nil, err
	}
	if authErr := e.authorizedConnection(ctx, conn, actor, ScopeDraftsWrite); authErr != nil {
		return nil, authErr
	}
	if conn.Status != models.StatusActive {
		return nil, fmt.Errorf("%w: connection is not active", ErrConflict)
	}
	draftClient, err := e.draftProvider(conn)
	if err != nil {
		return nil, err
	}
	to, err := cleanDraftAddresses(in.ToAddresses)
	if err != nil {
		return nil, err
	}
	cc, err := cleanDraftAddresses(in.CcAddresses)
	if err != nil {
		return nil, err
	}
	bcc, err := cleanDraftAddresses(in.BccAddresses)
	if err != nil {
		return nil, err
	}
	if len(to) == 0 {
		return nil, fmt.Errorf("%w: at least one recipient is required", ErrInvalid)
	}
	var replyRef *providers.ReplyRef
	if draft.InReplyToMessageID != "" {
		replyRef, _, err = e.replyRefForMessage(ctx, conn, draft.InReplyToMessageID)
		if err != nil {
			return nil, err
		}
		if replyRef != nil && replyRef.ThreadID == "" {
			replyRef.ThreadID = draft.ThreadID
		}
	}
	subject := strings.TrimSpace(in.Subject)
	body := in.BodyText
	bodyCipher, err := e.Crypto.Encrypt(body)
	if err != nil {
		return nil, err
	}
	accessToken, _, err := e.accessTokenFor(ctx, conn)
	if err != nil {
		return nil, err
	}
	result, err := draftClient.UpdateDraft(ctx, accessToken, conn.Address, draft.ProviderDraftID, providers.DraftInput{
		ToAddresses:  to,
		CcAddresses:  cc,
		BccAddresses: bcc,
		Subject:      subject,
		BodyText:     body,
		InReplyTo:    replyRef,
	})
	if err != nil {
		util.Log(ctx).WithError(err).WithField("connection_id", conn.ID).Warn("mailbox draft update failed")
		return nil, fmt.Errorf("%w: draft update failed", ErrProvider)
	}
	now := e.now()
	fields := map[string]any{
		"to_addresses":  addressesJSON(to),
		"cc_addresses":  addressesJSON(cc),
		"bcc_addresses": addressesJSON(bcc),
		"subject":       subject,
		"body_cipher":   bodyCipher,
	}
	if result.ProviderDraftID != "" {
		fields["provider_draft_id"] = result.ProviderDraftID
		draft.ProviderDraftID = result.ProviderDraftID
	}
	if result.ProviderMessageID != "" {
		fields["provider_message_id"] = result.ProviderMessageID
		draft.ProviderMessageID = result.ProviderMessageID
	}
	if result.ThreadID != "" {
		fields["thread_id"] = result.ThreadID
		draft.ThreadID = result.ThreadID
	}
	if err := e.Store.UpdateDraft(e.sys(ctx, "update draft"), draft.ID, now, fields); err != nil {
		return nil, err
	}
	draft.ToAddresses = addressesJSON(to)
	draft.CcAddresses = addressesJSON(cc)
	draft.BccAddresses = addressesJSON(bcc)
	draft.Subject = subject
	draft.BodyCipher = bodyCipher
	draft.ModifiedAt = now
	return &DraftView{Draft: *draft, BodyText: body}, nil
}

func (e *Engine) DeleteDraft(ctx context.Context, actor Actor, draftID string) error {
	if strings.TrimSpace(draftID) == "" {
		return fmt.Errorf("%w: draft_id is required", ErrInvalid)
	}
	draft, err := e.Store.Draft(e.sys(ctx, "load draft"), draftID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("%w: draft not found", ErrNotFound)
		}
		return err
	}
	conn, err := e.Store.Connection(e.sys(ctx, "load draft connection"), draft.ConnectionID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("%w: connection not found", ErrNotFound)
		}
		return err
	}
	if authErr := e.authorizedConnection(ctx, conn, actor, ScopeDraftsWrite); authErr != nil {
		return authErr
	}
	if conn.Status != models.StatusActive {
		return fmt.Errorf("%w: connection is not active", ErrConflict)
	}
	draftClient, err := e.draftProvider(conn)
	if err != nil {
		return err
	}
	accessToken, _, err := e.accessTokenFor(ctx, conn)
	if err != nil {
		return err
	}
	if err := draftClient.DeleteDraft(ctx, accessToken, draft.ProviderDraftID); err != nil {
		var statusErr *providers.StatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
			util.Log(ctx).WithError(err).WithField("connection_id", conn.ID).Warn("mailbox draft delete failed")
			return fmt.Errorf("%w: draft deletion failed", ErrProvider)
		}
	}
	return e.Store.DeleteDraft(e.sys(ctx, "delete draft"), draft.ID, e.now())
}

func (e *Engine) ListDrafts(ctx context.Context, actor Actor, profileID, connectionID string, limit int) ([]DraftView, error) {
	var requested []string
	if strings.TrimSpace(connectionID) != "" {
		requested = []string{connectionID}
	}
	target, err := e.targetProfileForRead(ctx, actor, profileID, requested)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	var ids []string
	if strings.TrimSpace(connectionID) != "" {
		conn, connErr := e.connectionForActor(ctx, connectionID, actor, ScopeDraftsWrite)
		if connErr != nil {
			return nil, connErr
		}
		if conn.ProfileID != target {
			return nil, fmt.Errorf("%w: connection not found", ErrNotFound)
		}
		ids = []string{conn.ID}
	} else {
		conns, connsErr := e.authorizedConnections(ctx, actor, target, nil, ScopeDraftsWrite)
		if connsErr != nil {
			return nil, connsErr
		}
		for _, conn := range conns {
			ids = append(ids, conn.ID)
		}
	}
	rows, err := e.Store.DraftsByConnections(e.sys(ctx, "list drafts"), ids, limit)
	if err != nil {
		return nil, err
	}
	views := make([]DraftView, 0, len(rows))
	for i := range rows {
		view, viewErr := e.draftView(&rows[i])
		if viewErr != nil {
			return nil, viewErr
		}
		views = append(views, *view)
	}
	return views, nil
}
