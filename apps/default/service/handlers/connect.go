// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	mailboxv1 "github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1"
	"github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1/mailboxv1connect"
	"github.com/antinvestor/service-mailbox/apps/default/service/business"
	"github.com/antinvestor/service-mailbox/apps/default/service/models"
)

// Server implements the Connect surface. Domain rules stay in Engine.
type Server struct {
	mailboxv1connect.UnimplementedMailboxServiceHandler
	mailboxv1connect.UnimplementedMailboxSyncServiceHandler
	Engine *business.Engine
}

func actorFromContext(ctx context.Context) (business.Actor, error) {
	claims := security.ClaimsFromContext(ctx)
	if claims == nil {
		return business.Actor{}, connect.NewError(connect.CodeUnauthenticated, "authentication required")
	}
	subject, _ := claims.GetSubject()
	if strings.TrimSpace(subject) == "" {
		subject = claims.GetProfileID()
	}
	serviceAccountID, _ := claims.Ext["service_account_id"].(string)
	serviceAccount := strings.TrimSpace(serviceAccountID) != "" || strings.TrimSpace(claims.GetServiceName()) != ""
	return business.Actor{
		ProfileID:      claims.GetProfileID(),
		Subject:        subject,
		TenantID:       claims.GetTenantID(),
		PartitionID:    claims.GetPartitionID(),
		AccessID:       claims.GetAccessID(),
		ServiceAccount: serviceAccount,
	}, nil
}

func rpcErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var connectErr *connect.Error
	if errors.As(err, &connectErr) {
		return err
	}
	switch {
	case errors.Is(err, business.ErrInvalid):
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	case errors.Is(err, business.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err.Error())
	case errors.Is(err, business.ErrForbidden):
		return connect.NewError(connect.CodePermissionDenied, err.Error())
	case errors.Is(err, business.ErrConflict):
		return connect.NewError(connect.CodeFailedPrecondition, err.Error())
	case errors.Is(err, business.ErrProvider):
		return connect.NewError(connect.CodeUnavailable, "mail provider is unavailable")
	default:
		util.Log(ctx).WithError(err).Error("mailbox internal error")
		return connect.NewError(connect.CodeInternal, "internal mailbox error")
	}
}

func protoProvider(name string) mailboxv1.Provider {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case models.ProviderGmail:
		return mailboxv1.Provider_PROVIDER_GMAIL
	case models.ProviderMicrosoft:
		return mailboxv1.Provider_PROVIDER_MICROSOFT
	case models.ProviderForwarding:
		return mailboxv1.Provider_PROVIDER_FORWARDING
	case models.ProviderImap:
		return mailboxv1.Provider_PROVIDER_IMAP
	default:
		return mailboxv1.Provider_PROVIDER_UNSPECIFIED
	}
}

func providerName(p mailboxv1.Provider) string {
	switch p {
	case mailboxv1.Provider_PROVIDER_GMAIL:
		return models.ProviderGmail
	case mailboxv1.Provider_PROVIDER_MICROSOFT:
		return models.ProviderMicrosoft
	case mailboxv1.Provider_PROVIDER_FORWARDING:
		return models.ProviderForwarding
	case mailboxv1.Provider_PROVIDER_IMAP:
		return models.ProviderImap
	default:
		return ""
	}
}

func protoConnectionStatus(status string) mailboxv1.ConnectionStatus {
	switch status {
	case models.StatusPending:
		return mailboxv1.ConnectionStatus_CONNECTION_STATUS_PENDING
	case models.StatusActive:
		return mailboxv1.ConnectionStatus_CONNECTION_STATUS_ACTIVE
	case models.StatusPaused:
		return mailboxv1.ConnectionStatus_CONNECTION_STATUS_PAUSED
	case models.StatusError:
		return mailboxv1.ConnectionStatus_CONNECTION_STATUS_ERROR
	case models.StatusRevoked:
		return mailboxv1.ConnectionStatus_CONNECTION_STATUS_REVOKED
	default:
		return mailboxv1.ConnectionStatus_CONNECTION_STATUS_UNSPECIFIED
	}
}

func protoGrantStatus(status string) mailboxv1.GrantStatus {
	switch status {
	case models.GrantActive:
		return mailboxv1.GrantStatus_GRANT_STATUS_ACTIVE
	case models.GrantRevoked:
		return mailboxv1.GrantStatus_GRANT_STATUS_REVOKED
	case models.GrantExpired:
		return mailboxv1.GrantStatus_GRANT_STATUS_EXPIRED
	default:
		return mailboxv1.GrantStatus_GRANT_STATUS_UNSPECIFIED
	}
}

func protoEventType(eventType string) mailboxv1.EventType {
	switch eventType {
	case models.EventConnectionConnected:
		return mailboxv1.EventType_EVENT_TYPE_CONNECTION_CONNECTED
	case models.EventConnectionDisconnected:
		return mailboxv1.EventType_EVENT_TYPE_CONNECTION_DISCONNECTED
	case models.EventConnectionPaused:
		return mailboxv1.EventType_EVENT_TYPE_CONNECTION_PAUSED
	case models.EventConnectionResumed:
		return mailboxv1.EventType_EVENT_TYPE_CONNECTION_RESUMED
	case models.EventMessageReceived:
		return mailboxv1.EventType_EVENT_TYPE_MESSAGE_RECEIVED
	case models.EventMessageUpdated:
		return mailboxv1.EventType_EVENT_TYPE_MESSAGE_UPDATED
	case models.EventMessageDeleted:
		return mailboxv1.EventType_EVENT_TYPE_MESSAGE_DELETED
	default:
		return mailboxv1.EventType_EVENT_TYPE_UNSPECIFIED
	}
}

func protoDirection(direction string) mailboxv1.MessageDirection {
	switch direction {
	case models.DirectionOutbound:
		return mailboxv1.MessageDirection_MESSAGE_DIRECTION_OUTBOUND
	case models.DirectionInbound:
		return mailboxv1.MessageDirection_MESSAGE_DIRECTION_INBOUND
	default:
		return mailboxv1.MessageDirection_MESSAGE_DIRECTION_UNSPECIFIED
	}
}

func protoTS(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t.UTC())
}

func protoTSPtr(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}
	return timestamppb.New(t.UTC())
}

func decodeStringList(raw string) []string {
	out := make([]string, 0)
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (s *Server) connectionToProto(row *models.Connection) *mailboxv1.MailboxConnection {
	if row == nil {
		return nil
	}
	out := &mailboxv1.MailboxConnection{
		Id:                 row.ID,
		ProfileId:          row.ProfileID,
		Provider:           protoProvider(row.Provider),
		Address:            row.Address,
		Status:             protoConnectionStatus(row.Status),
		ProviderScopes:     decodeStringList(row.ProviderScopes),
		BackfillWindowDays: int32(row.BackfillWindowDays),
		LastSyncAt:         protoTSPtr(row.LastSyncAt),
		LastErrorCode:      row.LastErrorCode,
		CreatedAt:          protoTS(row.CreatedAt),
		UpdatedAt:          protoTS(row.ModifiedAt),
		Verified:           row.VerifiedAt != nil,
	}
	if s != nil && s.Engine != nil {
		if settings := s.Engine.ImapSettings(row); settings != nil {
			out.Imap = &mailboxv1.ImapConnectionInfo{
				ImapHost:       settings.IMAPHost,
				ImapPort:       int32(settings.IMAPPort),
				ImapTlsMode:    settings.IMAPTLSMode,
				Username:       settings.Username,
				SmtpHost:       settings.SMTPHost,
				SmtpPort:       int32(settings.SMTPPort),
				SmtpTlsMode:    settings.SMTPTLSMode,
				SmtpUsername:   settings.SMTPUsername,
				SmtpConfigured: settings.SMTPHost != "",
			}
		}
	}
	return out
}

func grantToProto(row *models.Grant) *mailboxv1.MailboxGrant {
	if row == nil {
		return nil
	}
	return &mailboxv1.MailboxGrant{
		Id:           row.ID,
		ConnectionId: row.ConnectionID,
		Consumer:     row.Consumer,
		Purpose:      row.Purpose,
		Scopes:       decodeStringList(row.Scopes),
		Status:       protoGrantStatus(row.Status),
		CreatedAt:    protoTS(row.CreatedAt),
		RevokedAt:    protoTSPtr(row.RevokedAt),
	}
}

func messageToProto(row *models.Message, body string) *mailboxv1.MailboxMessage {
	if row == nil {
		return nil
	}
	return &mailboxv1.MailboxMessage{
		Id:                row.ID,
		ConnectionId:      row.ConnectionID,
		ProfileId:         row.ProfileID,
		ProviderMessageId: row.ProviderMessageID,
		ThreadId:          row.ThreadID,
		Direction:         protoDirection(row.Direction),
		FromAddress:       row.FromAddress,
		ToAddresses:       decodeStringList(row.ToAddresses),
		CcAddresses:       decodeStringList(row.CcAddresses),
		Subject:           row.Subject,
		Snippet:           row.Snippet,
		Labels:            decodeStringList(row.Labels),
		AttachmentCount:   int32(row.AttachmentCount),
		ReceivedAt:        protoTS(row.ReceivedAt),
		UpdatedAt:         protoTS(row.ModifiedAt),
		BodyText:          body,
		Deleted:           row.IsDeleted,
	}
}

func draftToProto(row *models.Draft, body string) *mailboxv1.MailboxDraft {
	if row == nil {
		return nil
	}
	return &mailboxv1.MailboxDraft{
		Id:                 row.ID,
		ConnectionId:       row.ConnectionID,
		ProfileId:          row.ProfileID,
		ProviderDraftId:    row.ProviderDraftID,
		ProviderMessageId:  row.ProviderMessageID,
		ThreadId:           row.ThreadID,
		ToAddresses:        decodeStringList(row.ToAddresses),
		CcAddresses:        decodeStringList(row.CcAddresses),
		BccAddresses:       decodeStringList(row.BccAddresses),
		Subject:            row.Subject,
		BodyText:           body,
		InReplyToMessageId: row.InReplyToMessageID,
		CreatedAt:          protoTS(row.CreatedAt),
		UpdatedAt:          protoTS(row.ModifiedAt),
	}
}

func eventToProto(row *models.Event) *mailboxv1.MailboxEvent {
	if row == nil {
		return nil
	}
	var data map[string]any
	if row.DataJSON != "" {
		_ = json.Unmarshal([]byte(row.DataJSON), &data)
	}
	var payload *structpb.Struct
	if len(data) > 0 {
		payload, _ = structpb.NewStruct(data)
	}
	return &mailboxv1.MailboxEvent{
		Id:           row.ID,
		Sequence:     row.Sequence,
		Type:         protoEventType(row.Type),
		ConnectionId: row.ConnectionID,
		ProfileId:    row.ProfileID,
		MessageId:    row.MessageID,
		ThreadId:     row.ThreadID,
		OccurredAt:   protoTS(row.OccurredAt),
		DedupeKey:    row.DedupeKey,
		Data:         payload,
	}
}

func (s *Server) StartConnection(ctx context.Context, req *mailboxv1.StartConnectionRequest) (*mailboxv1.StartConnectionResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.Engine.StartConnection(ctx, actor, business.StartConnectionInput{
		Provider:           providerName(req.GetProvider()),
		ReturnURL:          req.GetReturnUrl(),
		Consumer:           req.GetConsumer(),
		Purpose:            req.GetPurpose(),
		Scopes:             req.GetScopes(),
		BackfillWindowDays: int(req.GetBackfillWindowDays()),
		LoginHint:          req.GetLoginHint(),
		ProfileID:          req.GetProfileId(),
	})
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.StartConnectionResponse{
		AuthorizationUrl:  out.AuthorizationURL,
		State:             out.State,
		ExpiresAt:         protoTS(out.ExpiresAt),
		ConnectionId:      out.ConnectionID,
		ForwardingAddress: out.ForwardingAddress,
	}, nil
}

func (s *Server) ConnectImap(ctx context.Context, req *mailboxv1.ConnectImapRequest) (*mailboxv1.ConnectImapResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	conn, grant, err := s.Engine.ConnectImap(ctx, actor, business.ConnectImapInput{
		ProfileID:          req.GetProfileId(),
		Consumer:           req.GetConsumer(),
		Purpose:            req.GetPurpose(),
		Scopes:             req.GetScopes(),
		BackfillWindowDays: int(req.GetBackfillWindowDays()),
		IMAPHost:           req.GetImapHost(),
		IMAPPort:           int(req.GetImapPort()),
		IMAPTLSMode:        req.GetImapTlsMode(),
		Username:           req.GetUsername(),
		Password:           req.GetPassword(),
		EmailAddress:       req.GetEmailAddress(),
		SMTPHost:           req.GetSmtpHost(),
		SMTPPort:           int(req.GetSmtpPort()),
		SMTPTLSMode:        req.GetSmtpTlsMode(),
		SMTPUsername:       req.GetSmtpUsername(),
		SMTPPassword:       req.GetSmtpPassword(),
	})
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.ConnectImapResponse{
		Connection: s.connectionToProto(conn),
		Grant:      grantToProto(grant),
	}, nil
}

func (s *Server) UpdateImapCredentials(ctx context.Context, req *mailboxv1.UpdateImapCredentialsRequest) (*mailboxv1.UpdateImapCredentialsResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.Engine.UpdateImapCredentials(ctx, actor, business.UpdateImapCredentialsInput{
		ConnectionID: req.GetConnectionId(),
		IMAPHost:     req.GetImapHost(),
		IMAPPort:     int(req.GetImapPort()),
		IMAPTLSMode:  req.GetImapTlsMode(),
		Username:     req.GetUsername(),
		Password:     req.GetPassword(),
		EmailAddress: req.GetEmailAddress(),
		SMTPHost:     req.GetSmtpHost(),
		SMTPPort:     int(req.GetSmtpPort()),
		SMTPTLSMode:  req.GetSmtpTlsMode(),
		SMTPUsername: req.GetSmtpUsername(),
		SMTPPassword: req.GetSmtpPassword(),
	})
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.UpdateImapCredentialsResponse{Connection: s.connectionToProto(conn)}, nil
}

func (s *Server) ListConnections(ctx context.Context, req *mailboxv1.ListConnectionsRequest) (*mailboxv1.ListConnectionsResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.Engine.ListConnections(ctx, actor, req.GetProfileId(), req.GetIncludeRevoked())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ListConnectionsResponse{Connections: make([]*mailboxv1.MailboxConnection, 0, len(rows))}
	for i := range rows {
		resp.Connections = append(resp.Connections, s.connectionToProto(&rows[i]))
	}
	return resp, nil
}

func (s *Server) GetConnection(ctx context.Context, req *mailboxv1.GetConnectionRequest) (*mailboxv1.GetConnectionResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.Engine.GetConnection(ctx, actor, req.GetConnectionId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.GetConnectionResponse{Connection: s.connectionToProto(row)}, nil
}

func (s *Server) PauseConnection(ctx context.Context, req *mailboxv1.PauseConnectionRequest) (*mailboxv1.PauseConnectionResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.Engine.PauseConnection(ctx, actor, req.GetConnectionId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.PauseConnectionResponse{Connection: s.connectionToProto(row)}, nil
}

func (s *Server) ResumeConnection(ctx context.Context, req *mailboxv1.ResumeConnectionRequest) (*mailboxv1.ResumeConnectionResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.Engine.ResumeConnection(ctx, actor, req.GetConnectionId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.ResumeConnectionResponse{Connection: s.connectionToProto(row)}, nil
}

func (s *Server) DisconnectConnection(ctx context.Context, req *mailboxv1.DisconnectConnectionRequest) (*mailboxv1.DisconnectConnectionResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.Engine.DisconnectConnection(ctx, actor, req.GetConnectionId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.DisconnectConnectionResponse{Connection: s.connectionToProto(row)}, nil
}

func (s *Server) ListGrants(ctx context.Context, req *mailboxv1.ListGrantsRequest) (*mailboxv1.ListGrantsResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.Engine.ListGrants(ctx, actor, req.GetProfileId(), req.GetConnectionId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ListGrantsResponse{Grants: make([]*mailboxv1.MailboxGrant, 0, len(rows))}
	for i := range rows {
		resp.Grants = append(resp.Grants, grantToProto(&rows[i]))
	}
	return resp, nil
}

func (s *Server) RevokeGrant(ctx context.Context, req *mailboxv1.RevokeGrantRequest) (*mailboxv1.RevokeGrantResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.Engine.RevokeGrant(ctx, actor, req.GetGrantId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.RevokeGrantResponse{Grant: grantToProto(row)}, nil
}

func (s *Server) ListMessages(ctx context.Context, req *mailboxv1.ListMessagesRequest) (*mailboxv1.ListMessagesResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	page, err := s.Engine.ListMessages(ctx, actor, req.GetProfileId(), req.GetConnectionIds(), int(req.GetLimit()), req.GetCursor())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ListMessagesResponse{Messages: make([]*mailboxv1.MailboxMessage, 0, len(page.Messages)), NextCursor: page.NextCursor}
	for i := range page.Messages {
		resp.Messages = append(resp.Messages, messageToProto(&page.Messages[i], ""))
	}
	return resp, nil
}

func (s *Server) GetMessage(ctx context.Context, req *mailboxv1.GetMessageRequest) (*mailboxv1.GetMessageResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	row, body, err := s.Engine.GetMessage(ctx, actor, req.GetMessageId(), req.GetIncludeBody())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.GetMessageResponse{Message: messageToProto(row, body)}, nil
}

func (s *Server) ListThreadMessages(ctx context.Context, req *mailboxv1.ListThreadMessagesRequest) (*mailboxv1.ListThreadMessagesResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.Engine.ListThreadMessages(ctx, actor, req.GetConnectionId(), req.GetThreadId(), int(req.GetLimit()))
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ListThreadMessagesResponse{Messages: make([]*mailboxv1.MailboxMessage, 0, len(rows))}
	for i := range rows {
		resp.Messages = append(resp.Messages, messageToProto(&rows[i], ""))
	}
	return resp, nil
}

func (s *Server) ListEvents(ctx context.Context, req *mailboxv1.ListEventsRequest) (*mailboxv1.ListEventsResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	page, err := s.Engine.ListEvents(ctx, actor, req.GetProfileId(), req.GetConnectionId(), req.GetAfterSequence(), int(req.GetLimit()))
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ListEventsResponse{Events: make([]*mailboxv1.MailboxEvent, 0, len(page.Events)), NextSequence: page.NextSequence}
	for i := range page.Events {
		resp.Events = append(resp.Events, eventToProto(&page.Events[i]))
	}
	return resp, nil
}

func (s *Server) IngestForwardingMessage(ctx context.Context, req *mailboxv1.IngestForwardingMessageRequest) (*mailboxv1.IngestForwardingMessageResponse, error) {
	if _, err := actorFromContext(ctx); err != nil {
		return nil, err
	}
	var receivedAt time.Time
	if req.GetReceivedAt() != nil {
		receivedAt = req.GetReceivedAt().AsTime()
	}
	row, duplicate, err := s.Engine.IngestForwardingMessage(ctx, business.ForwardingIngestInput{
		ForwardingAddress: req.GetForwardingAddress(),
		ProviderMessageID: req.GetProviderMessageId(),
		ThreadID:          req.GetThreadId(),
		FromAddress:       req.GetFromAddress(),
		ToAddresses:       req.GetToAddresses(),
		CcAddresses:       req.GetCcAddresses(),
		Subject:           req.GetSubject(),
		Snippet:           req.GetSnippet(),
		BodyText:          req.GetBodyText(),
		ReceivedAt:        receivedAt,
		MessageID:         req.GetMessageId(),
	})
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.IngestForwardingMessageResponse{Message: messageToProto(row, ""), Duplicate: duplicate}, nil
}

func (s *Server) CreateDraft(ctx context.Context, req *mailboxv1.CreateDraftRequest) (*mailboxv1.CreateDraftResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	view, duplicate, err := s.Engine.CreateDraft(ctx, actor, business.CreateDraftInput{
		ProfileID:          req.GetProfileId(),
		ConnectionID:       req.GetConnectionId(),
		ToAddresses:        req.GetToAddresses(),
		CcAddresses:        req.GetCcAddresses(),
		BccAddresses:       req.GetBccAddresses(),
		Subject:            req.GetSubject(),
		BodyText:           req.GetBodyText(),
		InReplyToMessageID: req.GetInReplyToMessageId(),
		ReplyAll:           req.GetReplyAll(),
		IdempotencyKey:     req.GetIdempotencyKey(),
	})
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.CreateDraftResponse{
		Draft:     draftToProto(&view.Draft, view.BodyText),
		Duplicate: duplicate,
	}, nil
}

func (s *Server) UpdateDraft(ctx context.Context, req *mailboxv1.UpdateDraftRequest) (*mailboxv1.UpdateDraftResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	view, err := s.Engine.UpdateDraft(ctx, actor, business.UpdateDraftInput{
		DraftID:      req.GetDraftId(),
		ToAddresses:  req.GetToAddresses(),
		CcAddresses:  req.GetCcAddresses(),
		BccAddresses: req.GetBccAddresses(),
		Subject:      req.GetSubject(),
		BodyText:     req.GetBodyText(),
	})
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.UpdateDraftResponse{Draft: draftToProto(&view.Draft, view.BodyText)}, nil
}

func (s *Server) DeleteDraft(ctx context.Context, req *mailboxv1.DeleteDraftRequest) (*mailboxv1.DeleteDraftResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.Engine.DeleteDraft(ctx, actor, req.GetDraftId()); err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.DeleteDraftResponse{}, nil
}

func (s *Server) ListDrafts(ctx context.Context, req *mailboxv1.ListDraftsRequest) (*mailboxv1.ListDraftsResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	views, err := s.Engine.ListDrafts(ctx, actor, req.GetProfileId(), req.GetConnectionId(), int(req.GetLimit()))
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ListDraftsResponse{Drafts: make([]*mailboxv1.MailboxDraft, 0, len(views))}
	for i := range views {
		resp.Drafts = append(resp.Drafts, draftToProto(&views[i].Draft, views[i].BodyText))
	}
	return resp, nil
}

func (s *Server) ExportProfileData(ctx context.Context, req *mailboxv1.ExportProfileDataRequest) (*mailboxv1.ExportProfileDataResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	export, err := s.Engine.ExportProfileData(ctx, actor, req.GetProfileId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	resp := &mailboxv1.ExportProfileDataResponse{
		ProfileId:   export.ProfileID,
		Connections: make([]*mailboxv1.MailboxConnection, 0, len(export.Connections)),
		Grants:      make([]*mailboxv1.MailboxGrant, 0, len(export.Grants)),
		Messages:    make([]*mailboxv1.MailboxMessage, 0, len(export.Messages)),
		Drafts:      make([]*mailboxv1.MailboxDraft, 0, len(export.Drafts)),
		Events:      make([]*mailboxv1.MailboxEvent, 0, len(export.Events)),
	}
	for i := range export.Connections {
		resp.Connections = append(resp.Connections, s.connectionToProto(&export.Connections[i]))
	}
	for i := range export.Grants {
		resp.Grants = append(resp.Grants, grantToProto(&export.Grants[i]))
	}
	for i := range export.Messages {
		resp.Messages = append(resp.Messages, messageToProto(&export.Messages[i], ""))
	}
	for i := range export.Drafts {
		resp.Drafts = append(resp.Drafts, draftToProto(&export.Drafts[i], ""))
	}
	for i := range export.Events {
		resp.Events = append(resp.Events, eventToProto(&export.Events[i]))
	}
	return resp, nil
}

func (s *Server) DeleteProfileData(ctx context.Context, req *mailboxv1.DeleteProfileDataRequest) (*mailboxv1.DeleteProfileDataResponse, error) {
	actor, err := actorFromContext(ctx)
	if err != nil {
		return nil, err
	}
	counts, err := s.Engine.DeleteProfileData(ctx, actor, req.GetProfileId())
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.DeleteProfileDataResponse{
		Connections: counts.Connections,
		Grants:      counts.Grants,
		Messages:    counts.Messages,
		Drafts:      counts.Drafts,
		Events:      counts.Events,
	}, nil
}

// RunSync is on MailboxSyncService.
func (s *Server) RunSync(ctx context.Context, req *mailboxv1.RunSyncRequest) (*mailboxv1.RunSyncResponse, error) {
	if _, err := actorFromContext(ctx); err != nil {
		return nil, err
	}
	summary, err := s.Engine.RunSync(ctx, req.GetConnectionId(), int(req.GetLimit()))
	if err != nil {
		return nil, rpcErr(ctx, err)
	}
	return &mailboxv1.RunSyncResponse{
		Connections:     summary.Connections,
		MessagesAdded:   summary.MessagesAdded,
		MessagesUpdated: summary.MessagesUpdated,
		EventsPublished: summary.EventsPublished,
		Errors:          summary.Errors,
	}, nil
}
