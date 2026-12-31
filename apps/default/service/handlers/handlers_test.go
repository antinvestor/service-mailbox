// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/require"

	mailboxv1 "github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1"
	"github.com/antinvestor/service-mailbox/apps/default/service/business"
	"github.com/antinvestor/service-mailbox/apps/default/service/models"
)

func TestActorFromContext(t *testing.T) {
	_, err := actorFromContext(context.Background())
	require.Error(t, err)

	user := &security.AuthenticationClaims{
		ProfileID:   "profile-1",
		TenantID:    "tenant-1",
		PartitionID: "partition-1",
		AccessID:    "access-1",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "profile-1",
		},
	}
	ctx := user.ClaimsToContext(context.Background())
	actor, err := actorFromContext(ctx)
	require.NoError(t, err)
	require.Equal(t, "profile-1", actor.ProfileID)
	require.Equal(t, "profile-1", actor.Subject)
	require.Equal(t, "tenant-1", actor.TenantID)
	require.Equal(t, "partition-1", actor.PartitionID)
	require.Equal(t, "access-1", actor.AccessID)
	require.False(t, actor.ServiceAccount)

	service := &security.AuthenticationClaims{
		ProfileID:   "bot-profile",
		ServiceName: "service-mailbox-consumer",
		Ext:         map[string]any{"service_account_id": "sa-1"},
		TenantID:    "tenant-1",
		PartitionID: "partition-1",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "service-subject",
		},
	}
	serviceCtx := service.ClaimsToContext(context.Background())
	serviceActor, err := actorFromContext(serviceCtx)
	require.NoError(t, err)
	require.True(t, serviceActor.ServiceAccount)
	require.Equal(t, "bot-profile", serviceActor.Subject, "claims normalise sub to profile_id")
	require.Equal(t, "bot-profile", serviceActor.ProfileID)
}

func TestProtoMappings(t *testing.T) {
	require.Equal(t, mailboxv1.Provider_PROVIDER_GMAIL, protoProvider(models.ProviderGmail))
	require.Equal(t, mailboxv1.Provider_PROVIDER_MICROSOFT, protoProvider(models.ProviderMicrosoft))
	require.Equal(t, mailboxv1.Provider_PROVIDER_FORWARDING, protoProvider(models.ProviderForwarding))
	require.Equal(t, mailboxv1.Provider_PROVIDER_IMAP, protoProvider(models.ProviderImap))
	require.Equal(t, models.ProviderGmail, providerName(mailboxv1.Provider_PROVIDER_GMAIL))
	require.Equal(t, models.ProviderImap, providerName(mailboxv1.Provider_PROVIDER_IMAP))
	require.Equal(t, "", providerName(mailboxv1.Provider_PROVIDER_UNSPECIFIED))
	require.Equal(t, mailboxv1.EventType_EVENT_TYPE_MESSAGE_RECEIVED, protoEventType(models.EventMessageReceived))
	require.Equal(t, mailboxv1.ConnectionStatus_CONNECTION_STATUS_ACTIVE, protoConnectionStatus(models.StatusActive))
	require.Equal(t, mailboxv1.GrantStatus_GRANT_STATUS_REVOKED, protoGrantStatus(models.GrantRevoked))
	require.Equal(t, mailboxv1.MessageDirection_MESSAGE_DIRECTION_OUTBOUND, protoDirection(models.DirectionOutbound))
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	require.Nil(t, protoTS(time.Time{}))
	require.Equal(t, now, protoTS(now).AsTime())
	require.Nil(t, protoTSPtr(nil))
}

func TestEdgeOAuthCallbackMissingState(t *testing.T) {
	edge := &Edge{Engine: &business.Engine{}}
	req := httptest.NewRequest(http.MethodGet, "/mailbox/oauth/gmail/callback", nil)
	req.SetPathValue("provider", "gmail")
	rec := httptest.NewRecorder()
	edge.OAuthCallback(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestEdgeWebhookValidationToken(t *testing.T) {
	edge := &Edge{Engine: &business.Engine{}, WebhookSecret: "secret"}
	req := httptest.NewRequest(http.MethodGet, "/mailbox/webhooks/microsoft?validationToken=hello", nil)
	req.SetPathValue("provider", "microsoft")
	rec := httptest.NewRecorder()
	edge.ProviderWebhook(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "hello", rec.Body.String())

	req = httptest.NewRequest(http.MethodPost, "/mailbox/webhooks/gmail", nil)
	req.SetPathValue("provider", "gmail")
	rec = httptest.NewRecorder()
	edge.ProviderWebhook(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}
