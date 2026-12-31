package business_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"buf.build/gen/go/antinvestor/settingz/connectrpc/go/v2/settings/v1/settingsv1connect"
	settingsv1 "buf.build/gen/go/antinvestor/settingz/protocolbuffers/go/settings/v1"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/antinvestor/common/v3/interceptors"
	"github.com/antinvestor/service-mailbox/apps/default/service/business"
	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/require"
)

type recordedSettingCall struct {
	key        *settingsv1.Setting
	value      string
	secret     bool
	tenantID   string
	partition  string
	methodKind string
}

// contextRecordingSettings stands in for the Settings Service and records the
// keys, secret flag and partition headers of every call.
type contextRecordingSettings struct {
	settingsv1connect.UnimplementedSettingsServiceHandler
	mu    sync.Mutex
	calls []recordedSettingCall
}

func settingKeyID(key *settingsv1.Setting) string {
	return key.GetModule() + "/" + key.GetObject() + "/" + key.GetObjectId() + "/" + key.GetName()
}

func (s *contextRecordingSettings) record(kind string, ctx context.Context, key *settingsv1.Setting, value string, secret bool) {
	info, _ := connect.CallInfoForServerContext(ctx)
	s.calls = append(s.calls, recordedSettingCall{
		key: key, value: value, secret: secret, methodKind: kind,
		tenantID:  info.RequestHeader().Get("X-Tenant-Id"),
		partition: info.RequestHeader().Get("X-Partition-Id"),
	})
}

func (s *contextRecordingSettings) Set(ctx context.Context, req *settingsv1.SetRequest) (*settingsv1.SetResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record("set", ctx, req.GetKey(), req.GetValue(), req.GetSecret())
	return &settingsv1.SetResponse{Data: &settingsv1.SettingObject{Key: req.GetKey(), Secret: req.GetSecret()}}, nil
}

func (s *contextRecordingSettings) ResolveSecret(ctx context.Context, req *settingsv1.ResolveSecretRequest) (*settingsv1.ResolveSecretResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record("resolve", ctx, req.GetKey(), "", false)
	key := settingKeyID(req.GetKey())
	for _, call := range s.calls {
		if call.methodKind == "set" && settingKeyID(call.key) == key {
			return &settingsv1.ResolveSecretResponse{Data: &settingsv1.SettingObject{Key: req.GetKey(), Value: call.value}}, nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, "setting not found")
}

func (s *contextRecordingSettings) Delete(ctx context.Context, req *settingsv1.DeleteRequest) (*settingsv1.DeleteResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record("delete", ctx, req.GetKey(), "", false)
	return &settingsv1.DeleteResponse{Data: &settingsv1.SettingObject{Key: req.GetKey()}}, nil
}

func newSettingsClient(t *testing.T, stub settingsv1connect.SettingsServiceHandler) settingsv1connect.SettingsServiceClient {
	t.Helper()
	mux := http.NewServeMux()
	server := connect.NewServer()
	settingsv1connect.RegisterSettingsServiceHandler(server, stub)
	connecthttp.Mount(mux, server)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return settingsv1connect.NewSettingsServiceClient(connect.NewClient(
		connecthttp.NewTransport(srv.Client(), srv.URL), interceptors.NewPartitionInfoInterceptor("test")))
}

func TestSettingsCredentialStoreUsesSecretSettingInConnectionPartition(t *testing.T) {
	stub := &contextRecordingSettings{}
	store := business.NewSettingsCredentialStore(newSettingsClient(t, stub))
	conn := &models.Connection{
		BaseModel: data.BaseModel{ID: "conn-123", TenantID: "tenant-a", PartitionID: "partition-b", AccessID: "access-c"},
		Provider:  models.ProviderGmail,
	}

	require.NoError(t, store.Put(t.Context(), conn, `{"access_token":"a","refresh_token":"r"}`))
	require.Len(t, stub.calls, 1)
	call := stub.calls[0]
	require.Equal(t, "set", call.methodKind)
	require.True(t, call.secret, "credentials must be stored as a secret setting")
	require.Equal(t, business.CredentialModule, call.key.GetModule())
	require.Equal(t, "connection", call.key.GetObject())
	require.Equal(t, conn.ID, call.key.GetObjectId())
	require.Equal(t, "credentials", call.key.GetName())
	require.Equal(t, "tenant-a", call.tenantID)
	require.Equal(t, "partition-b", call.partition)
	require.JSONEq(t, `{"access_token":"a","refresh_token":"r"}`, call.value)

	got, err := store.Get(t.Context(), conn)
	require.NoError(t, err)
	require.JSONEq(t, call.value, got)
	require.Equal(t, "resolve", stub.calls[1].methodKind)

	require.NoError(t, store.Delete(t.Context(), conn))
	require.Equal(t, "delete", stub.calls[2].methodKind)
}

func TestSettingsCredentialStoreMissingIsSentinel(t *testing.T) {
	stub := &contextRecordingSettings{}
	store := business.NewSettingsCredentialStore(newSettingsClient(t, stub))
	conn := &models.Connection{
		BaseModel: data.BaseModel{ID: "conn-missing", TenantID: "tenant-a", PartitionID: "partition-b"},
		Provider:  models.ProviderImap,
	}
	_, err := store.Get(t.Context(), conn)
	require.ErrorIs(t, err, business.ErrCredentialNotFound)
}

func TestLoadProviderOAuthCredentialsUsesProviderSettingsKey(t *testing.T) {
	stub := &contextRecordingSettings{}
	client := newSettingsClient(t, stub)
	_, err := business.LoadProviderOAuthCredentials(t.Context(), client, models.ProviderGmail)
	require.ErrorIs(t, err, business.ErrCredentialNotFound)

	_, err = client.Set(t.Context(), &settingsv1.SetRequest{
		Key:    business.ProviderOAuthKey(models.ProviderGmail),
		Value:  `{"client_id":"gmail-id","client_secret":"gmail-secret"}`,
		Secret: true,
	})
	require.NoError(t, err)
	creds, err := business.LoadProviderOAuthCredentials(t.Context(), client, models.ProviderGmail)
	require.NoError(t, err)
	require.Equal(t, "gmail-id", creds.ClientID)
	require.Equal(t, "gmail-secret", creds.ClientSecret)
	key := business.ProviderOAuthKey(models.ProviderGmail)
	require.Equal(t, business.CredentialModule, key.GetModule())
	require.Equal(t, "provider", key.GetObject())
	require.Equal(t, "gmail", key.GetObjectId())
	require.Equal(t, "oauth", key.GetName())
}

func TestCredentialStoreRequiresTenancy(t *testing.T) {
	store := business.NewSettingsCredentialStore(newSettingsClient(t, &contextRecordingSettings{}))
	err := store.Put(context.Background(), &models.Connection{Provider: models.ProviderGmail}, "{}")
	require.Error(t, err)
	require.NotErrorIs(t, err, business.ErrCredentialNotFound)
}
