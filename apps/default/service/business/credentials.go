// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package business

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"buf.build/gen/go/antinvestor/settingz/connectrpc/go/v2/settings/v1/settingsv1connect"
	settingsv1 "buf.build/gen/go/antinvestor/settingz/protocolbuffers/go/settings/v1"
	"connectrpc.com/connect/v2"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"

	"github.com/antinvestor/service-mailbox/apps/default/service/models"
)

const (
	// CredentialModule is the Settings Service module that holds every mailbox
	// credential. It is registered as sensitive in the Settings Service, so
	// values in it are always sealed and never returned by Get/List.
	CredentialModule = "mailbox"

	credentialObject  = "connection"
	credentialName    = "credentials"
	providerObject    = "provider"
	providerOAuthName = "oauth"
)

// ErrCredentialNotFound reports a connection whose secret setting is absent.
var ErrCredentialNotFound = errors.New("mailbox credentials not found")

// CredentialStore is the secret storage boundary for mailbox credentials.
// Production uses the Settings Service; tests can substitute an in-memory
// implementation. Connection metadata never contains credential material.
type CredentialStore interface {
	Put(ctx context.Context, conn *models.Connection, value string) error
	Get(ctx context.Context, conn *models.Connection) (string, error)
	Delete(ctx context.Context, conn *models.Connection) error
}

// SettingsCredentialStore stores per-connection credentials as secret settings
// in the Settings Service, scoped to the connection's tenant and partition.
type SettingsCredentialStore struct {
	client settingsv1connect.SettingsServiceClient
}

func NewSettingsCredentialStore(client settingsv1connect.SettingsServiceClient) *SettingsCredentialStore {
	return &SettingsCredentialStore{client: client}
}

func credentialKey(conn *models.Connection) *settingsv1.Setting {
	return &settingsv1.Setting{
		Module:   CredentialModule,
		Object:   credentialObject,
		ObjectId: conn.ID,
		Name:     credentialName,
	}
}

func credentialContext(ctx context.Context, conn *models.Connection) (context.Context, error) {
	if conn == nil || strings.TrimSpace(conn.ID) == "" {
		return nil, errors.New("mailbox connection id is required")
	}
	if strings.TrimSpace(conn.TenantID) == "" || strings.TrimSpace(conn.PartitionID) == "" {
		return nil, errors.New("mailbox connection tenant and partition are required")
	}
	return util.SetTenancy(ctx, &security.AuthenticationClaims{
		TenantID:    conn.TenantID,
		PartitionID: conn.PartitionID,
		AccessID:    conn.AccessID,
	}), nil
}

func (s *SettingsCredentialStore) Put(ctx context.Context, conn *models.Connection, value string) error {
	if s == nil || s.client == nil {
		return errors.New("settings service credential store is not configured")
	}
	callCtx, err := credentialContext(ctx, conn)
	if err != nil {
		return err
	}
	if _, err = s.client.Set(callCtx, &settingsv1.SetRequest{
		Key: credentialKey(conn), Value: value, Secret: true,
	}); err != nil {
		return fmt.Errorf("store mailbox credentials: %w", err)
	}
	return nil
}

func (s *SettingsCredentialStore) Get(ctx context.Context, conn *models.Connection) (string, error) {
	if s == nil || s.client == nil {
		return "", errors.New("settings service credential store is not configured")
	}
	callCtx, err := credentialContext(ctx, conn)
	if err != nil {
		return "", err
	}
	resp, err := s.client.ResolveSecret(callCtx, &settingsv1.ResolveSecretRequest{Key: credentialKey(conn)})
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return "", ErrCredentialNotFound
		}
		return "", fmt.Errorf("load mailbox credentials: %w", err)
	}
	return resp.GetData().GetValue(), nil
}

func (s *SettingsCredentialStore) Delete(ctx context.Context, conn *models.Connection) error {
	if s == nil || s.client == nil {
		return errors.New("settings service credential store is not configured")
	}
	callCtx, err := credentialContext(ctx, conn)
	if err != nil {
		return err
	}
	_, err = s.client.Delete(callCtx, &settingsv1.DeleteRequest{Key: credentialKey(conn)})
	if err != nil && connect.CodeOf(err) != connect.CodeNotFound {
		return fmt.Errorf("delete mailbox credentials: %w", err)
	}
	return nil
}

type oauthCredential struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

func encodeOAuthCredential(accessToken, refreshToken string) (string, error) {
	raw, err := json.Marshal(oauthCredential{AccessToken: accessToken, RefreshToken: refreshToken})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func decodeOAuthCredential(raw string) (oauthCredential, error) {
	var credential oauthCredential
	if strings.TrimSpace(raw) == "" {
		return credential, ErrCredentialNotFound
	}
	if err := json.Unmarshal([]byte(raw), &credential); err != nil {
		return credential, errors.New("invalid oauth credentials")
	}
	return credential, nil
}

// ProviderOAuthCredentials are the operator-managed OAuth client credentials
// for one provider (Gmail, Microsoft), stored as a secret setting rather than
// deployment environment variables.
type ProviderOAuthCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// ProviderOAuthKey is the Settings Service key for one provider's OAuth app
// credentials: module=mailbox, object=provider, object_id=<provider>, name=oauth.
func ProviderOAuthKey(provider string) *settingsv1.Setting {
	return &settingsv1.Setting{
		Module:   CredentialModule,
		Object:   providerObject,
		ObjectId: strings.ToLower(strings.TrimSpace(provider)),
		Name:     providerOAuthName,
	}
}

// LoadProviderOAuthCredentials resolves one provider's OAuth client secret from
// the Settings Service. A missing setting returns ErrCredentialNotFound so the
// provider can stay disabled; other errors fail closed.
func LoadProviderOAuthCredentials(
	ctx context.Context,
	client settingsv1connect.SettingsServiceClient,
	provider string,
) (*ProviderOAuthCredentials, error) {
	if client == nil {
		return nil, errors.New("settings service client is not configured")
	}
	resp, err := client.ResolveSecret(ctx, &settingsv1.ResolveSecretRequest{Key: ProviderOAuthKey(provider)})
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return nil, ErrCredentialNotFound
		}
		return nil, fmt.Errorf("load %s provider credentials: %w", provider, err)
	}
	var creds ProviderOAuthCredentials
	if err = json.Unmarshal([]byte(resp.GetData().GetValue()), &creds); err != nil {
		return nil, fmt.Errorf("parse %s provider credentials: %w", provider, err)
	}
	creds.ClientID = strings.TrimSpace(creds.ClientID)
	creds.ClientSecret = strings.TrimSpace(creds.ClientSecret)
	if creds.ClientID == "" || creds.ClientSecret == "" {
		return nil, fmt.Errorf("parse %s provider credentials: client_id and client_secret are required", provider)
	}
	return &creds, nil
}

func (e *Engine) putCredential(ctx context.Context, conn *models.Connection, value string) error {
	if e.Credentials == nil {
		return errors.New("mailbox credential store is not configured")
	}
	return e.Credentials.Put(ctx, conn, value)
}

func (e *Engine) loadCredential(ctx context.Context, conn *models.Connection) (string, error) {
	if e.Credentials == nil {
		return "", errors.New("mailbox credential store is not configured")
	}
	return e.Credentials.Get(ctx, conn)
}

func (e *Engine) deleteCredential(ctx context.Context, conn *models.Connection) error {
	if conn != nil && conn.Provider == models.ProviderForwarding {
		return nil
	}
	if e.Credentials == nil {
		return errors.New("mailbox credential store is not configured")
	}
	err := e.Credentials.Delete(ctx, conn)
	if errors.Is(err, ErrCredentialNotFound) {
		return nil
	}
	return err
}
