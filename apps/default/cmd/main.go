// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"buf.build/gen/go/antinvestor/settingz/connectrpc/go/v2/settings/v1/settingsv1connect"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	apis "github.com/antinvestor/common/v3"
	"github.com/antinvestor/common/v3/connection"
	"github.com/antinvestor/common/v3/permissions"
	"github.com/antinvestor/common/v3/servicecatalog"
	mailboxv1 "github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1"
	"github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1/mailboxv1connect"
	"github.com/pitabwire/frame/v3"
	fconfig "github.com/pitabwire/frame/v3/config"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/security/authorizer"
	connectix "github.com/pitabwire/frame/v3/security/interceptors/connect"
	"github.com/pitabwire/frame/v3/setup"
	"github.com/pitabwire/util"

	"github.com/antinvestor/service-mailbox/apps/default/config"
	"github.com/antinvestor/service-mailbox/apps/default/service/business"
	"github.com/antinvestor/service-mailbox/apps/default/service/handlers"
	"github.com/antinvestor/service-mailbox/apps/default/service/models"
	"github.com/antinvestor/service-mailbox/apps/default/service/providers"
	"github.com/antinvestor/service-mailbox/apps/default/service/repository"
)

func main() {
	tmpCtx := context.Background()
	cfg, err := fconfig.LoadWithOIDC[config.MailboxConfig](tmpCtx)
	if err != nil {
		util.Log(tmpCtx).WithError(err).Fatal("could not load config")
		return
	}
	if cfg.Name() == "" {
		cfg.ServiceName = "service_mailbox"
	}

	ctx, svc := frame.NewServiceWithContext(
		tmpCtx,
		frame.WithConfig(&cfg),
		// Must precede WithDatastore: the tenancy provider reads this list.
		frame.WithSystemPrincipalAllowGlobal(business.SystemPrincipalService),
		frame.WithDatastore(),
	)
	defer svc.Stop(ctx)
	log := util.Log(ctx)
	mgr := svc.DatastoreManager()

	svc.Setup().RegisterFunc(setup.NameMigrate, func(ctx context.Context) error {
		pool := mgr.GetPool(ctx, datastore.DefaultMigrationPoolName)
		if pool == nil {
			pool = mgr.GetPool(ctx, datastore.DefaultPoolName)
		}
		return mgr.Migrate(ctx, pool, cfg.GetDatabaseMigrationPath(), models.All()...)
	})

	sd := mailboxv1.File_mailbox_v1_mailbox_proto.Services().ByName("MailboxService")
	sdSync := mailboxv1.File_mailbox_v1_mailbox_proto.Services().ByName("MailboxSyncService")
	if frame.ShouldRunSetup(&cfg) {
		svc.Init(ctx, frame.WithPermissionRegistration(sd))
		if err = svc.RunSetupForProcess(ctx, &cfg); err != nil {
			log.WithError(err).Fatal("setup plan failed")
		}
		log.Info("setup plan complete")
		return
	}

	crypto, err := business.NewCrypto(cfg.EncryptionKey)
	if err != nil {
		log.WithError(err).Fatal("invalid mailbox encryption configuration")
		return
	}
	settingsCli, err := setupSettingsClient(ctx, cfg)
	if err != nil {
		log.WithError(err).Fatal("could not setup settings service client")
		return
	}
	engineConfig, err := buildEngineConfig(cfg)
	if err != nil {
		log.WithError(err).Fatal("invalid mailbox configuration")
		return
	}
	registry := buildProviders(ctx, cfg, settingsCli)
	pool := mgr.GetPool(ctx, datastore.DefaultPoolName)
	engine := &business.Engine{
		Store:       repository.NewStore(pool),
		Crypto:      crypto,
		Credentials: business.NewSettingsCredentialStore(settingsCli),
		Providers:   registry,
		Now:         time.Now,
		Config:      engineConfig,
	}

	server := &handlers.Server{Engine: engine}
	securityMan := svc.SecurityManager()
	authenticator := securityMan.GetAuthenticator(ctx)
	authz := securityMan.GetAuthorizer(ctx)
	procMap := permissions.BuildProcedureMap(sd)
	for procedure, required := range permissions.BuildProcedureMap(sdSync) {
		procMap[procedure] = required
	}
	functionChecker := authorizer.NewFunctionChecker(authz, permissions.ForService(sd).Namespace)
	interceptors, intErr := svc.ConnectDefaultInterceptors(ctx, authenticator,
		connectix.NewFunctionAccessInterceptor(functionChecker, procMap))
	if intErr != nil {
		log.WithError(intErr).Fatal("could not create connect interceptors")
		return
	}
	rpc := connect.NewServer(interceptors...)
	mailboxv1connect.RegisterMailboxServiceHandler(rpc, server)
	mailboxv1connect.RegisterMailboxSyncServiceHandler(rpc, server)

	edge := &handlers.Edge{Engine: engine, WebhookSecret: cfg.WebhookSecret}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /mailbox/oauth/{provider}/callback", edge.OAuthCallback)
	mux.HandleFunc("POST /mailbox/webhooks/{provider}", edge.ProviderWebhook)
	mux.HandleFunc("GET /mailbox/webhooks/{provider}", edge.ProviderWebhook)
	connecthttp.Mount(mux, rpc)

	svc.Init(ctx, frame.WithHTTPHandler(mux))
	engine.Emitter = svc.EventsManager()
	if err = svc.Run(ctx, ""); err != nil {
		log.WithError(err).Fatal("could not run mailbox service")
	}
}

func buildEngineConfig(cfg config.MailboxConfig) (business.Config, error) {
	bodyTTL, err := parseDuration("MAILBOX_BODY_CACHE_TTL", cfg.BodyCacheTTL, 24*time.Hour)
	if err != nil {
		return business.Config{}, err
	}
	stateTTL, err := parseDuration("MAILBOX_OAUTH_STATE_TTL", cfg.OAuthStateTTL, 15*time.Minute)
	if err != nil {
		return business.Config{}, err
	}
	syncInterval, err := parseDuration("MAILBOX_SYNC_INTERVAL", cfg.SyncInterval, 5*time.Minute)
	if err != nil {
		return business.Config{}, err
	}
	syncOverlap, err := parseDuration("MAILBOX_SYNC_OVERLAP", cfg.SyncOverlap, 5*time.Minute)
	if err != nil {
		return business.Config{}, err
	}
	allowedHosts := make([]string, 0)
	for _, host := range strings.Split(cfg.AllowedReturnHosts, ",") {
		if trimmed := strings.TrimSpace(host); trimmed != "" {
			allowedHosts = append(allowedHosts, trimmed)
		}
	}
	allowedImapHosts := make([]string, 0)
	for _, host := range strings.Split(cfg.AllowedImapHosts, ",") {
		if trimmed := strings.TrimSpace(host); trimmed != "" {
			allowedImapHosts = append(allowedImapHosts, trimmed)
		}
	}
	return business.Config{
		ForwardingDomain:    cfg.ForwardingDomain,
		BodyCacheTTL:        bodyTTL,
		DefaultBackfillDays: cfg.DefaultBackfillDays,
		MaxBackfillDays:     cfg.MaxBackfillDays,
		OAuthStateTTL:       stateTTL,
		SyncInterval:        syncInterval,
		SyncOverlap:         syncOverlap,
		SyncMaxMessages:     cfg.SyncMaxMessages,
		SyncBatchLimit:      cfg.SyncBatchLimit,
		AllowedReturnHosts:  allowedHosts,
		AllowedImapHosts:    allowedImapHosts,
	}, nil
}

func setupSettingsClient(
	ctx context.Context,
	cfg config.MailboxConfig,
) (settingsv1connect.SettingsServiceClient, error) {
	if strings.TrimSpace(cfg.SettingsServiceURI) == "" {
		return nil, errors.New("SETTINGS_SERVICE_URI is required")
	}
	return connection.NewServiceClient(ctx, &cfg, apis.ServiceTarget{
		Endpoint:              cfg.SettingsServiceURI,
		WorkloadAPITargetPath: cfg.SettingsServiceWorkloadAPITargetPath,
		ServiceID:             servicecatalog.ServiceSettings,
	}, settingsv1connect.NewSettingsServiceClient)
}

func buildProviders(
	ctx context.Context,
	cfg config.MailboxConfig,
	settingsCli settingsv1connect.SettingsServiceClient,
) map[string]providers.Provider {
	registry := make(map[string]providers.Provider)
	base := strings.TrimRight(cfg.PublicBaseURL, "/")
	gmailRedirect := cfg.GmailRedirectURI
	if gmailRedirect == "" {
		gmailRedirect = base + "/mailbox/oauth/gmail/callback"
	}
	gmailCreds, err := business.LoadProviderOAuthCredentials(ctx, settingsCli, models.ProviderGmail)
	if err == nil {
		registry[models.ProviderGmail] = providers.NewGmail(providers.GmailConfig{
			ClientID:     gmailCreds.ClientID,
			ClientSecret: gmailCreds.ClientSecret,
			RedirectURI:  gmailRedirect,
			AuthURL:      cfg.GmailAuthURL,
			TokenURL:     cfg.GmailTokenURL,
			APIBaseURL:   cfg.GmailAPIBaseURL,
		})
	} else if !errors.Is(err, business.ErrCredentialNotFound) {
		util.Log(ctx).WithError(err).Warn("mailbox: gmail provider disabled; settings credential unavailable")
	}
	microsoftRedirect := cfg.MicrosoftRedirectURI
	if microsoftRedirect == "" {
		microsoftRedirect = base + "/mailbox/oauth/microsoft/callback"
	}
	microsoftCreds, err := business.LoadProviderOAuthCredentials(ctx, settingsCli, models.ProviderMicrosoft)
	if err == nil {
		registry[models.ProviderMicrosoft] = providers.NewMicrosoft(providers.MicrosoftConfig{
			ClientID:     microsoftCreds.ClientID,
			ClientSecret: microsoftCreds.ClientSecret,
			RedirectURI:  microsoftRedirect,
			Tenant:       cfg.MicrosoftTenant,
			AuthBaseURL:  cfg.MicrosoftAuthBaseURL,
			GraphBaseURL: cfg.MicrosoftGraphBaseURL,
		})
	} else if !errors.Is(err, business.ErrCredentialNotFound) {
		util.Log(ctx).WithError(err).Warn("mailbox: microsoft provider disabled; settings credential unavailable")
	}
	registry[models.ProviderImap] = providers.NewIMAP()
	return registry
}

func parseDuration(name, raw string, fallback time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if parsed <= 0 {
		return 0, errInvalidDuration(name)
	}
	return parsed, nil
}

func errInvalidDuration(name string) error {
	return &configError{name: name}
}

type configError struct{ name string }

func (e *configError) Error() string { return e.name + " must be a positive duration" }
