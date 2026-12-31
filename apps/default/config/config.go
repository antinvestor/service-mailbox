// Copyright 2023-2026 Ant Investor Ltd. Apache License 2.0.
package config

import fconfig "github.com/pitabwire/frame/v3/config"

// MailboxConfig is the process configuration for the shared mailbox service.
// Per-mailbox credentials and provider OAuth client credentials live in the
// Settings Service (module mailbox), never in environment variables or the
// mailbox datastore. MAILBOX_ENCRYPTION_KEY only protects local transient
// data (the short-lived message body cache and OAuth PKCE verifier).
type MailboxConfig struct {
	fconfig.ConfigurationDefault

	PublicBaseURL                        string `env:"MAILBOX_PUBLIC_BASE_URL" envDefault:"https://api.stawi.org"`
	EncryptionKey                        string `env:"MAILBOX_ENCRYPTION_KEY" envDefault:""`
	SettingsServiceURI                   string `env:"SETTINGS_SERVICE_URI" envDefault:""`
	SettingsServiceWorkloadAPITargetPath string `env:"SETTINGS_SERVICE_WORKLOAD_API_TARGET_PATH" envDefault:"/ns/profile/sa/service-settings"`
	ForwardingDomain                     string `env:"MAILBOX_FORWARDING_DOMAIN" envDefault:"mailbox.stawi.org"`

	AllowedReturnHosts string `env:"MAILBOX_ALLOWED_RETURN_HOSTS" envDefault:""`
	AllowedImapHosts   string `env:"MAILBOX_IMAP_ALLOWED_HOSTS" envDefault:""`

	GmailRedirectURI string `env:"MAILBOX_GMAIL_REDIRECT_URI" envDefault:""`
	GmailAuthURL     string `env:"MAILBOX_GMAIL_AUTH_URL" envDefault:"https://accounts.google.com/o/oauth2/v2/auth"`
	GmailTokenURL    string `env:"MAILBOX_GMAIL_TOKEN_URL" envDefault:"https://oauth2.googleapis.com/token"`
	GmailAPIBaseURL  string `env:"MAILBOX_GMAIL_API_BASE_URL" envDefault:"https://gmail.googleapis.com/gmail/v1"`

	MicrosoftRedirectURI  string `env:"MAILBOX_MICROSOFT_REDIRECT_URI" envDefault:""`
	MicrosoftTenant       string `env:"MAILBOX_MICROSOFT_TENANT" envDefault:"common"`
	MicrosoftAuthBaseURL  string `env:"MAILBOX_MICROSOFT_AUTH_BASE_URL" envDefault:"https://login.microsoftonline.com"`
	MicrosoftGraphBaseURL string `env:"MAILBOX_MICROSOFT_GRAPH_BASE_URL" envDefault:"https://graph.microsoft.com/v1.0"`

	WebhookSecret       string `env:"MAILBOX_WEBHOOK_SECRET" envDefault:""`
	BodyCacheTTL        string `env:"MAILBOX_BODY_CACHE_TTL" envDefault:"24h"`
	DefaultBackfillDays int    `env:"MAILBOX_DEFAULT_BACKFILL_DAYS" envDefault:"90"`
	MaxBackfillDays     int    `env:"MAILBOX_MAX_BACKFILL_DAYS" envDefault:"365"`
	SyncInterval        string `env:"MAILBOX_SYNC_INTERVAL" envDefault:"5m"`
	SyncOverlap         string `env:"MAILBOX_SYNC_OVERLAP" envDefault:"5m"`
	SyncMaxMessages     int    `env:"MAILBOX_SYNC_MAX_MESSAGES" envDefault:"50"`
	SyncBatchLimit      int    `env:"MAILBOX_SYNC_BATCH_LIMIT" envDefault:"20"`
	OAuthStateTTL       string `env:"MAILBOX_OAUTH_STATE_TTL" envDefault:"15m"`
}
