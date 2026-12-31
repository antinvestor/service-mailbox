# Design notes and v1 boundaries

The placement-engine roadmap (`stawi-opportunities/opportunities` docs PR for the 2026-12-29 roadmap) defines the product need: connected email is a reusable Mailbox Service, not Stawi CV-local code. This file records implementation choices and the deliberate v1 limits.

## Separate service and contract

- Repo/module: `github.com/antinvestor/service-mailbox`.
- Independent datastore, deployment, secrets and callback routes. Consumers never hold provider credentials.
- `mailbox.v1.MailboxService` is the only API for owners and consumers; `mailbox.v1.MailboxSyncService` runs bounded provider sync for a scheduler/webhook worker.
- No consumer domain types appear in the proto or database. Application classification, job/matching and ATS stages remain in Stawi CV.

## Grants are bound to the consenting service subject

`StartConnection` records the caller's normalized service subject as `owner_subject` on the OAuth state. After provider consent, the grant is upserted for `(connection, consumer, owner_subject)` and the requested scopes. Later consumer requests require an active grant for that same subject and scope, even though the token also carries `service_mailbox` permissions. Another service must run its own user consent flow.

Humans (non-service-account tokens) can manage connections and read their own profile's connections/messages/events without a grant row; they cannot act on another profile. Service accounts must pass the target `profile_id`.

## OAuth and tokens

- Authorization code + S256 PKCE; verifier stored encrypted in the state row.
- State is stored as SHA-256, expires after `MAILBOX_OAUTH_STATE_TTL`, and is consumed by a conditional update so a replay fails.
- Access/refresh tokens and IMAP/SMTP passwords are secret settings in the Settings Service (module `mailbox`: connection credentials under object `connection`, provider OAuth client credentials under object `provider`), audited and sealed by the Settings Service. Connections store only non-secret metadata. `MAILBOX_ENCRYPTION_KEY` protects local transient data (PKCE verifiers and cached message/draft bodies). Tokens are never returned by any API or placed in redirects.
- `return_url` validation prevents open redirects (HTTPS or loopback; optional host allowlist).
- Default provider scopes are read-only: Gmail `gmail.readonly`; Microsoft `offline_access User.Read Mail.Read`. A draft grant explicitly requests Gmail `gmail.compose` or Microsoft `offline_access User.Read Mail.ReadWrite` (never `Mail.Send`). Gmail has no draft-only write scope; the service still exposes no send RPC and never calls a send endpoint.
- The provider contract is provider-neutral: `Provider` plus optional `DraftClient`; `Gmail`, `Microsoft` and generic IMAP/SMTP are first-party adapters, and the core/API/datastore never branch on provider name for drafts (arbitrary provider names are covered by tests). Adding another protocol such as JMAP requires only a new adapter implementation and registry/config entry; the forwarding provider stays inbound-only.
- Generic IMAP/SMTP stores non-secret server settings on the connection row and passwords as a secret setting in the Settings Service (never returned; write-only). `ConnectImap` verifies IMAP login (and optional SMTP login) before storing; `UpdateImapCredentials` verifies rotation before replacing the secret; disconnect deletes the secret setting. `none` TLS is loopback-only, and operators can set `MAILBOX_IMAP_ALLOWED_HOSTS` to restrict egress. Only non-secret host/port/TLS/username fields are exposed on `MailboxConnection.imap`. The adapter implements `Provider` + `DraftClient` only; SMTP is validated but never used to send.

## Sync and body cache

- Sync fetches metadata lists only. Message bodies are fetched lazily when a granted consumer calls `GetMessage(include_body=true)`; the body is encrypted into `body_cipher` with `body_expires_at` (default 24h) and never copied in bulk.
- Drafts are stored in `mailbox_drafts` with encrypted `body_cipher` and provider draft/message/thread IDs. `CreateDraft` creates a real provider draft (or reply draft with thread/reply headers); `UpdateDraft`/`DeleteDraft` update the provider copy; no send endpoint or capability is exposed in this slice. Idempotency keys prevent duplicate drafts on retry. Provider failures do not create local rows.
- Initial sync uses the connection's backfill window (default 90 days, capped by config). Incremental sync re-reads a small overlap before `last_sync_at`; message upsert dedupe by `(connection_id, provider_message_id)` and semantic JSON comparison prevent repeat events.
- Gmail trash label and Microsoft deleted/draft filters are respected: moves to trash become `message.deleted`; drafts are not listed.
- Provider metadata is minimal: headers/recipients/subject/snippet/labels/timestamp/attachment count. Attachments are not downloaded in v1.

## Durable event stream and outbox

- `mailbox_events` is the durable outbox and pull stream. `sequence` is allocated from the `mailbox_event_seq` sequence before insert so it is monotonic; dedupe uses a partial unique index on `(connection_id, dedupe_key)`.
- `ListEvents` filters by active grants and returns only connections the caller may consume. Consumers advance a sequence cursor.
- Published events go to platform topics `mailbox.v1.<type>` with `EventEnvelope`; publish failure leaves `published_at` null and `RunSync` retries `PublishPending`.
- Per-event dedupe: `message.received` once per provider message, `message.updated` by content fingerprint, `message.deleted` once, connection lifecycle events by timestamped action key.

## Storage and concurrency

- Partial unique indexes enforce one active connection per `(profile, provider, lower(address))`, one active grant per `(connection, consumer, owner_subject)`, and one message per `(connection, provider_message_id)`.
- Conditional writes/rows-affected decide races (OAuth state consume, revoke, sync dedupe); no `SELECT FOR UPDATE` and no advisory locks.
- Table-qualified updates are used for map updates; update results are checked so a missing row returns `not found`.
- Process-local work (OAuth callback, sync, event publishing, profile erase) runs under the allow-listed system principal `service-mailbox` so callbacks have no user claims; application-layer profile/grant checks still govern API access.

## Draft capability and provider extensibility

`providers.Provider` is read-only sync; `providers.DraftClient` adds create/update/delete draft; `providers.Capability` lets `StartConnection` request only the scopes a consumer needs. `Gmail` implements drafts with `users.drafts` and RFC 822 reply headers (`In-Reply-To`/`References`), using `gmail.compose`; `Microsoft` uses Graph `createReply`/messages drafts with `Mail.ReadWrite`. The `Sender` interface is reserved for a later explicitly consented send slice and no adapter implements it.

The engine resolves providers from its registry by name (`Engine.Providers`) and accepts any OAuth-based provider through the same consent/PKCE flow. Non-OAuth providers use a dedicated flow (`ConnectImap` for generic IMAP/SMTP), and forwarding is direct alias creation inbound-only. `Gmail`, `Microsoft` and `IMAP` all share the same grant, sync, event and draft pipeline without provider-name branches in the core. IMAP draft operations use `APPEND`/`STORE \Deleted`/`EXPUNGE` against the detected `Drafts` mailbox, `Message-ID` for draft lookup/update and `In-Reply-To`/`References` for reply threading; message identity is `uidValidity:uid` and body fetch validates UIDVALIDITY.

## Deliberate v1 limits (next slices)

- Provider pushes currently act as sync triggers; Gmail Pub/Sub and Microsoft Graph subscription lifecycle/delta cursors and OIDC/webhook signature verification are not fully implemented beyond the shared-secret URL. Until then, schedule `RunSync`.
- Forwarding ingestion expects an internal forwarding bridge (service permission `forwarding_ingest`); this repo does not run an SMTP server or inbound mail gateway.
- No send/reply API by design. Future sending would be a separately consented capability with user review.
- Access audit log tables/UI are not yet exposed; lifecycle and message events are the current audit basis. Deletion/export covers all mailbox rows owned by this service.
- Deployment manifests (datastore, HelmRelease, HTTPRoute, Hydra client, sync CronJob) are in `stawi.org/deployment.manifests`; Stawi CV consumer UI/worker and any JMAP adapter land in follow-up PRs. IMAP is usable immediately with no operator OAuth secrets; Gmail/Microsoft stay disabled until their OAuth client secrets are configured.
- Send is deliberately absent. Adding it requires an explicit `mailbox.messages.send` scope, separate user consent, attachment handling, audit/rate limits and an explicit user-approved action; it must never be an automatic reply.
