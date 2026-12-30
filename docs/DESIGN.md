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
- Access/refresh tokens, PKCE verifiers and cached message bodies are encrypted with AES-GCM via `MAILBOX_ENCRYPTION_KEY`; tokens are never returned by any API or placed in redirects.
- `return_url` validation prevents open redirects (HTTPS or loopback; optional host allowlist).
- Provider scopes are read-only: Gmail `gmail.readonly`; Microsoft `offline_access User.Read Mail.Read`.

## Sync and body cache

- Sync fetches metadata lists only. Message bodies are fetched lazily when a granted consumer calls `GetMessage(include_body=true)`; the body is encrypted into `body_cipher` with `body_expires_at` (default 24h) and never copied in bulk.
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

## Deliberate v1 limits (next slices)

- Provider pushes currently act as sync triggers; Gmail Pub/Sub and Microsoft Graph subscription lifecycle/delta cursors and OIDC/webhook signature verification are not fully implemented beyond the shared-secret URL. Until then, schedule `RunSync`.
- Forwarding ingestion expects an internal forwarding bridge (service permission `forwarding_ingest`); this repo does not run an SMTP server or inbound mail gateway.
- No send/reply API by design. Future sending would be a separately consented capability with user review.
- Access audit log tables/UI are not yet exposed; lifecycle and message events are the current audit basis. Deletion/export covers all mailbox rows owned by this service.
- Deployment manifests (datastore, HelmRelease, HTTPRoute, Hydra client, Trustage sync schedule) and Stawi CV consumer UI/worker land in follow-up PRs; this repo currently provides the service, contract, SDK, tests and docs.
