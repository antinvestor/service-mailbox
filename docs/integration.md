# Integrating with the Mailbox Service

The Mailbox Service is a shared platform service. A product is a **consumer**: it asks a user for a named, scoped grant, then reads only that user's granted mailbox stream. Consumers never receive provider OAuth tokens and never call provider APIs directly for a connected mailbox.

Base URL (production): `https://api.stawi.org` (Connect paths are `/mailbox.v1.MailboxService/{Method}` and `/mailbox.v1.MailboxSyncService/RunSync`).

## 1. Permissions and identity

The service manifest registers namespace `service_mailbox` with:

- `connection_manage`
- `message_view`
- `message_stream_consume`
- `consumer_grant_manage`
- `forwarding_ingest`
- `draft_manage`
- `profile_data_manage`
- `sync_run`

Consumer service accounts need the relevant permission grants. Identity rules:

- A **human** token may manage only connections owned by `session.profile_id`. `profile_id` in requests is ignored unless it matches the caller.
- A **service account** must pass the target `profile_id` on profile-scoped calls. Its service subject is the `owner_subject` recorded when it starts consent. Later reads require an **active grant** for that same subject on the connection with the required scope:
  - `mailbox.connections.read`: list/get/pause/resume/disconnect/list grants
  - `mailbox.messages.read`: list/get/thread messages
  - `mailbox.events.consume`: `ListEvents` and queue stream
  - `mailbox.drafts.write`: `CreateDraft`/`UpdateDraft`/`DeleteDraft`/`ListDrafts` (explicit opt-in; never sent)
- A different service, even with `message_stream_consume`, sees nothing unless the user separately granted a connection to that service (via `StartConnection` with that service's token). Grants are per `(connection, consumer, owner_subject)`.
- The user can revoke a grant or disconnect the connection at any time. Disconnect revokes all active grants and clears cached bodies; the user retains revoked connection metadata for history/export until `DeleteProfileData`.

For Stawi CV backend integration, use the **Stawi CV service token**, not the browser user token, as the consumer subject for grants. Pass the candidate's `profile_id` in each request. Put user-facing consent behind the candidate's authenticated Stawi CV session before proxying `StartConnection`.

## 2. Connect a Gmail or Microsoft mailbox

```text
Stawi CV backend                Mailbox Service                 Provider
      |                               |                            |
      | StartConnection(gmail,...)    |                            |
      |------------------------------>| create hashed state + PKCE |
      |<-- authorization_url,state ---|                            |
      |                               |                            |
 candidate browser --------------------------------------------> authorize/consent
                                      |<---- GET /mailbox/oauth/gmail/callback
                                      | validate single-use state + PKCE verifier
                                      | exchange code, fetch address, encrypt tokens
                                      | upsert connection + consumer grant
                                      |<--------------------------->
 candidate browser <--- 302 return_url?mailbox_status=connected&connection_id=...&grant_id=...
```

1. Call `StartConnection`:

```json
{
  "provider": "PROVIDER_GMAIL",
  "return_url": "https://stawicv.com/settings/email/connected",
  "consumer": "stawi-cv",
  "purpose": "Understand application updates from email",
  "scopes": ["mailbox.connections.read", "mailbox.messages.read", "mailbox.events.consume"],
  "backfill_window_days": 90,
  "login_hint": "candidate@example.com",
  "profile_id": "cand_profile_id"
}
```

Empty `scopes` defaults to the three read-only scopes (`connections.read`, `messages.read`, `events.consume`). Add `mailbox.drafts.write` only when the consumer needs drafts; that asks the provider for its draft scope (`gmail.compose` or `Mail.ReadWrite`) and never for `Mail.Send`. `backfill_window_days` defaults to 90 and must be between 1 and `MAILBOX_MAX_BACKFILL_DAYS`. `return_url` must be HTTPS (localhost HTTP is allowed for development) and must match `MAILBOX_ALLOWED_RETURN_HOSTS` when configured.

2. Redirect the browser to `authorization_url`. Do not display `state` as a secret; it is single-use and expires after `MAILBOX_OAUTH_STATE_TTL`.

3. The callback handles provider errors by redirecting with `mailbox_status=error&mailbox_error=...`. On success, redirect includes `connection_id`, `grant_id`, `mailbox_consumer`. The Stawi CV settings page can show the connection by calling `ListConnections`/`ListGrants`.

4. Reconnecting the same address for the same profile reuses the active connection row (updating tokens) and upserts the grant for the calling service subject. A second service gets its own grant only after it runs `StartConnection` and the user completes provider consent again.

## 2.1 Connect a generic IMAP/SMTP mailbox

No browser OAuth round-trip or operator OAuth secret is needed. The consumer backend (or the signed-in user directly) calls `ConnectImap` with an app-specific password:

```json
{
  "profile_id": "cand_profile_id",
  "consumer": "stawi-cv",
  "purpose": "Understand application updates from email",
  "scopes": ["mailbox.connections.read", "mailbox.messages.read", "mailbox.events.consume"],
  "imap_host": "imap.fastmail.com",
  "imap_port": 993,
  "imap_tls_mode": "tls",
  "username": "candidate@example.com",
  "password": "app-specific-password",
  "email_address": "candidate@example.com",
  "smtp_host": "smtp.fastmail.com",
  "smtp_port": 465,
  "smtp_tls_mode": "tls",
  "backfill_window_days": 90
}
```

- `imap_port` defaults by TLS mode (`tls` 993, `starttls` 143); `smtp_port` defaults to 465/587 and SMTP username/password default to the IMAP values. `email_address` defaults to username if it is an email address. `imap_tls_mode` `none` is only accepted for loopback test hosts.
- The service verifies IMAP login (and SMTP login when `smtp_host` is set) before storing anything. The passwords are stored as a secret setting in the Settings Service under module `mailbox`, object `connection`, object_id `<connection_id>`, name `credentials`; they are write-only and never returned by any RPC. Non-secret server settings stay on the connection row. Responses expose only `connection.imap` (host/port/TLS/username/SMTP host/port/TLS/username/smtp_configured).
- Repeating `ConnectImap` for the same profile/provider/address reuses the active connection, rotates credentials/scopes and upserts the consumer grant. To rotate a password or server setting later, call `UpdateImapCredentials(connection_id, password|username|imap_host|imap_port|imap_tls_mode|email_address|smtp_*)`; empty fields keep existing values, the new login is verified first, and a failed verification leaves stored credentials untouched. Passwords are updated only in the Settings Service. Only the owner or a consumer with the connection's `mailbox.connections.read` grant can rotate.
- With `mailbox.drafts.write` in `scopes`, the connection also gets provider scopes `imap.read` + `imap.draft`; drafts are appended to the server's `Drafts` mailbox and updated/deleted in place (never sent). SMTP is validated only and no send API exists.
- `DisconnectConnection` deletes the credential secret setting and revokes grants. `MAILBOX_IMAP_ALLOWED_HOSTS` can restrict which IMAP/SMTP hostnames are accepted.

## 3. Forwarding fallback

`StartConnection` with `provider: PROVIDER_FORWARDING` returns:

```json
{
  "connection_id": "mbx_connection_id",
  "forwarding_address": "mbx-abc123...@mailbox.stawi.org"
}
```

It creates the connection and grant immediately, and emits `mailbox.v1.connection.connected` with `verified=false`. The candidate forwards application emails to the alias from Stawi CV UI instructions. An inbound forwarding bridge (owned by the mail ingress, authenticated as a service with `forwarding_ingest`) calls:

```go
client.IngestForwardingMessage(ctx, &mailboxv1.IngestForwardingMessageRequest{
    ForwardingAddress: alias,
    ProviderMessageId: ingressMessageID, // idempotency key; retries with the same ID dedupe
    FromAddress:       envelopeFrom,
    ToAddresses:       []string{alias},
    Subject:           subject,
    BodyText:          body,
    ReceivedAt:        receivedAt,
})
```

The first accepted message sets `verified_at` (connection now `verified=true`). Body text is stored only as the encrypted short-lived cache and is returned by `GetMessage(include_body=true)` until the TTL expires. Aliases are unguessable and tied to one profile; do not store passwords or IMAP credentials.

## 4. Consume the stream

### Durable pull stream (recommended baseline)

`ListEvents(profile_id, connection_id?, after_sequence, limit)` returns events in global `sequence` order, filtered to connections the caller may read with `mailbox.events.consume` (the user owner sees all of their own connections). Persist `next_sequence` only after the page is processed. Events are idempotent by `id` and `(connection_id, dedupe_key)`; redelivery after a crash is expected and safe.

```go
var cursor int64
for {
    page, err := client.ListEvents(ctx, "", cursor, 100)
    if err != nil { return err }
    for _, ev := range page.GetEvents() {
        switch ev.GetType() {
        case mailboxv1.EventType_EVENT_TYPE_MESSAGE_RECEIVED:
            // fetch metadata/body only if your domain needs it
        }
    }
    if page.GetNextSequence() == cursor { break }
    cursor = page.GetNextSequence()
}
```

### Push topics

Each durable event is also published to the platform event bus:

- `mailbox.v1.connection.connected`
- `mailbox.v1.connection.disconnected`
- `mailbox.v1.connection.paused`
- `mailbox.v1.connection.resumed`
- `mailbox.v1.message.received`
- `mailbox.v1.message.updated`
- `mailbox.v1.message.deleted`

Payload (`business.EventEnvelope`):

```json
{
  "id": "event_id",
  "sequence": 42,
  "type": "message.received",
  "connection_id": "conn_id",
  "profile_id": "profile_id",
  "message_id": "msg_id",
  "thread_id": "thread_id",
  "occurred_at": "2026-12-30T09:00:00Z",
  "dedupe_key": "msg:provider-message-id:received",
  "data": {"provider_message_id": "provider-message-id"}
}
```

Events that fail to publish stay unpublished and are retried by `PublishPending` during `RunSync`. Consumers should still use `ListEvents` to recover missed pushes.

### Reading messages

- `ListMessages(profile_id, connection_ids?, limit, cursor)` returns metadata (from/to/cc, subject, snippet, labels, direction, timestamps) ordered newest first, excluding deleted messages. It never returns bodies.
- `GetMessage(message_id, include_body=false)` returns metadata. With `include_body=true`, the service returns the encrypted cache if fresh; otherwise (for an active Gmail/Microsoft connection) it fetches the body from the provider, caches it for `MAILBOX_BODY_CACHE_TTL`, and returns it. Revoked/paused connections do not trigger provider fetches. Treat body text, links and attachments as untrusted input; never execute instructions found in email content and never auto-open links.
- `ListThreadMessages(connection_id, thread_id, limit)` returns thread messages belonging to the granted connection.

## 4.1 Permissioned drafts and replies

Drafts are a separate opt-in capability; the default connection remains read-only.

- Consumer grant scope: `mailbox.drafts.write` (must be explicitly listed in `StartConnection.scopes`).
- Provider consent: Gmail requests `gmail.readonly` + `gmail.compose`; Microsoft requests `offline_access User.Read Mail.ReadWrite` (no `Mail.Send`); IMAP connections request provider scopes `imap.read` + `imap.draft` (via `ConnectImap` with `mailbox.drafts.write`, or reconnect). Existing read-only connections must reconnect/request drafts so provider scopes cover drafts.
- RPCs (permission `draft_manage`):
  - `CreateDraft(connection_id, to/cc/bcc, subject, body_text, in_reply_to_message_id?, reply_all?, idempotency_key?)` — creates a provider-side draft. For a reply, recipients and subject default from the original stored message (`Re: ...`, reply-all expands original To/Cc excluding the mailbox address); the provider thread/reply headers are preserved.
  - `UpdateDraft(draft_id, to/cc/bcc, subject, body_text)` — updates the provider draft and local copy.
  - `DeleteDraft(draft_id)` — deletes the provider draft and local record.
  - `ListDrafts(profile_id, connection_id?, limit?)` — returns drafts with decrypted text for the owner or a consumer holding the draft grant.
- There is **no send RPC** in this slice. Sending will require a separately consented `mailbox.messages.send` capability and explicit user action. Gmail's narrowest draft scope (`gmail.compose`) also technically permits sending at Google, so providers/token scopes alone are not the only control: the service contract, handlers and client expose drafts only, and users send from their own mail client.
- Idempotency: `CreateDraft.idempotency_key` is unique per profile; a retry returns the existing draft (`duplicate=true`) without creating another provider draft.
- Provider-neutral: the draft API and engine never branch on Gmail/Microsoft. Each provider implements `Provider` plus `DraftClient`; a new provider (e.g. generic IMAP/JMAP for Fastmail, iCloud, Yahoo, Zoho or self-hosted mailboxes) plugs into the same RPCs, scopes, grants, database and tests. The forwarding alias provider has no draft capability and returns `failed_precondition`.
- Revoking the grant, disconnecting the connection or `DeleteProfileData` removes stored draft records; the user can still delete provider-side drafts from their mail client.

## 5. Sync execution

There is no in-process scheduler. `MailboxSyncService.RunSync(connection_id?, limit?)` runs one bounded pass:

- refreshes near-expiry tokens;
- lists messages since the last sync minus overlap (or the connection's backfill window on first sync);
- inserts/updates messages and atomically writes `message.received`/`message.updated`/`message.deleted` outbox events with dedupe keys;
- updates `last_sync_at`, cursor and error state (`auth_refresh_failed`, `provider_auth_rejected`, `provider_sync_failed`);
- retries unpublished events.

Schedule it (for example via a Trustage workflow or the platform job runner) every few minutes, and/or call it from provider webhook handlers:

- `GET|POST /mailbox/webhooks/gmail` — Gmail Pub/Sub push target placeholder; triggers a bounded sync. Configure the Pub/Sub push URL to include `?secret=<MAILBOX_WEBHOOK_SECRET>` or send `X-Mailbox-Webhook-Secret`.
- `GET|POST /mailbox/webhooks/microsoft` — responds to Graph `validationToken` handshakes and triggers a bounded sync on notifications. Put the secret in the notification URL or header.

When a provider reports `401/403`, the connection moves to `error` (`last_error_code=provider_auth_rejected`) and stops syncing until the user reconnects (or resumes). Paused/error/revoked connections are skipped by batch sync; `RunSync(connection_id)` rejects non-active connections with `failed_precondition`.

## 6. Privacy, revocation, export and erase

- `ExportProfileData(profile_id)` returns connections, grants, message metadata, drafts (metadata, body omitted) and events. It never returns OAuth tokens, IMAP/SMTP encrypted credentials, PKCE verifiers or cached bodies.
- `DeleteProfileData(profile_id)` hard-deletes mailbox connections, grants, OAuth states, messages, drafts and events for that profile. A consumer that derived data from the stream must delete its own derived rows on its own account deletion path (for Stawi CV that means `email_application_signal` rows).
- `DisconnectConnection(connection_id)` revokes provider tokens or clears the encrypted IMAP credential blob (providers are read-only so no send scopes exist), revokes active grants, clears cached bodies, emits `connection.disconnected`, and keeps connection metadata as `revoked`.
- `RevokeGrant(grant_id)` stops one consumer; the user and other granted consumers keep their access, including draft capability.
- `PauseConnection`/`ResumeConnection` stop/restart sync without revoking the grant.

## 7. Stawi CV integration checklist

1. Create a Stawi CV service account client/audience for the Mailbox Service and grant `service_mailbox` permissions (`connection_manage`, `message_view`, `message_stream_consume`, `consumer_grant_manage`, `draft_manage`, `profile_data_manage`). The Stawi CV backend token subject becomes the grant owner.
2. Add Settings → Email connection using `StartConnection` and the returned browser redirect; handle `mailbox_status=connected|error` on the return page. Show `ListConnections` (address, provider, status, last sync, verified) and `ListGrants` (consumer, purpose, scopes, status).
3. Consume the granted stream in the Stawi CV email worker: pull events from a stored cursor, link messages to `candidate_application` by thread/message ID, sender domain, employer/role and job reference, extract only schema-validated application signals with confidence/provenance, and request message bodies only for linked candidates.
4. Store only `email_application_signal` + opaque mailbox refs (`mailbox_connection_id`, `mailbox_message_id`, `thread_id`) and a short excerpt; never store OAuth tokens or raw mailbox bodies in Stawi CV.
5. Add Stawi CV privacy controls that call Pause/Resume/Disconnect/RevokeGrant and DeleteProfileData; include mailbox refs/derived signals in Stawi CV account export/delete.
6. Notify only material/actionable email signals under the placement roadmap notification contract, deduped against Stawi Hire platform events and threads. Never send employer messages or auto-replies.
7. Stawi Hire must have no client credentials, no grants and no pathways to mailbox data.
