# service-mailbox

Shared mailbox connection and normalized email stream service for Ant Investor products.

Any product service can ask a user to connect a mailbox under an explicit, named consumer grant, then consume the user's normalized email stream without owning provider OAuth code, tokens, sync cursors or raw mailbox storage. Stawi CV is the first consumer (application understanding); other services can become consumers with their own user grant.

- Connect API: `mailbox.v1.MailboxService` (`proto/mailbox/v1/mailbox.proto`)
- Sync API: `mailbox.v1.MailboxSyncService` (bounded provider sync pass)
- Go consumer client: `github.com/antinvestor/service-mailbox/sdk/go`
- Events: `mailbox.v1.connection.*` and `mailbox.v1.message.*` plus durable `ListEvents`

## What it owns

- Connected-mailbox lifecycle: start OAuth, callback state/PKCE validation, encrypted token storage and refresh, pause, resume, disconnect/revoke, multiple mailboxes per profile.
- Provider-neutral adapters: Gmail and Microsoft 365/Outlook first-party adapters, plus forwarding aliases as the provider-neutral inbound fallback. The API, engine and datastore are provider-agnostic (`providers.Provider` + optional `DraftClient`); adding Fastmail, iCloud, Yahoo, Zoho, self-hosted IMAP or JMAP means adding an adapter and registering it in `main`, with no API/model/engine changes.
- Permissioned drafts and reply drafts: create, update, delete and list provider-side drafts with `mailbox.drafts.write`. Drafting is an explicit opt-in scope; drafts are never sent by this service and no send RPC exists.
- Bounded initial backfill (default 90 days, configurable up to the service cap) and incremental sync with deduplication and cursor state.
- Normalized message/thread metadata and a short-lived encrypted body cache. Consumers fetch message bodies on demand through the API; whole mailboxes are not copied to consumers.
- Per-consumer user grants. A grant is bound to the service subject that requested consent and to explicit scopes:
  - `mailbox.connections.read`
  - `mailbox.messages.read`
  - `mailbox.events.consume`
  - `mailbox.drafts.write` (explicit opt-in: create/update/delete/list drafts and reply drafts)
- Ordered, idempotent stream events on a durable outbox (`mailbox_events.sequence`) plus platform queue topics.
- Profile export and erase for the mailbox's own connection, grant, message and event records.

## What it does not own

- Application classification, ATS stages, job/search data, candidate tracker or notifications. Those stay in the consumer (for example Stawi CV).
- Mailbox private data for employer-facing products. Stawi Hire never gets mailbox access; it only receives the normal application snapshot/milestone contract from the consumer.
- Sending, replying or autonomous email actions. Provider scopes are read-only; there is no send API.
- In-process timers. `MailboxSyncService.RunSync` is invoked by a scheduler/webhook worker (for example Trustage or a provider webhook).

## Consumer flow

1. Consumer backend calls `StartConnection(provider, consumer, purpose, scopes, return_url, profile_id)` with its service token. For `PROVIDER_GMAIL`/`PROVIDER_MICROSOFT` it returns `authorization_url`; the user's browser completes provider consent.
2. Provider redirects to `/mailbox/oauth/{provider}/callback`. The service validates the single-use hashed state and PKCE verifier, exchanges the code, encrypts tokens, upserts the connection and creates the consumer grant. The browser is redirected to `return_url?mailbox_status=connected&connection_id=...&grant_id=...`.
3. For forwarding, `StartConnection(PROVIDER_FORWARDING)` returns a unique `forwarding_address`; the inbound forwarding bridge delivers verified messages via `IngestForwardingMessage`.
4. Consumer pulls ordered events:
   ```go
   page, err := client.ListEvents(ctx, "", afterSequence, 100)
   // process page.Events, persist page.NextSequence, then continue from it
   ```
   Or subscribes to the platform queue topics (`mailbox.v1.message.received`, etc.) and uses `ListEvents` as the durable catch-up/cursor.
5. When the consumer needs content (for example Stawi CV application extraction), it calls `GetMessage(message_id, include_body=true)` only for the message it is processing. The service fetches the body from the provider if needed and caches it encrypted for a short TTL. Links and content are untrusted data.
6. With a `mailbox.drafts.write` grant, a consumer can create a new draft or a reply/reply-all draft (`CreateDraft`), edit it (`UpdateDraft`), delete it (`DeleteDraft`) or list drafts (`ListDrafts`). The service creates a provider-side draft; it never sends. The user reviews/sends from their mail client.
7. The user can view connections/grants, pause/resume, revoke a grant or disconnect. Disconnect revokes tokens and active grants, clears cached bodies and emits `connection.disconnected`. `DeleteProfileData` erases mailbox records for the profile, including stored draft metadata/text.

## Go consumer snippet

```go
import (
    "context"
    mailboxv1 "github.com/antinvestor/service-mailbox/apps/default/gen/mailbox/v1"
    mailboxsdk "github.com/antinvestor/service-mailbox/sdk/go"
)

client := mailboxsdk.New(mailboxsdk.Config{
    BaseURL:   "https://api.stawi.org",
    AuthToken: serviceToken,
    ProfileID: userProfileID,
    Consumer:  "stawi-cv",
    Purpose:   "Understand application updates from email",
    HTTP:      sharedHTTPClient,
})

start, err := client.StartConnection(ctx, mailboxv1.Provider_PROVIDER_GMAIL,
    "https://stawicv.com/settings/email?connected=1")
// redirect the browser to start.GetAuthorizationUrl()

page, err := client.ListEvents(ctx, "", lastSequence, 100)
// ... process page.GetEvents(), save page.GetNextSequence()

draft, err := client.CreateDraft(ctx, connectionID, nil, nil, nil,
    "", "Thanks, Tuesday works.", messageID, true, "reply-1")
// review/persist draft.GetDraft(); send happens in the user's mail client
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `MAILBOX_ENCRYPTION_KEY` | required in runtime | 32-byte key as 64 hex chars or base64 (16/24-byte keys accepted for local dev). Encrypts OAuth tokens, PKCE verifiers and body cache. |
| `MAILBOX_PUBLIC_BASE_URL` | `https://api.stawi.org` | Base used to build default provider callback URLs. |
| `MAILBOX_ALLOWED_RETURN_HOSTS` | empty (https/loopback) | Comma-separated allowed return_url hosts. |
| `MAILBOX_GMAIL_CLIENT_ID` / `_SECRET` | empty | Gmail OAuth client; provider is disabled when empty. |
| `MAILBOX_GMAIL_REDIRECT_URI` | `${PUBLIC_BASE_URL}/mailbox/oauth/gmail/callback` | Registered Gmail callback URL. |
| `MAILBOX_GMAIL_AUTH_URL` / `_TOKEN_URL` / `_API_BASE_URL` | Google defaults | Provider endpoints (overridable for tests). |
| `MAILBOX_MICROSOFT_CLIENT_ID` / `_SECRET` | empty | Microsoft OAuth client; provider is disabled when empty. |
| `MAILBOX_MICROSOFT_REDIRECT_URI` | `${PUBLIC_BASE_URL}/mailbox/oauth/microsoft/callback` | Registered Microsoft callback URL. |
| `MAILBOX_MICROSOFT_TENANT` | `common` | Microsoft tenant segment. |
| `MAILBOX_MICROSOFT_AUTH_BASE_URL` / `_GRAPH_BASE_URL` | Microsoft defaults | Provider endpoints (overridable for tests). |
| `MAILBOX_FORWARDING_DOMAIN` | `mailbox.stawi.org` | Domain for generated forwarding aliases. |
| `MAILBOX_BODY_CACHE_TTL` | `24h` | Short-lived encrypted body cache lifetime. |
| `MAILBOX_DEFAULT_BACKFILL_DAYS` | `90` | Initial sync window when the consumer does not choose one. |
| `MAILBOX_MAX_BACKFILL_DAYS` | `365` | Upper bound for requested backfill. |
| `MAILBOX_SYNC_INTERVAL` | `5m` | Minimum interval before a connection is due in `RunSync`. |
| `MAILBOX_SYNC_OVERLAP` | `5m` | Overlap re-read on incremental sync to catch late deliveries; dedupe prevents repeats. |
| `MAILBOX_SYNC_MAX_MESSAGES` | `50` | Provider listing budget per connection per pass. |
| `MAILBOX_SYNC_BATCH_LIMIT` | `20` | Connections per batch `RunSync` call. |
| `MAILBOX_OAUTH_STATE_TTL` | `15m` | Single-use consent state lifetime. |
| `MAILBOX_WEBHOOK_SECRET` | empty | Required header `X-Mailbox-Webhook-Secret` or `?secret=` for provider webhook pushes when set. |

Runtime serves Connect RPCs, `GET /mailbox/oauth/{provider}/callback`, and `POST|GET /mailbox/webhooks/{provider}`.

Setup (`DO_SETUP=true` or `setup`) migrates the datastore and registers the `service_mailbox` permission manifest (namespace `service_mailbox`; permissions `connection_manage`, `message_view`, `message_stream_consume`, `consumer_grant_manage`, `forwarding_ingest`, `profile_data_manage`, `sync_run`).

## Provider setup notes

- **Gmail:** enable Gmail API, create a Web OAuth client with the callback URL. Read sync uses `https://www.googleapis.com/auth/gmail.readonly`; requesting drafts adds `https://www.googleapis.com/auth/gmail.compose`. The adapter uses `access_type=offline`, `prompt=consent`, S256 PKCE and incremental consent (`include_granted_scopes`).
- **Microsoft:** register an app with redirect URI, delegated permissions `offline_access`, `User.Read`, `Mail.Read`; requesting drafts asks for `Mail.ReadWrite` (not `Mail.Send`). Callback uses S256 PKCE. Graph reads `/me/messages`, fetches bodies only on demand and creates reply/new drafts through Graph message APIs.
- **Forwarding:** generate a per-user alias. The internal forwarding bridge calls `IngestForwardingMessage` with verified delivery headers and the alias; first delivery marks the connection verified. Forwarding is inbound-only and read-only; it cannot create drafts.
- **Other mailbox providers:** the `providers.Provider` contract is provider-neutral. Add an adapter (for example generic IMAP/SMTP or JMAP) implementing `Provider` and optionally `DraftClient`, register it in `providers`/`main`, and the same consent, grants, connection, sync, draft and event APIs apply without engine, proto or database changes beyond a new provider enum value in the contract.

## Tests

```bash
go test ./...
```

Engine tests start PostgreSQL through testcontainers (or use `TEST_DATABASE_URL` if a local Postgres is listening), exercise OAuth/grant binding, encrypted token storage, sync idempotency/dedupe/refresh/error states, consumer isolation, forwarding ingest, event sequence and export/erase. Provider adapter tests use `httptest` fakes for Gmail and Microsoft Graph. See [docs/integration.md](docs/integration.md) for integration details and [docs/DESIGN.md](docs/DESIGN.md) for design decisions and v1 limits.
