CREATE TABLE IF NOT EXISTS mailbox_connections (
    id varchar(50) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by varchar(50) NOT NULL DEFAULT '',
    modified_by varchar(50) NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 0,
    tenant_id varchar(50) NOT NULL DEFAULT '',
    partition_id varchar(50) NOT NULL DEFAULT '',
    access_id varchar(50) NOT NULL DEFAULT '',
    deleted_at timestamptz,
    profile_id varchar(80) NOT NULL,
    provider varchar(20) NOT NULL,
    address varchar(320) NOT NULL,
    status varchar(20) NOT NULL,
    provider_scopes jsonb NOT NULL DEFAULT '[]',
    backfill_window_days integer NOT NULL DEFAULT 90,
    access_token_cipher text NOT NULL DEFAULT '',
    refresh_token_cipher text NOT NULL DEFAULT '',
    token_expires_at timestamptz,
    sync_cursor text NOT NULL DEFAULT '',
    last_sync_at timestamptz,
    last_error_code varchar(80) NOT NULL DEFAULT '',
    verified_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_connections_active
    ON mailbox_connections (profile_id, provider, lower(address))
    WHERE deleted_at IS NULL AND status <> 'revoked';
CREATE INDEX IF NOT EXISTS idx_mailbox_connections_profile
    ON mailbox_connections (profile_id);
CREATE INDEX IF NOT EXISTS idx_mailbox_connections_due
    ON mailbox_connections (status, last_sync_at);

CREATE TABLE IF NOT EXISTS mailbox_consumer_grants (
    id varchar(50) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by varchar(50) NOT NULL DEFAULT '',
    modified_by varchar(50) NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 0,
    tenant_id varchar(50) NOT NULL DEFAULT '',
    partition_id varchar(50) NOT NULL DEFAULT '',
    access_id varchar(50) NOT NULL DEFAULT '',
    deleted_at timestamptz,
    connection_id varchar(50) NOT NULL,
    consumer varchar(80) NOT NULL,
    purpose varchar(300) NOT NULL DEFAULT '',
    scopes jsonb NOT NULL DEFAULT '[]',
    status varchar(20) NOT NULL,
    owner_subject varchar(200) NOT NULL,
    revoked_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_grants_active
    ON mailbox_consumer_grants (connection_id, consumer, owner_subject)
    WHERE deleted_at IS NULL AND status = 'active';
CREATE INDEX IF NOT EXISTS idx_mailbox_grants_connection
    ON mailbox_consumer_grants (connection_id);
CREATE INDEX IF NOT EXISTS idx_mailbox_grants_owner
    ON mailbox_consumer_grants (owner_subject);

CREATE TABLE IF NOT EXISTS mailbox_oauth_states (
    id varchar(50) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by varchar(50) NOT NULL DEFAULT '',
    modified_by varchar(50) NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 0,
    tenant_id varchar(50) NOT NULL DEFAULT '',
    partition_id varchar(50) NOT NULL DEFAULT '',
    access_id varchar(50) NOT NULL DEFAULT '',
    deleted_at timestamptz,
    state_hash varchar(64) NOT NULL,
    profile_id varchar(80) NOT NULL,
    owner_subject varchar(200) NOT NULL,
    provider varchar(20) NOT NULL,
    consumer varchar(80) NOT NULL,
    purpose varchar(300) NOT NULL DEFAULT '',
    scopes jsonb NOT NULL DEFAULT '[]',
    return_url text NOT NULL,
    backfill_window_days integer NOT NULL DEFAULT 90,
    login_hint varchar(320) NOT NULL DEFAULT '',
    pkce_verifier_cipher text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_oauth_states_hash ON mailbox_oauth_states (state_hash);
CREATE INDEX IF NOT EXISTS idx_mailbox_oauth_states_expires ON mailbox_oauth_states (expires_at);

CREATE TABLE IF NOT EXISTS mailbox_messages (
    id varchar(50) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by varchar(50) NOT NULL DEFAULT '',
    modified_by varchar(50) NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 0,
    tenant_id varchar(50) NOT NULL DEFAULT '',
    partition_id varchar(50) NOT NULL DEFAULT '',
    access_id varchar(50) NOT NULL DEFAULT '',
    deleted_at timestamptz,
    connection_id varchar(50) NOT NULL,
    profile_id varchar(80) NOT NULL,
    provider_message_id varchar(320) NOT NULL,
    thread_id varchar(320) NOT NULL DEFAULT '',
    direction varchar(20) NOT NULL DEFAULT 'inbound',
    from_address varchar(320) NOT NULL DEFAULT '',
    to_addresses jsonb NOT NULL DEFAULT '[]',
    cc_addresses jsonb NOT NULL DEFAULT '[]',
    subject text NOT NULL DEFAULT '',
    snippet text NOT NULL DEFAULT '',
    labels jsonb NOT NULL DEFAULT '[]',
    attachment_count integer NOT NULL DEFAULT 0,
    received_at timestamptz NOT NULL,
    is_deleted boolean NOT NULL DEFAULT false,
    body_cipher text NOT NULL DEFAULT '',
    body_expires_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_messages_provider
    ON mailbox_messages (connection_id, provider_message_id)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_mailbox_messages_connection_received
    ON mailbox_messages (connection_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_mailbox_messages_profile_received
    ON mailbox_messages (profile_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_mailbox_messages_thread
    ON mailbox_messages (connection_id, thread_id);

CREATE SEQUENCE IF NOT EXISTS mailbox_event_seq;

CREATE TABLE IF NOT EXISTS mailbox_drafts (
    id varchar(50) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by varchar(50) NOT NULL DEFAULT '',
    modified_by varchar(50) NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 0,
    tenant_id varchar(50) NOT NULL DEFAULT '',
    partition_id varchar(50) NOT NULL DEFAULT '',
    access_id varchar(50) NOT NULL DEFAULT '',
    deleted_at timestamptz,
    connection_id varchar(50) NOT NULL,
    profile_id varchar(80) NOT NULL,
    provider_draft_id varchar(320) NOT NULL,
    provider_message_id varchar(320) NOT NULL DEFAULT '',
    thread_id varchar(320) NOT NULL DEFAULT '',
    in_reply_to_message_id varchar(50) NOT NULL DEFAULT '',
    to_addresses jsonb NOT NULL DEFAULT '[]',
    cc_addresses jsonb NOT NULL DEFAULT '[]',
    bcc_addresses jsonb NOT NULL DEFAULT '[]',
    subject text NOT NULL DEFAULT '',
    body_cipher text NOT NULL DEFAULT '',
    idempotency_key varchar(200) NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_drafts_idem
    ON mailbox_drafts (profile_id, idempotency_key)
    WHERE idempotency_key <> '' AND deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_drafts_provider
    ON mailbox_drafts (connection_id, provider_draft_id)
    WHERE provider_draft_id <> '' AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_mailbox_drafts_conn
    ON mailbox_drafts (connection_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mailbox_drafts_profile
    ON mailbox_drafts (profile_id, created_at DESC);

CREATE TABLE IF NOT EXISTS mailbox_events (
    id varchar(50) PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    modified_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by varchar(50) NOT NULL DEFAULT '',
    modified_by varchar(50) NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 0,
    tenant_id varchar(50) NOT NULL DEFAULT '',
    partition_id varchar(50) NOT NULL DEFAULT '',
    access_id varchar(50) NOT NULL DEFAULT '',
    deleted_at timestamptz,
    connection_id varchar(50) NOT NULL,
    profile_id varchar(80) NOT NULL,
    type varchar(40) NOT NULL,
    message_id varchar(50) NOT NULL DEFAULT '',
    thread_id varchar(320) NOT NULL DEFAULT '',
    occurred_at timestamptz NOT NULL,
    dedupe_key varchar(200) NOT NULL DEFAULT '',
    data jsonb NOT NULL DEFAULT '{}',
    published_at timestamptz,
    sequence bigint NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_events_sequence ON mailbox_events (sequence);
CREATE UNIQUE INDEX IF NOT EXISTS uq_mailbox_events_dedupe
    ON mailbox_events (connection_id, dedupe_key)
    WHERE dedupe_key <> '' AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_mailbox_events_profile_seq
    ON mailbox_events (profile_id, sequence);
CREATE INDEX IF NOT EXISTS idx_mailbox_events_connection_seq
    ON mailbox_events (connection_id, sequence);
CREATE INDEX IF NOT EXISTS idx_mailbox_events_unpublished
    ON mailbox_events (published_at)
    WHERE published_at IS NULL AND deleted_at IS NULL;
