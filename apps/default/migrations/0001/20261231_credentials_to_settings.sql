-- Mailbox credentials (OAuth tokens and IMAP/SMTP passwords) are secret
-- settings in the Settings Service, keyed by connection id. The connection row
-- keeps only non-secret IMAP/SMTP server configuration.
ALTER TABLE mailbox_connections
    ADD COLUMN IF NOT EXISTS imap_config jsonb NOT NULL DEFAULT '{}';

-- No connection existed when this migration was written; old columns are
-- dropped after the new service stops reading them. IF EXISTS keeps fresh and
-- already-migrated databases idempotent.
ALTER TABLE mailbox_connections DROP COLUMN IF EXISTS access_token_cipher;
ALTER TABLE mailbox_connections DROP COLUMN IF EXISTS refresh_token_cipher;
