-- Per-user ownership for contacts plus encrypted server-side application sessions.
-- owner_id is nullable only so the operator can backfill legacy rows explicitly.

ALTER TABLE contacts ADD COLUMN owner_id TEXT;

CREATE INDEX IF NOT EXISTS contacts_owner_display_name_idx
    ON contacts(owner_id, display_name COLLATE NOCASE);

CREATE TRIGGER IF NOT EXISTS contacts_require_owner_insert
BEFORE INSERT ON contacts
WHEN NEW.owner_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'contacts.owner_id is required');
END;

CREATE TRIGGER IF NOT EXISTS contacts_require_owner_update
BEFORE UPDATE OF owner_id ON contacts
WHEN NEW.owner_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'contacts.owner_id is required');
END;

CREATE TABLE IF NOT EXISTS app_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    first_name TEXT NOT NULL CHECK (length(CAST(first_name AS BLOB)) <= 512),
    last_name TEXT NOT NULL CHECK (length(CAST(last_name AS BLOB)) <= 512),
    access_token_enc TEXT NOT NULL,
    refresh_token_enc TEXT NOT NULL,
    access_expires_at INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    refresh_lock_until INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS app_sessions_user_id_idx ON app_sessions(user_id);
CREATE INDEX IF NOT EXISTS app_sessions_last_seen_idx ON app_sessions(last_seen_at);
