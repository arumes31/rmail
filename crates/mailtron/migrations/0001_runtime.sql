-- New Mailtron configuration storage; this does not import any legacy data.
-- The bootstrap role owns the database; mailtron_migrator owns this schema.
CREATE TABLE mailtron.server_settings (
    key text COLLATE "C" PRIMARY KEY,
    value jsonb NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Runtime may inspect compatibility without access to the migration ledger.
CREATE VIEW mailtron.runtime_schema AS SELECT 1::bigint AS version;

REVOKE ALL ON mailtron.server_settings, mailtron.runtime_schema FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mailtron.server_settings TO mailtron_app;
GRANT SELECT ON mailtron.runtime_schema TO mailtron_app;
-- Dovecot gets no access until its narrowly scoped identity views exist.
