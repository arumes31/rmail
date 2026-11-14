-- New Rmail configuration storage; this does not import any legacy data.
-- The bootstrap role owns the database; rmail_migrator owns this schema.
CREATE TABLE rmail.server_settings (
    key text COLLATE "C" PRIMARY KEY,
    value jsonb NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Runtime may inspect compatibility without access to the migration ledger.
CREATE VIEW rmail.runtime_schema AS SELECT 1::bigint AS version;

REVOKE ALL ON rmail.server_settings, rmail.runtime_schema FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.server_settings TO rmail_app;
GRANT SELECT ON rmail.runtime_schema TO rmail_app;
-- Dovecot gets no access until its narrowly scoped identity views exist.
