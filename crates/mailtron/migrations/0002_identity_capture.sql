-- Private import staging, not operative users or an authentication source.
-- The immutable descriptor includes all table names/columns, including empty
-- tables. Numeric table ordinals avoid coercing arbitrary legacy names to text.
CREATE TABLE mailtron.identity_imports (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_key text COLLATE "C" NOT NULL UNIQUE
        CHECK (octet_length(source_key) BETWEEN 1 AND 256),
    codec_version integer NOT NULL CHECK (codec_version = 1),
    descriptor bytea NOT NULL,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    table_count bigint NOT NULL CHECK (table_count >= 0),
    row_count bigint NOT NULL CHECK (row_count >= 0),
    status text NOT NULL DEFAULT 'captured' CHECK (status = 'captured'),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE mailtron.identity_import_rows (
    import_id bigint NOT NULL REFERENCES mailtron.identity_imports(id),
    table_ordinal bigint NOT NULL CHECK (table_ordinal >= 0),
    ordinal bigint NOT NULL CHECK (ordinal >= 0),
    rowid bigint,
    payload bytea NOT NULL,
    PRIMARY KEY (import_id, table_ordinal, ordinal)
);

-- Separate from runtime_schema: serving still implements runtime contract 1.
CREATE VIEW mailtron.identity_capture_schema AS SELECT 2::bigint AS version;

REVOKE ALL ON mailtron.identity_imports, mailtron.identity_import_rows,
    mailtron.identity_capture_schema FROM PUBLIC, mailtron_app, mailtron_dovecot;
REVOKE ALL ON SEQUENCE mailtron.identity_imports_id_seq
    FROM PUBLIC, mailtron_app, mailtron_dovecot;
