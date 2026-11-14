-- Additive projection; legacy timestamp TEXT remains byte-comparable data.
-- No new timestamps, source normalization, or implicit credential issuance.
CREATE TABLE rmail.identity_webauthn_projections (
    generation_id bigint PRIMARY KEY REFERENCES rmail.identity_generations(id),
    mapping bytea NOT NULL,
    credential_count bigint NOT NULL CHECK (credential_count >= 0)
);

CREATE TABLE rmail.identity_webauthn (
    generation_id bigint NOT NULL,
    import_id bigint NOT NULL,
    source_table_ordinal bigint NOT NULL CHECK (source_table_ordinal >= 0),
    source_row_ordinal bigint NOT NULL CHECK (source_row_ordinal >= 0),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    id bigint NOT NULL,
    box_address text COLLATE "C",
    credential_id text COLLATE "C" NOT NULL,
    public_key text COLLATE "C" NOT NULL,
    sign_count bigint NOT NULL,
    session_password text COLLATE "C",
    session_password_expires_legacy text COLLATE "C",
    aaguid text COLLATE "C",
    created_legacy text COLLATE "C" NOT NULL,
    updated_legacy text COLLATE "C",
    last_used_legacy text COLLATE "C",
    PRIMARY KEY (generation_id, id),
    UNIQUE (generation_id, credential_id),
    UNIQUE (generation_id, source_table_ordinal, source_row_ordinal),
    FOREIGN KEY (generation_id, import_id)
        REFERENCES rmail.identity_generations(id, import_id),
    FOREIGN KEY (generation_id)
        REFERENCES rmail.identity_webauthn_projections(generation_id),
    FOREIGN KEY (import_id, source_table_ordinal, source_row_ordinal)
        REFERENCES rmail.identity_import_rows(import_id, table_ordinal, ordinal)
);
-- Nullable and orphan box references are preserved; source-side FK/CASCADE and
-- future authorized account deletion are separate migration/lifecycle contracts.
CREATE INDEX identity_webauthn_box ON rmail.identity_webauthn(generation_id, box_address);

CREATE VIEW rmail.identity_passdb_session WITH (security_barrier = true) AS
    SELECT u.username, u.domain_name AS domain, w.session_password AS password
    FROM rmail.identity_webauthn w
    JOIN rmail.identity_users u
        ON u.generation_id = w.generation_id AND u.address = w.box_address
    JOIN rmail.identity_generations g ON g.id = w.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active' AND u.disabled IS FALSE
        AND w.session_password_expires_legacy >
            to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') COLLATE "C";
-- Deliberately no NULL-password filter, ORDER BY, LIMIT or DISTINCT. Dovecot
-- receives the same multiplicity; SQL multi-match is not an all-password search.
-- Only the explicit TEXT source profile is represented, not arbitrary SQLite
-- storage-class/date-affinity behavior. Expiry is not cast to a PG timestamp.
REVOKE ALL ON rmail.identity_webauthn_projections, rmail.identity_webauthn,
    rmail.identity_passdb_session FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT ON rmail.identity_passdb_session TO rmail_dovecot;
