-- Typed identities are staged privately. Only an explicit activation makes a
-- generation visible through the restricted Dovecot views below.
CREATE TABLE rmail.identity_generations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    import_id bigint NOT NULL UNIQUE REFERENCES rmail.identity_imports(id),
    mapping bytea NOT NULL,
    projection_version integer NOT NULL CHECK (projection_version = 1),
    domain_count bigint NOT NULL CHECK (domain_count >= 0),
    user_count bigint NOT NULL CHECK (user_count >= 0),
    status text NOT NULL DEFAULT 'staged' CHECK (status IN ('staged', 'active')),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (id, import_id)
);

CREATE TABLE rmail.identity_domains (
    generation_id bigint NOT NULL,
    import_id bigint NOT NULL,
    source_table_ordinal bigint NOT NULL CHECK (source_table_ordinal >= 0),
    source_row_ordinal bigint NOT NULL CHECK (source_row_ordinal >= 0),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    name text COLLATE "C" NOT NULL,
    created_legacy text COLLATE "C",
    updated_legacy text COLLATE "C",
    domain_bin boolean,
    forward boolean,
    force_route boolean,
    disabled boolean,
    domain_bin_address text COLLATE "C",
    forward_domain text COLLATE "C",
    force_route_host text COLLATE "C",
    outbound_ip text COLLATE "C",
    outbound_ehlo text COLLATE "C",
    reference_id text COLLATE "C",
    PRIMARY KEY (generation_id, name),
    UNIQUE (generation_id, source_table_ordinal, source_row_ordinal),
    FOREIGN KEY (generation_id, import_id)
        REFERENCES rmail.identity_generations(id, import_id),
    FOREIGN KEY (import_id, source_table_ordinal, source_row_ordinal)
        REFERENCES rmail.identity_import_rows(import_id, table_ordinal, ordinal)
);

CREATE TABLE rmail.identity_users (
    generation_id bigint NOT NULL,
    import_id bigint NOT NULL,
    source_table_ordinal bigint NOT NULL CHECK (source_table_ordinal >= 0),
    source_row_ordinal bigint NOT NULL CHECK (source_row_ordinal >= 0),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    address text COLLATE "C" NOT NULL,
    username text COLLATE "C" NOT NULL,
    password text COLLATE "C" NOT NULL,
    home text COLLATE "C" NOT NULL,
    domain_name text COLLATE "C",
    uid bigint NOT NULL,
    gid bigint,
    name text COLLATE "C",
    reference_id text COLLATE "C",
    disabled boolean,
    domain_admin boolean,
    super_admin boolean,
    strict_from_disabled boolean,
    redirect_only boolean,
    discard boolean,
    internal_only boolean,
    copy_to_sent boolean,
    created_legacy text COLLATE "C",
    updated_legacy text COLLATE "C",
    redirect_to_legacy text COLLATE "C",
    quota_legacy text COLLATE "C",
    PRIMARY KEY (generation_id, address),
    -- Ordinary PostgreSQL uniqueness keeps NULL domain values distinct.
    UNIQUE (generation_id, username, domain_name),
    UNIQUE (generation_id, source_table_ordinal, source_row_ordinal),
    FOREIGN KEY (generation_id, import_id)
        REFERENCES rmail.identity_generations(id, import_id),
    FOREIGN KEY (import_id, source_table_ordinal, source_row_ordinal)
        REFERENCES rmail.identity_import_rows(import_id, table_ordinal, ordinal)
);

-- The pointer is the sole source of active visibility. No domain FK, cascade,
-- reference-ID uniqueness or implicit active generation is introduced.
CREATE TABLE rmail.identity_activation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    generation_id bigint REFERENCES rmail.identity_generations(id),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    activation_intent bytea
);
INSERT INTO rmail.identity_activation (singleton) VALUES (true);

-- Runtime contract 1 and capture contract 2 remain independent of ledger 3.
CREATE VIEW rmail.identity_projection_schema AS SELECT 1::bigint AS version;

CREATE VIEW rmail.identity_passdb_main WITH (security_barrier = true) AS
    SELECT u.username, u.domain_name AS domain, u.password
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active' AND u.disabled IS FALSE;

CREATE VIEW rmail.identity_userdb WITH (security_barrier = true) AS
    SELECT u.username, u.domain_name AS domain, u.home, u.uid,
        COALESCE(u.gid, 8::bigint) AS gid,
        u.quota_legacy || 'B' AS quota_storage_size
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active' AND u.disabled IS FALSE;

CREATE VIEW rmail.identity_iteration WITH (security_barrier = true) AS
    SELECT u.username, u.domain_name AS domain
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active' AND u.disabled IS FALSE;

-- Views intentionally execute with their trusted schema owner's permissions.
-- Service roles cannot inspect or mutate staged/raw identities or activation.
REVOKE ALL ON rmail.identity_generations, rmail.identity_domains,
    rmail.identity_users, rmail.identity_activation,
    rmail.identity_projection_schema, rmail.identity_passdb_main,
    rmail.identity_userdb, rmail.identity_iteration
    FROM PUBLIC, rmail_app, rmail_dovecot;
REVOKE ALL ON SEQUENCE rmail.identity_generations_id_seq
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT ON rmail.identity_passdb_main, rmail.identity_userdb,
    rmail.identity_iteration TO rmail_dovecot;
