-- Operational SMTP invalidation tokens are separate from imported revisions.
-- A shared noncycling sequence prevents ordinary UPDATE/DELETE/INSERT ABA;
-- privileged sequence resets or whole-database restores remain an operator
-- boundary and require invalidating all process-held grants.
CREATE SEQUENCE rmail.identity_auth_version_seq AS bigint NO CYCLE;
REVOKE ALL ON SEQUENCE rmail.identity_auth_version_seq
    FROM PUBLIC, rmail_app, rmail_dovecot;

ALTER TABLE rmail.identity_users
    ADD COLUMN account_auth_version bigint,
    ADD COLUMN password_auth_version bigint;
ALTER TABLE rmail.identity_webauthn ADD COLUMN auth_version bigint;
ALTER TABLE rmail.identity_generations ADD COLUMN auth_version bigint;
ALTER TABLE rmail.identity_activation ADD COLUMN auth_version bigint;

UPDATE rmail.identity_users SET
    account_auth_version = nextval('rmail.identity_auth_version_seq'::regclass),
    password_auth_version = nextval('rmail.identity_auth_version_seq'::regclass);
UPDATE rmail.identity_webauthn SET
    auth_version = nextval('rmail.identity_auth_version_seq'::regclass);
UPDATE rmail.identity_generations SET
    auth_version = nextval('rmail.identity_auth_version_seq'::regclass);
UPDATE rmail.identity_activation SET
    auth_version = nextval('rmail.identity_auth_version_seq'::regclass);

ALTER TABLE rmail.identity_users
    ALTER COLUMN account_auth_version SET NOT NULL,
    ALTER COLUMN password_auth_version SET NOT NULL,
    ADD CHECK (account_auth_version > 0),
    ADD CHECK (password_auth_version > 0);
ALTER TABLE rmail.identity_webauthn
    ALTER COLUMN auth_version SET NOT NULL, ADD CHECK (auth_version > 0);
ALTER TABLE rmail.identity_generations
    ALTER COLUMN auth_version SET NOT NULL, ADD CHECK (auth_version > 0);
ALTER TABLE rmail.identity_activation
    ALTER COLUMN auth_version SET NOT NULL, ADD CHECK (auth_version > 0);

-- Invoker functions require the writer's existing private-table/sequence
-- authority. All UPDATEs fire, so explicit token assignment cannot roll back
-- an incarnation. No-op and non-auth metadata updates retain old tokens.
CREATE FUNCTION rmail.identity_users_auth_versions() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.account_auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
        NEW.password_auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSE
        IF ROW(NEW.generation_id, NEW.address, NEW.disabled)
            IS DISTINCT FROM ROW(OLD.generation_id, OLD.address, OLD.disabled) THEN
            NEW.account_auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
        ELSE
            NEW.account_auth_version := OLD.account_auth_version;
        END IF;
        IF ROW(NEW.generation_id, NEW.address, NEW.password)
            IS DISTINCT FROM ROW(OLD.generation_id, OLD.address, OLD.password) THEN
            NEW.password_auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
        ELSE
            NEW.password_auth_version := OLD.password_auth_version;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION rmail.identity_webauthn_auth_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSIF ROW(NEW.generation_id, NEW.id, NEW.box_address, NEW.session_password,
              NEW.session_password_expires_legacy)
        IS DISTINCT FROM ROW(OLD.generation_id, OLD.id, OLD.box_address,
                              OLD.session_password, OLD.session_password_expires_legacy) THEN
        NEW.auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSE
        NEW.auth_version := OLD.auth_version;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION rmail.identity_generations_auth_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSIF ROW(NEW.id, NEW.status) IS DISTINCT FROM ROW(OLD.id, OLD.status) THEN
        NEW.auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSE
        NEW.auth_version := OLD.auth_version;
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION rmail.identity_activation_auth_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSIF ROW(NEW.singleton, NEW.generation_id)
        IS DISTINCT FROM ROW(OLD.singleton, OLD.generation_id) THEN
        NEW.auth_version := nextval('rmail.identity_auth_version_seq'::regclass);
    ELSE
        NEW.auth_version := OLD.auth_version;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION rmail.identity_users_auth_versions(),
    rmail.identity_webauthn_auth_version(),
    rmail.identity_generations_auth_version(),
    rmail.identity_activation_auth_version()
    FROM PUBLIC, rmail_app, rmail_dovecot;

CREATE TRIGGER identity_users_auth_versions BEFORE INSERT OR UPDATE
    ON rmail.identity_users FOR EACH ROW
    EXECUTE FUNCTION rmail.identity_users_auth_versions();
CREATE TRIGGER identity_webauthn_auth_version BEFORE INSERT OR UPDATE
    ON rmail.identity_webauthn FOR EACH ROW
    EXECUTE FUNCTION rmail.identity_webauthn_auth_version();
CREATE TRIGGER identity_generations_auth_version BEFORE INSERT OR UPDATE
    ON rmail.identity_generations FOR EACH ROW
    EXECUTE FUNCTION rmail.identity_generations_auth_version();
CREATE TRIGGER identity_activation_auth_version BEFORE INSERT OR UPDATE
    ON rmail.identity_activation FOR EACH ROW
    EXECUTE FUNCTION rmail.identity_activation_auth_version();

-- Preserve all migration-6 columns, semantics and access grants; append only.
-- These tokens cover current full-address SMTP authentication, not IMAP/admin
-- role, domain, routing or send-as authorization.
CREATE OR REPLACE VIEW rmail.identity_smtp_credentials WITH (security_barrier = true) AS
    SELECT u.address, u.password, u.disabled,
        u.generation_id, u.revision AS user_revision,
        a.revision AS activation_revision,
        'main'::text COLLATE "C" AS credential_kind,
        NULL::bigint AS credential_id,
        u.revision AS credential_revision,
        NULL::text COLLATE "C" AS expires_legacy,
        u.account_auth_version,
        u.password_auth_version AS credential_auth_version,
        g.auth_version AS generation_auth_version,
        a.auth_version AS activation_auth_version
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
    UNION ALL
    SELECT u.address, w.session_password AS password, u.disabled,
        u.generation_id, u.revision AS user_revision,
        a.revision AS activation_revision,
        'session'::text COLLATE "C" AS credential_kind,
        w.id AS credential_id,
        w.revision AS credential_revision,
        w.session_password_expires_legacy AS expires_legacy,
        u.account_auth_version,
        w.auth_version AS credential_auth_version,
        g.auth_version AS generation_auth_version,
        a.auth_version AS activation_auth_version
    FROM rmail.identity_webauthn w
    JOIN rmail.identity_users u
        ON u.generation_id = w.generation_id AND u.address = w.box_address
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
        AND w.session_password_expires_legacy >
            to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') COLLATE "C";
REVOKE ALL ON rmail.identity_smtp_credentials
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT ON rmail.identity_smtp_credentials TO rmail_app;
