-- Admin security center: audit log search and security alerts, API token
-- scopes and last use, per-mailbox app passwords.

-- LIKE pattern for "contains p_text", with %, _ and \ taken literally.
CREATE FUNCTION rmail.like_contains(p_text text)
RETURNS text
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT '%' || replace(replace(replace(p_text, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

-- Audit log page: newest first, filtered, keyset-paged by id (p_before).
-- p_actor/p_text match anywhere (case-insensitive), p_action is a prefix
-- ("token." matches token.create and token.delete).
CREATE FUNCTION rmail.admin_audit_search(p_actor text, p_action text,
    p_from timestamptz, p_to timestamptz, p_text text, p_before bigint, p_limit integer)
RETURNS TABLE(id bigint, at timestamptz, actor text, action text, target text,
    client_ip text, detail jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin audit service role required';
    END IF;
    RETURN QUERY
        SELECT a.id,a.at,a.actor::text,a.action::text,a.target::text,
            host(a.client_ip),a.detail
        FROM rmail.admin_audit a
        WHERE (p_actor IS NULL OR a.actor::text ILIKE rmail.like_contains(p_actor))
          AND (p_action IS NULL
               OR a.action::text LIKE replace(replace(replace(p_action, '\', '\\'),
                  '%', '\%'), '_', '\_') || '%')
          AND (p_from IS NULL OR a.at >= p_from)
          AND (p_to IS NULL OR a.at < p_to)
          AND (p_before IS NULL OR a.id < p_before)
          AND (p_text IS NULL
               OR a.target::text ILIKE rmail.like_contains(p_text)
               OR a.detail::text ILIKE rmail.like_contains(p_text)
               OR coalesce(host(a.client_ip), '') ILIKE rmail.like_contains(p_text))
        ORDER BY a.id DESC
        LIMIT least(greatest(coalesce(p_limit,100),1),500);
END $$;

-- Security alerts since p_since: admin sign-ins from an address that admin
-- never signed in from before, two-factor turned off or a passkey removed,
-- security settings changed, failed-login bans lifted.
CREATE INDEX admin_audit_sign_ins ON rmail.admin_audit (actor, client_ip, id)
    WHERE action IN ('session.login', 'session.passkey');
CREATE FUNCTION rmail.admin_security_alerts(p_since timestamptz, p_limit integer)
RETURNS TABLE(id bigint, at timestamptz, actor text, action text, target text,
    client_ip text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin audit service role required';
    END IF;
    RETURN QUERY
        SELECT a.id,a.at,a.actor::text,a.action::text,a.target::text,host(a.client_ip)
        FROM rmail.admin_audit a
        WHERE a.at >= p_since
          AND (a.action IN ('session.totp.disable','passkey.delete','security.mfa',
                            'security.allowlist','security.lockout','logins.unblock')
               OR (a.action IN ('session.login','session.passkey')
                   AND a.client_ip IS NOT NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM rmail.admin_audit b
                       WHERE b.action IN ('session.login','session.passkey')
                         AND b.actor = a.actor AND b.client_ip = a.client_ip
                         AND b.id < a.id)))
        ORDER BY a.id DESC
        LIMIT least(greatest(coalesce(p_limit,100),1),500);
END $$;

REVOKE ALL ON FUNCTION rmail.like_contains(text),
    rmail.admin_audit_search(text,text,timestamptz,timestamptz,text,bigint,integer),
    rmail.admin_security_alerts(timestamptz,integer)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.like_contains(text),
    rmail.admin_audit_search(text,text,timestamptz,timestamptz,text,bigint,integer),
    rmail.admin_security_alerts(timestamptz,integer)
    TO rmail_app;

-- API token scopes ('read' tokens may only read) and last use (written by the
-- service at most every few minutes per token).
ALTER TABLE rmail.admin_api_tokens
    ADD COLUMN scope text COLLATE "C" NOT NULL DEFAULT 'full' CHECK (scope IN ('full','read')),
    ADD COLUMN last_used_at timestamptz;
GRANT UPDATE (last_used_at) ON rmail.admin_api_tokens TO rmail_app;

-- Same rows as migration 46, plus the scope. A new result column needs DROP.
DROP FUNCTION rmail.admin_api_tokens_valid();
CREATE FUNCTION rmail.admin_api_tokens_valid()
RETURNS TABLE(token_hash text, expires_unix bigint, scope text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY
        SELECT t.token_hash::text, floor(extract(epoch FROM t.expires_at))::bigint,
            t.scope::text
        FROM rmail.admin_api_tokens t
        LEFT JOIN rmail.admin_users a ON a.username = t.owner
        WHERE t.expires_at > clock_timestamp()
          AND (t.owner IS NULL OR (a.disabled IS FALSE AND a.role = 'admin'));
END $$;
REVOKE ALL ON FUNCTION rmail.admin_api_tokens_valid() FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_api_tokens_valid() TO rmail_app;

-- App passwords: extra, separately revocable passwords of one mailbox for
-- mail clients (IMAP, POP3, ManageSieve, SMTP submission, CalDAV/CardDAV,
-- ActiveSync), never for the webmail or admin sign-in. Only SHA512-crypt
-- hashes are stored. Keyed by the lower-case address like migration 49's side
-- tables; a mailbox delete removes its rows (mailbox_admin.rs).
CREATE TABLE rmail.mailbox_app_passwords (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    address text COLLATE "C" NOT NULL
        CHECK (octet_length(address) BETWEEN 3 AND 320 AND address = lower(address)),
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 100),
    password text COLLATE "C" NOT NULL
        CHECK (password LIKE '$6$%' AND octet_length(password) <= 1024),
    -- SMTP proofs bind this version (migration 7): a revoked row ends them.
    auth_version bigint NOT NULL CHECK (auth_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz
);
CREATE INDEX mailbox_app_passwords_address ON rmail.mailbox_app_passwords (address);
REVOKE ALL ON rmail.mailbox_app_passwords FROM PUBLIC, rmail_app, rmail_dovecot;
-- The app role lists and revokes; it never reads the hashes back.
GRANT SELECT (id, address, name, created_at, last_used_at), DELETE
    ON rmail.mailbox_app_passwords TO rmail_app;

CREATE FUNCTION rmail.mailbox_app_password_limit() RETURNS integer
LANGUAGE sql IMMUTABLE AS $$ SELECT 5 $$;

-- Add one; NULL when the mailbox already has the maximum.
CREATE FUNCTION rmail.mailbox_app_password_add(p_address text, p_name text, p_password text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE new_id bigint;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='app password service role required';
    END IF;
    -- One writer per address at a time, so the limit holds.
    PERFORM pg_advisory_xact_lock(hashtext('rmail.app_password:' || p_address));
    IF (SELECT count(*) FROM rmail.mailbox_app_passwords WHERE address = p_address)
        >= rmail.mailbox_app_password_limit() THEN
        RETURN NULL;
    END IF;
    INSERT INTO rmail.mailbox_app_passwords(address, name, password, auth_version)
        VALUES (p_address, p_name, p_password,
                nextval('rmail.identity_auth_version_seq'::regclass))
        RETURNING id INTO new_id;
    RETURN new_id;
END $$;

-- Record a use, at most every five minutes per app password.
CREATE FUNCTION rmail.mailbox_app_password_used(p_id bigint)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user NOT IN ('rmail_app', 'rmail_dovecot') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='app password service role required';
    END IF;
    UPDATE rmail.mailbox_app_passwords SET last_used_at = clock_timestamp()
        WHERE id = p_id
          AND (last_used_at IS NULL OR last_used_at < clock_timestamp() - interval '5 minutes');
END $$;

-- The app password hashes of an enabled mailbox of the active generation, by
-- the IMAP/POP3 passdb login pair (same lookup as identity_passdb_main).
CREATE FUNCTION rmail.mailbox_app_password_hashes(p_username text, p_domain text)
RETURNS TABLE(id bigint, password text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user NOT IN ('rmail_app', 'rmail_dovecot') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='app password service role required';
    END IF;
    RETURN QUERY
        SELECT p.id, p.password::text
        FROM rmail.identity_users u
        JOIN rmail.identity_generations g ON g.id = u.generation_id
        JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
        JOIN rmail.mailbox_app_passwords p ON p.address = lower(u.address)
        WHERE g.status = 'active' AND u.disabled IS FALSE
          AND u.username = p_username AND u.domain_name IS NOT DISTINCT FROM p_domain
        ORDER BY p.id
        LIMIT rmail.mailbox_app_password_limit();
END $$;

REVOKE ALL ON FUNCTION rmail.mailbox_app_password_limit(),
    rmail.mailbox_app_password_add(text,text,text),
    rmail.mailbox_app_password_used(bigint),
    rmail.mailbox_app_password_hashes(text,text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.mailbox_app_password_limit(),
    rmail.mailbox_app_password_add(text,text,text) TO rmail_app;
GRANT EXECUTE ON FUNCTION rmail.mailbox_app_password_used(bigint),
    rmail.mailbox_app_password_hashes(text,text) TO rmail_app, rmail_dovecot;

-- SMTP credential sources (migration 7) gain kind 'app'. Same columns, so the
-- per-address lookups of migration 38 keep their row type. The service only
-- accepts 'app' rows where a protocol allows app passwords (smtp_auth.rs).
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
            to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') COLLATE "C"
    UNION ALL
    SELECT u.address, p.password, u.disabled,
        u.generation_id, u.revision AS user_revision,
        a.revision AS activation_revision,
        'app'::text COLLATE "C" AS credential_kind,
        p.id AS credential_id,
        u.revision AS credential_revision,
        NULL::text COLLATE "C" AS expires_legacy,
        u.account_auth_version,
        p.auth_version AS credential_auth_version,
        g.auth_version AS generation_auth_version,
        a.auth_version AS activation_auth_version
    FROM rmail.mailbox_app_passwords p
    JOIN rmail.identity_users u ON lower(u.address) = p.address
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active';
REVOKE ALL ON rmail.identity_smtp_credentials FROM PUBLIC, rmail_app, rmail_dovecot;
