-- Domain admins: role 'domain' may manage only the mailboxes and aliases of
-- the domains listed in `domains`. Other roles carry no domains.
ALTER TABLE rmail.admin_users DROP CONSTRAINT admin_users_role_check;
ALTER TABLE rmail.admin_users
    ADD COLUMN domains text[] COLLATE "C" NOT NULL DEFAULT '{}';

-- Every listed domain is a normalized name (same shape as identity domains),
-- the list is small and duplicate-free, and only a domain admin has one.
CREATE FUNCTION rmail.admin_valid_domain_list(p_domains text[])
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT p_domains IS NOT NULL
        AND cardinality(p_domains) <= 100
        AND array_position(p_domains, NULL) IS NULL
        AND (SELECT bool_and(rmail.admin_valid_domain(d)) FROM unnest(p_domains) d) IS NOT FALSE
        AND (SELECT count(DISTINCT d) FROM unnest(p_domains) d) = cardinality(p_domains)
$$;

ALTER TABLE rmail.admin_users
    ADD CONSTRAINT admin_users_role_check CHECK (role IN ('admin','viewer','domain')),
    ADD CONSTRAINT admin_users_domains_check CHECK (
        rmail.admin_valid_domain_list(domains)
        AND (role = 'domain') = (cardinality(domains) > 0));

DROP FUNCTION rmail.admin_user_lookup(text);
CREATE FUNCTION rmail.admin_user_lookup(p_username text)
RETURNS TABLE(id bigint, password_hash text, disabled boolean, role text, domains text[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin login service role required';
    END IF;
    IF p_username IS NULL OR p_username COLLATE "C" !~ '^[a-z0-9._-]{1,64}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin username';
    END IF;
    RETURN QUERY
        SELECT a.id,a.password_hash::text,a.disabled,a.role::text,a.domains::text[]
        FROM rmail.admin_users a
        WHERE a.username=p_username;
END $$;
REVOKE ALL ON FUNCTION rmail.admin_user_lookup(text) FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_user_lookup(text) TO rmail_app;

DROP FUNCTION rmail.admin_users_list();
CREATE FUNCTION rmail.admin_users_list()
RETURNS TABLE(username text, disabled boolean, created_at timestamptz, last_login_at timestamptz,
    role text, domains text[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY
        SELECT a.username::text, a.disabled, a.created_at, a.last_login_at, a.role::text,
            a.domains::text[]
        FROM rmail.admin_users a ORDER BY a.username;
END $$;

-- The two-argument form keeps working for admin/viewer (and clears domains);
-- a domain admin needs its domain list.
DROP FUNCTION rmail.admin_users_set_role(text,text);
CREATE FUNCTION rmail.admin_users_set_role(p_username text, p_role text,
    p_domains text[] DEFAULT '{}')
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    IF p_role IS NULL OR p_role NOT IN ('admin','viewer','domain') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin role';
    END IF;
    IF NOT rmail.admin_valid_domain_list(p_domains)
        OR (p_role = 'domain') <> (cardinality(p_domains) > 0) THEN
        RAISE EXCEPTION USING ERRCODE='22023',
            MESSAGE='a domain admin needs 1 to 100 valid domains; other roles take none';
    END IF;
    -- Someone must keep full rights: the last enabled admin cannot be demoted.
    LOCK TABLE rmail.admin_users IN SHARE ROW EXCLUSIVE MODE;
    IF p_role <> 'admin' AND NOT EXISTS (SELECT 1 FROM rmail.admin_users
            WHERE username<>p_username AND NOT disabled AND role='admin') THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='the last enabled admin cannot lose full rights';
    END IF;
    UPDATE rmail.admin_users a SET role=p_role, domains=p_domains, updated_at=clock_timestamp()
        WHERE a.username=p_username;
    RETURN FOUND;
END $$;

-- Disabling and deleting count only full admins, so a viewer or domain admin
-- can never be the last account left with full rights.
CREATE OR REPLACE FUNCTION rmail.admin_users_upsert(p_username text, p_hash text, p_disabled boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    IF p_username IS NULL OR p_username COLLATE "C" !~ '^[a-z0-9._-]{1,64}$'
        OR (p_hash IS NOT NULL AND (left(p_hash,3)<>'$6$' OR octet_length(p_hash)>128)) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin user';
    END IF;
    LOCK TABLE rmail.admin_users IN SHARE ROW EXCLUSIVE MODE;
    IF coalesce(p_disabled,false) AND NOT EXISTS (SELECT 1 FROM rmail.admin_users
            WHERE username<>p_username AND NOT disabled AND role='admin') THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='the last enabled admin cannot be disabled';
    END IF;
    UPDATE rmail.admin_users SET
            password_hash=coalesce(p_hash,password_hash),
            disabled=coalesce(p_disabled,disabled),
            updated_at=clock_timestamp()
        WHERE username=p_username;
    IF FOUND THEN
        RETURN false;
    END IF;
    IF p_hash IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password required';
    END IF;
    INSERT INTO rmail.admin_users(username,password_hash,disabled)
        VALUES(p_username,p_hash,coalesce(p_disabled,false));
    RETURN true;
END $$;

CREATE OR REPLACE FUNCTION rmail.admin_users_delete(p_username text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    LOCK TABLE rmail.admin_users IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM rmail.admin_users
            WHERE username<>p_username AND NOT disabled AND role='admin') THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='the last enabled admin cannot be deleted';
    END IF;
    DELETE FROM rmail.admin_users WHERE username=p_username;
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_valid_domain_list(text[]) FROM PUBLIC, rmail_app, rmail_dovecot;
REVOKE ALL ON FUNCTION rmail.admin_users_list(), rmail.admin_users_set_role(text,text,text[])
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_users_list(), rmail.admin_users_set_role(text,text,text[])
    TO rmail_app;
