-- Admin roles: 'admin' may change everything, 'viewer' may only read the
-- admin API (GET/HEAD). Existing accounts keep full rights.
ALTER TABLE rmail.admin_users
    ADD COLUMN role text COLLATE "C" NOT NULL DEFAULT 'admin'
        CHECK (role IN ('admin','viewer'));

-- The lookup now also returns the role; the return type changes, so the
-- function is recreated with the same guards and grants.
DROP FUNCTION rmail.admin_user_lookup(text);
CREATE FUNCTION rmail.admin_user_lookup(p_username text)
RETURNS TABLE(id bigint, password_hash text, disabled boolean, role text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin login service role required';
    END IF;
    IF p_username IS NULL OR p_username COLLATE "C" !~ '^[a-z0-9._-]{1,64}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin username';
    END IF;
    RETURN QUERY
        SELECT a.id,a.password_hash::text,a.disabled,a.role::text
        FROM rmail.admin_users a
        WHERE a.username=p_username;
END $$;
REVOKE ALL ON FUNCTION rmail.admin_user_lookup(text) FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_user_lookup(text) TO rmail_app;

-- The admin center lists roles and sets them; the upsert stays unchanged.
DROP FUNCTION rmail.admin_users_list();
CREATE FUNCTION rmail.admin_users_list()
RETURNS TABLE(username text, disabled boolean, created_at timestamptz, last_login_at timestamptz,
    role text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY
        SELECT a.username::text, a.disabled, a.created_at, a.last_login_at, a.role::text
        FROM rmail.admin_users a ORDER BY a.username;
END $$;

CREATE FUNCTION rmail.admin_users_set_role(p_username text, p_role text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    IF p_role IS NULL OR p_role NOT IN ('admin','viewer') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin role';
    END IF;
    UPDATE rmail.admin_users a SET role=p_role, updated_at=clock_timestamp()
        WHERE a.username=p_username;
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_users_list(), rmail.admin_users_set_role(text,text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_users_list(), rmail.admin_users_set_role(text,text)
    TO rmail_app;
