-- Admin accounts managed from /adm (permissions -> admin roles), not only the
-- CLI. The app role still cannot touch rmail.admin_users directly; these
-- functions refuse to remove or disable the last enabled admin.
CREATE FUNCTION rmail.admin_users_list()
RETURNS TABLE(username text, disabled boolean, created_at timestamptz, last_login_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY
        SELECT a.username::text, a.disabled, a.created_at, a.last_login_at
        FROM rmail.admin_users a ORDER BY a.username;
END $$;

-- NULL hash keeps the password (update only); NULL disabled keeps the state.
-- Returns true when a new admin was created.
CREATE FUNCTION rmail.admin_users_upsert(p_username text, p_hash text, p_disabled boolean)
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
    -- Serialize changes so two requests cannot disable the last two admins.
    LOCK TABLE rmail.admin_users IN SHARE ROW EXCLUSIVE MODE;
    IF coalesce(p_disabled,false) AND NOT EXISTS (SELECT 1 FROM rmail.admin_users
            WHERE username<>p_username AND NOT disabled) THEN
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

CREATE FUNCTION rmail.admin_users_delete(p_username text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    LOCK TABLE rmail.admin_users IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT 1 FROM rmail.admin_users WHERE username<>p_username AND NOT disabled) THEN
        RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='the last enabled admin cannot be deleted';
    END IF;
    DELETE FROM rmail.admin_users WHERE username=p_username;
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_users_list(), rmail.admin_users_upsert(text,text,boolean),
    rmail.admin_users_delete(text) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_users_list(), rmail.admin_users_upsert(text,text,boolean),
    rmail.admin_users_delete(text) TO rmail_app;
