-- An optional notice address per admin account (usernames cannot be mail
-- addresses): certificate expiry notices and critical alerts go to every
-- enabled admin that has one, even with alerting turned off.
ALTER TABLE rmail.admin_users ADD COLUMN notify_email text
    CHECK (notify_email IS NULL OR (octet_length(notify_email) BETWEEN 3 AND 254
        AND notify_email COLLATE "C" ~ '^[!#-''*+./-9=?A-Z^-~-]+@[A-Za-z0-9.-]+$'));

CREATE FUNCTION rmail.admin_notify_addresses()
RETURNS SETOF text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY SELECT DISTINCT a.notify_email FROM rmail.admin_users a
        WHERE a.notify_email IS NOT NULL AND NOT a.disabled ORDER BY 1;
END $$;

-- Usernames with their notice address, for the admin users page.
CREATE FUNCTION rmail.admin_notify_list()
RETURNS TABLE(username text, notify_email text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY SELECT a.username::text, a.notify_email FROM rmail.admin_users a
        ORDER BY a.username;
END $$;

-- NULL (or '') removes the address. False when there is no such admin.
CREATE FUNCTION rmail.admin_users_set_notify_email(p_username text, p_email text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    UPDATE rmail.admin_users SET notify_email=nullif(p_email,''), updated_at=clock_timestamp()
        WHERE username=p_username;
    RETURN FOUND;
EXCEPTION WHEN check_violation THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid notice address';
END $$;

REVOKE ALL ON FUNCTION rmail.admin_notify_addresses(), rmail.admin_notify_list(),
    rmail.admin_users_set_notify_email(text,text) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_notify_addresses(), rmail.admin_notify_list(),
    rmail.admin_users_set_notify_email(text,text) TO rmail_app;
