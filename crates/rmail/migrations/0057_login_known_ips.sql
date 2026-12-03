-- Client addresses with a successful mail login. Password-spraying
-- detection never blocks an address that signed in within 30 days (a shared
-- NAT, a family behind one router), also after a restart and on every
-- instance. Rows older than 31 days are dropped now and then.
CREATE TABLE rmail.login_known_ips (
    peer inet PRIMARY KEY,
    last_success timestamptz NOT NULL
);
REVOKE ALL ON rmail.login_known_ips FROM PUBLIC, rmail_app, rmail_dovecot;

CREATE FUNCTION rmail.login_known_ip_touch(p_peer inet)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    IF random() < 0.01 THEN
        DELETE FROM rmail.login_known_ips WHERE last_success < clock_timestamp() - interval '31 days';
    END IF;
    INSERT INTO rmail.login_known_ips VALUES (p_peer, clock_timestamp())
        ON CONFLICT (peer) DO UPDATE SET last_success = EXCLUDED.last_success;
END $$;

-- Which of p_peers signed in within p_days (as text, like login_bans_active).
CREATE FUNCTION rmail.login_known_ips_recent(p_peers inet[], p_days integer)
RETURNS SETOF text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    RETURN QUERY SELECT host(k.peer) FROM rmail.login_known_ips k
        WHERE k.peer = ANY(p_peers)
          AND k.last_success >= clock_timestamp() - make_interval(days => p_days);
END $$;

REVOKE ALL ON FUNCTION rmail.login_known_ip_touch(inet),
    rmail.login_known_ips_recent(inet[],integer) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.login_known_ip_touch(inet),
    rmail.login_known_ips_recent(inet[],integer) TO rmail_app;
