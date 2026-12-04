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

-- Ban p_peer for p_block_secs for password spraying, in one statement with
-- the exemption check: no ban (NULL) when it signed in within p_exempt_days.
-- Returns the end of the ban (Unix seconds); an existing longer ban stays.
CREATE FUNCTION rmail.login_spray_ban(p_peer inet, p_block_secs integer, p_exempt_days integer)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    now_ts timestamptz := clock_timestamp();
    until timestamptz;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    INSERT INTO rmail.login_bans AS b (peer, failures, window_start, blocked_until)
        SELECT p_peer, 0, now_ts, now_ts + make_interval(secs => p_block_secs)
        WHERE NOT EXISTS (SELECT 1 FROM rmail.login_known_ips k
                          WHERE k.peer = p_peer
                            AND k.last_success >= now_ts - make_interval(days => p_exempt_days))
        ON CONFLICT (peer) DO UPDATE SET failures = 0, window_start = EXCLUDED.window_start,
            blocked_until = greatest(b.blocked_until, EXCLUDED.blocked_until)
        RETURNING b.blocked_until INTO until;
    RETURN floor(extract(epoch FROM until))::bigint;
END $$;

REVOKE ALL ON FUNCTION rmail.login_known_ip_touch(inet),
    rmail.login_spray_ban(inet,integer,integer) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.login_known_ip_touch(inet),
    rmail.login_spray_ban(inet,integer,integer) TO rmail_app;
