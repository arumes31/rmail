-- State that must hold across instances sharing this database: webmail
-- session revocations, login-failure counters and IMAP/POP3 bans. Plus a
-- two-factor enable that cannot overwrite a concurrently enrolled secret.

-- Turn two-factor sign-in on only while it is off: of two concurrent
-- enables, one wins and the other gets false.
CREATE FUNCTION rmail.admin_user_enable_totp(p_username text, p_secret text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    UPDATE rmail.admin_users SET totp_secret=p_secret, updated_at=clock_timestamp()
        WHERE username=p_username AND totp_secret IS NULL;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION rmail.admin_user_enable_totp(text,text) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_user_enable_totp(text,text) TO rmail_app;

-- Webmail sessions live in one instance's memory. A row here ends them on
-- every instance at its next re-check: session_id '' ends every session of
-- the address created before revoked_at except keep_id's; any other
-- session_id ends that session. Rows expire with the longest session; one
-- per keep_id, so a second sign-out-everywhere cannot exempt a session the
-- first one ended.
CREATE TABLE rmail.webmail_session_revocations (
    address text COLLATE "C" NOT NULL CHECK (octet_length(address) BETWEEN 1 AND 320),
    session_id text COLLATE "C" NOT NULL CHECK (session_id ~ '^[0-9a-f]{0,64}$'),
    keep_id text COLLATE "C" NOT NULL CHECK (keep_id ~ '^[0-9a-f]{0,64}$'),
    revoked_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (address, session_id, keep_id)
);
REVOKE ALL ON rmail.webmail_session_revocations FROM PUBLIC, rmail_app, rmail_dovecot;

CREATE FUNCTION rmail.webmail_session_revoke(p_address text, p_session_id text,
    p_keep_id text, p_ttl_secs integer)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='webmail service role required';
    END IF;
    DELETE FROM rmail.webmail_session_revocations WHERE expires_at < clock_timestamp();
    INSERT INTO rmail.webmail_session_revocations
        VALUES (p_address, p_session_id, p_keep_id, clock_timestamp(),
                clock_timestamp() + make_interval(secs => p_ttl_secs))
        ON CONFLICT (address, session_id, keep_id) DO UPDATE
        SET revoked_at = EXCLUDED.revoked_at, expires_at = EXCLUDED.expires_at;
END $$;

-- Whether a session (created at p_created_ms, Unix milliseconds on the
-- instance that holds it) has been revoked. Sessions created up to 2 s after
-- a sign-out-everywhere end too: instance clocks may run that far ahead.
CREATE FUNCTION rmail.webmail_session_revoked(p_address text, p_session_id text,
    p_created_ms bigint)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='webmail service role required';
    END IF;
    RETURN EXISTS (
        SELECT 1 FROM rmail.webmail_session_revocations r
        WHERE r.address = p_address AND r.expires_at > clock_timestamp()
          AND ((r.session_id = '' AND r.keep_id <> p_session_id
                AND r.revoked_at > to_timestamp(p_created_ms / 1000.0) - interval '2 seconds')
               OR (r.session_id <> '' AND r.session_id = p_session_id)));
END $$;
REVOKE ALL ON FUNCTION rmail.webmail_session_revoke(text,text,text,integer),
    rmail.webmail_session_revoked(text,text,bigint) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.webmail_session_revoke(text,text,text,integer),
    rmail.webmail_session_revoked(text,text,bigint) TO rmail_app;

-- Login-failure counters (failure_throttle.rs) by SHA-256 of the throttle's
-- namespace and key; the same window rules as the in-memory slots.
CREATE TABLE rmail.login_failures (
    key_hash bytea PRIMARY KEY CHECK (octet_length(key_hash) = 32),
    failures integer NOT NULL CHECK (failures >= 0),
    window_start timestamptz NOT NULL
);
REVOKE ALL ON rmail.login_failures FROM PUBLIC, rmail_app, rmail_dovecot;

-- Count one attempt against every key, all or nothing: false (nothing
-- counted) when any key already has its limit of failures in the window.
CREATE FUNCTION rmail.login_failure_reserve(p_keys bytea[], p_limits integer[], p_window_ms bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    now_ts timestamptz := clock_timestamp();
    win interval := make_interval(secs => p_window_ms / 1000.0);
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    IF cardinality(p_keys) NOT BETWEEN 1 AND 8 OR cardinality(p_limits) <> cardinality(p_keys)
        OR p_window_ms < 1 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid login failure keys';
    END IF;
    -- Windows are at most a day (admin lockout settings).
    IF random() < 0.01 THEN
        DELETE FROM rmail.login_failures WHERE window_start < now_ts - interval '2 days';
    END IF;
    INSERT INTO rmail.login_failures
        SELECT k, 0, now_ts FROM unnest(p_keys) AS k ORDER BY k
        ON CONFLICT (key_hash) DO NOTHING;
    PERFORM 1 FROM rmail.login_failures WHERE key_hash = ANY(p_keys) ORDER BY key_hash FOR UPDATE;
    UPDATE rmail.login_failures SET failures = 0, window_start = now_ts
        WHERE key_hash = ANY(p_keys) AND (failures = 0 OR window_start <= now_ts - win);
    IF EXISTS (SELECT 1 FROM unnest(p_keys, p_limits) AS t(k, l)
               JOIN rmail.login_failures f ON f.key_hash = t.k WHERE f.failures >= t.l) THEN
        RETURN false;
    END IF;
    UPDATE rmail.login_failures f SET failures = f.failures + 1,
        window_start = CASE WHEN f.failures + 1 >= t.l THEN now_ts ELSE f.window_start END
        FROM unnest(p_keys, p_limits) AS t(k, l) WHERE f.key_hash = t.k;
    RETURN true;
END $$;

-- Undo reservations: p_release loses one attempt each (a success or no
-- verdict), p_clear starts over (a successful client and login pair).
CREATE FUNCTION rmail.login_failure_settle(p_release bytea[], p_clear bytea[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    UPDATE rmail.login_failures SET failures = greatest(failures - 1, 0)
        WHERE key_hash = ANY(p_release);
    UPDATE rmail.login_failures SET failures = 0 WHERE key_hash = ANY(p_clear);
END $$;
REVOKE ALL ON FUNCTION rmail.login_failure_reserve(bytea[],integer[],bigint),
    rmail.login_failure_settle(bytea[],bytea[]) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.login_failure_reserve(bytea[],integer[],bigint),
    rmail.login_failure_settle(bytea[],bytea[]) TO rmail_app;

-- IMAP/POP3/ManageSieve bans by client address (login_audit.rs).
CREATE TABLE rmail.login_bans (
    peer inet PRIMARY KEY,
    failures integer NOT NULL CHECK (failures >= 0),
    window_start timestamptz NOT NULL,
    blocked_until timestamptz
);
REVOKE ALL ON rmail.login_bans FROM PUBLIC, rmail_app, rmail_dovecot;

-- One failed login from p_peer; the end of its ban (Unix seconds) when it
-- is or becomes banned, else NULL.
CREATE FUNCTION rmail.login_ban_failure(p_peer inet, p_after integer, p_window_secs integer,
    p_block_secs integer)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    now_ts timestamptz := clock_timestamp();
    b rmail.login_bans;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    IF random() < 0.01 THEN
        DELETE FROM rmail.login_bans WHERE coalesce(blocked_until, window_start) < now_ts - interval '8 days';
    END IF;
    INSERT INTO rmail.login_bans VALUES (p_peer, 1, now_ts, NULL)
        ON CONFLICT (peer) DO UPDATE SET
            failures = CASE WHEN login_bans.window_start <= now_ts - make_interval(secs => p_window_secs)
                            THEN 1 ELSE login_bans.failures + 1 END,
            window_start = CASE WHEN login_bans.window_start <= now_ts - make_interval(secs => p_window_secs)
                                THEN now_ts ELSE login_bans.window_start END
        WHERE login_bans.blocked_until IS NULL OR login_bans.blocked_until <= now_ts
        RETURNING * INTO b;
    IF NOT FOUND THEN
        SELECT * INTO b FROM rmail.login_bans WHERE peer = p_peer;
        RETURN floor(extract(epoch FROM b.blocked_until))::bigint;
    END IF;
    IF b.failures >= p_after THEN
        UPDATE rmail.login_bans SET failures = 0, window_start = now_ts,
            blocked_until = now_ts + make_interval(secs => p_block_secs)
            WHERE peer = p_peer RETURNING * INTO b;
        RETURN floor(extract(epoch FROM b.blocked_until))::bigint;
    END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION rmail.login_bans_active()
RETURNS TABLE(peer text, until_unix bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    RETURN QUERY
        SELECT host(b.peer), floor(extract(epoch FROM b.blocked_until))::bigint
        FROM rmail.login_bans b WHERE b.blocked_until > clock_timestamp()
        ORDER BY b.blocked_until LIMIT 10000;
END $$;

-- Lift a ban (and forget the failures); true when the address was banned.
CREATE FUNCTION rmail.login_ban_lift(p_peer inet)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE banned boolean;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='login service role required';
    END IF;
    DELETE FROM rmail.login_bans WHERE peer = p_peer
        RETURNING blocked_until > clock_timestamp() INTO banned;
    RETURN coalesce(banned, false);
END $$;
REVOKE ALL ON FUNCTION rmail.login_ban_failure(inet,integer,integer,integer),
    rmail.login_bans_active(), rmail.login_ban_lift(inet) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.login_ban_failure(inet,integer,integer,integer),
    rmail.login_bans_active(), rmail.login_ban_lift(inet) TO rmail_app;
