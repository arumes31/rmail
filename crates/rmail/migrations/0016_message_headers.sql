-- Bounded message-header snapshots. Headers are sensitive and deliberately
-- stored as a bounded JSON array; there is no full-message or body storage.
-- The app may only store/read through capability-free service functions; all
-- direct table access is denied. Expiry is migrator-only maintenance.

CREATE TABLE rmail.message_header_snapshots (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    message_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(message_sha256)=32),
    headers jsonb NOT NULL CHECK (
        jsonb_typeof(headers)='array'
        AND jsonb_array_length(headers)<=256
        AND octet_length(headers::text)<=65536
    ),
    header_count integer NOT NULL CHECK (header_count BETWEEN 0 AND 256),
    header_bytes integer NOT NULL CHECK (header_bytes BETWEEN 0 AND 65536),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    CHECK (expires_at>created_at)
);
CREATE INDEX message_header_snapshots_expiry
    ON rmail.message_header_snapshots(expires_at,id);
REVOKE ALL ON rmail.message_header_snapshots
    FROM PUBLIC,rmail_app,rmail_dovecot;
REVOKE ALL ON SEQUENCE rmail.message_header_snapshots_id_seq
    FROM PUBLIC,rmail_app,rmail_dovecot;

-- Actual retained usage may exceed the configured cap after a lower/upgrade;
-- cleanup remains allowed, only new positive allocations are blocked.
CREATE TABLE rmail.message_header_budget (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_snapshots bigint NOT NULL DEFAULT 10000
        CHECK (max_snapshots BETWEEN 0 AND 1000000),
    used_snapshots bigint NOT NULL DEFAULT 0 CHECK (used_snapshots>=0),
    max_bytes bigint NOT NULL DEFAULT 268435456
        CHECK (max_bytes BETWEEN 0 AND 1099511627776),
    used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes>=0)
);
INSERT INTO rmail.message_header_budget(singleton) VALUES(true);
REVOKE ALL ON rmail.message_header_budget
    FROM PUBLIC,rmail_app,rmail_dovecot;

CREATE FUNCTION rmail.message_header_budget_lock()
RETURNS rmail.message_header_budget
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b rmail.message_header_budget;
BEGIN
    IF session_user NOT IN ('rmail_app','rmail_migrator') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='header service role required';
    END IF;
    SELECT * INTO b FROM rmail.message_header_budget WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid header snapshot';
    END IF;
    RETURN b;
END $$;

CREATE FUNCTION rmail.message_headers_store(p_sha256 bytea,p_headers jsonb,
    p_retention_seconds integer)
RETURNS TABLE(message_sha256 bytea,headers jsonb,header_count integer,
    header_bytes integer,created_at_unix bigint,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b rmail.message_header_budget;
    s rmail.message_header_snapshots;
    v_count integer;
    v_bytes integer;
    v_deadline timestamptz;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='header service role required';
    END IF;
    IF p_sha256 IS NULL OR octet_length(p_sha256)<>32
        OR p_headers IS NULL OR jsonb_typeof(p_headers)<>'array'
        OR p_retention_seconds IS NULL
        OR p_retention_seconds NOT BETWEEN 60 AND 2592000 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid header snapshot';
    END IF;
    v_count:=jsonb_array_length(p_headers);
    v_bytes:=octet_length(p_headers::text);
    IF v_count>256 OR v_bytes>65536 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid header snapshot';
    END IF;
    b:=rmail.message_header_budget_lock();
    SELECT snap.* INTO s FROM rmail.message_header_snapshots snap
        WHERE snap.message_sha256=p_sha256 FOR UPDATE;
    IF FOUND THEN
        IF s.headers<>p_headers THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='header snapshot conflict';
        END IF;
        RETURN QUERY SELECT s.message_sha256,s.headers,s.header_count,s.header_bytes,
            floor(extract(epoch FROM s.created_at))::bigint,
            floor(extract(epoch FROM s.expires_at))::bigint;
        RETURN;
    END IF;
    IF b.used_snapshots>=b.max_snapshots
        OR b.used_bytes+v_bytes>b.max_bytes THEN
        RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='header snapshot budget exhausted';
    END IF;
    v_deadline:=clock_timestamp()+pg_catalog.make_interval(secs=>p_retention_seconds);
    INSERT INTO rmail.message_header_snapshots(message_sha256,headers,
        header_count,header_bytes,expires_at)
        VALUES(p_sha256,p_headers,v_count,v_bytes,v_deadline)
        RETURNING * INTO s;
    UPDATE rmail.message_header_budget
        SET used_snapshots=used_snapshots+1,used_bytes=used_bytes+v_bytes
        WHERE singleton;
    RETURN QUERY SELECT s.message_sha256,s.headers,s.header_count,s.header_bytes,
        floor(extract(epoch FROM s.created_at))::bigint,
        floor(extract(epoch FROM s.expires_at))::bigint;
END $$;

CREATE FUNCTION rmail.message_headers_get(p_sha256 bytea)
RETURNS TABLE(message_sha256 bytea,headers jsonb,header_count integer,
    header_bytes integer,created_at_unix bigint,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s rmail.message_header_snapshots;
BEGIN
    IF session_user NOT IN ('rmail_app','rmail_migrator') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='header service role required';
    END IF;
    IF p_sha256 IS NULL OR octet_length(p_sha256)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid header snapshot';
    END IF;
    SELECT snap.* INTO s FROM rmail.message_header_snapshots snap
        WHERE snap.message_sha256=p_sha256
        AND (snap.expires_at IS NULL OR snap.expires_at>clock_timestamp());
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY SELECT s.message_sha256,s.headers,s.header_count,s.header_bytes,
        floor(extract(epoch FROM s.created_at))::bigint,
        floor(extract(epoch FROM s.expires_at))::bigint;
END $$;

CREATE FUNCTION rmail.message_headers_expire(p_limit integer)
RETURNS TABLE(expired_snapshots bigint,bytes_deleted bigint)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cand record;
    expired bigint:=0;
    bytes bigint:=0;
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='header maintenance role required';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid header maintenance limits';
    END IF;
    PERFORM rmail.message_header_budget_lock();
    FOR cand IN SELECT id,header_bytes FROM rmail.message_header_snapshots
        WHERE expires_at<=clock_timestamp() ORDER BY id LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    LOOP
        DELETE FROM rmail.message_header_snapshots WHERE id=cand.id;
        UPDATE rmail.message_header_budget
            SET used_snapshots=used_snapshots-1,
                used_bytes=used_bytes-cand.header_bytes
            WHERE singleton;
        expired:=expired+1;
        bytes:=bytes+cand.header_bytes;
    END LOOP;
    RETURN QUERY SELECT expired,bytes;
END $$;

REVOKE ALL ON FUNCTION rmail.message_header_budget_lock(),
    rmail.message_headers_store(bytea,jsonb,integer),
    rmail.message_headers_get(bytea),
    rmail.message_headers_expire(integer)
    FROM PUBLIC,rmail_app,rmail_dovecot;
GRANT EXECUTE ON FUNCTION
    rmail.message_headers_store(bytea,jsonb,integer),
    rmail.message_headers_get(bytea)
    TO rmail_app;
-- expire remains migrator-only (function owner).
