-- OFFLINE upgrade: stop/drain app sessions and prevent reconnects through COMMIT.
-- This observation is fail-fast, not an online-upgrade fence for cached M11 code.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity
        WHERE datname=pg_catalog.current_database() AND usename='mailtron_app') THEN
        RAISE EXCEPTION 'payload budget upgrade requires quiesced app sessions';
    END IF;
END $$;
LOCK TABLE mailtron.queue_payload_preparations IN ACCESS EXCLUSIVE MODE;
LOCK TABLE mailtron.queue_payload_chunks IN ACCESS EXCLUSIVE MODE;

-- Aborted parents retain HISTORICAL counts; only their actual children must be
-- absent. Other parents must have complete contiguous retained representations.
DO $$ BEGIN
    IF EXISTS (
        SELECT 1 FROM mailtron.queue_payload_preparations p
        LEFT JOIN LATERAL (
            SELECT count(*) AS n,coalesce(sum(octet_length(body)),0) AS bytes
            FROM mailtron.queue_payload_chunks WHERE preparation_id=p.id
        ) c ON true
        WHERE (p.state='aborted' AND c.n<>0)
            OR (p.state<>'aborted' AND (c.n<>p.chunks OR c.bytes<>p.bytes))
    ) OR EXISTS (
        SELECT 1 FROM (
            SELECT sequence,"offset",
                row_number() OVER (PARTITION BY preparation_id ORDER BY sequence)-1 AS expected_sequence,
                coalesce(sum(octet_length(body)) OVER (PARTITION BY preparation_id
                    ORDER BY sequence ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),0) AS expected_offset
            FROM mailtron.queue_payload_chunks
        ) c WHERE sequence<>expected_sequence OR "offset"<>expected_offset
    ) THEN
        RAISE EXCEPTION 'inconsistent retained payload storage';
    END IF;
END $$;

CREATE TABLE mailtron.queue_payload_budget (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_preparations bigint NOT NULL DEFAULT 4096 CHECK (max_preparations BETWEEN 0 AND 1000000),
    max_bytes bigint NOT NULL DEFAULT 1073741824 CHECK (max_bytes BETWEEN 0 AND 1125899906842624),
    max_chunks bigint NOT NULL DEFAULT 262144 CHECK (max_chunks BETWEEN 0 AND 1073741824),
    used_preparations bigint NOT NULL CHECK (used_preparations>=0),
    used_bytes bigint NOT NULL CHECK (used_bytes>=0),
    used_chunks bigint NOT NULL CHECK (used_chunks>=0)
);
-- Actual retained usage may exceed configured caps after upgrade/lowering.
-- Keep it accounted; block only new positive allocations, never cleanup/retry.
INSERT INTO mailtron.queue_payload_budget(singleton,used_preparations,used_bytes,used_chunks)
    SELECT true,(SELECT count(*) FROM mailtron.queue_payload_preparations),
        coalesce(sum(octet_length(body)),0)::bigint,count(*) FROM mailtron.queue_payload_chunks;
REVOKE ALL ON mailtron.queue_payload_budget FROM PUBLIC,mailtron_app,mailtron_dovecot;
ALTER TABLE mailtron.queue_payload_preparations DROP CONSTRAINT queue_payload_preparations_state_check;
ALTER TABLE mailtron.queue_payload_preparations ADD CONSTRAINT queue_payload_preparations_state_check
    CHECK (state IN ('uploading','sealed','aborted','reaping'));

CREATE FUNCTION mailtron.queue_payload_budget_lock() RETURNS mailtron.queue_payload_budget
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b mailtron.queue_payload_budget;
BEGIN
    IF session_user NOT IN ('mailtron_app','mailtron_migrator') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload service role required';
    END IF;
    SELECT * INTO b FROM mailtron.queue_payload_budget WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    RETURN b;
END $$;

-- Same return type and privileges as M11. Existing seal/read routines inherit
-- the budget->parent order too; no DROP CASCADE or caller-controlled SQL.
CREATE OR REPLACE FUNCTION mailtron.queue_payload_lock(p_id bigint,p_cap bytea)
RETURNS mailtron.queue_payload_preparations
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations;
BEGIN
    IF session_user <> 'mailtron_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload service role required';
    END IF;
    IF p_id IS NULL OR p_cap IS NULL OR octet_length(p_cap)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    PERFORM mailtron.queue_payload_budget_lock();
    SELECT * INTO r FROM mailtron.queue_payload_preparations WHERE id=p_id FOR UPDATE;
    IF NOT FOUND OR r.capability_hash<>pg_catalog.sha256(p_cap)
        OR r.expires_at<=clock_timestamp() OR r.state='reaping' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    RETURN r;
END $$;

CREATE OR REPLACE FUNCTION mailtron.queue_payload_begin(p_cap bytea,p_max_bytes bigint,p_max_chunks integer)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations; b mailtron.queue_payload_budget; new_id bigint;
BEGIN
    IF session_user <> 'mailtron_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload service role required';
    END IF;
    IF p_cap IS NULL OR octet_length(p_cap)<>32 OR p_max_bytes IS NULL
        OR p_max_bytes NOT BETWEEN 1 AND 67108864 OR p_max_chunks IS NULL
        OR p_max_chunks NOT BETWEEN 1 AND 65536 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    b:=mailtron.queue_payload_budget_lock();
    SELECT * INTO r FROM mailtron.queue_payload_preparations
        WHERE capability_hash=pg_catalog.sha256(p_cap) FOR UPDATE;
    IF FOUND THEN
        IF r.state<>'uploading' OR r.expires_at<=clock_timestamp()
            OR r.max_bytes<>p_max_bytes OR r.max_chunks<>p_max_chunks THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
        END IF;
        RETURN r.id;
    END IF;
    IF b.used_preparations>=b.max_preparations THEN
        RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='payload preparation budget exhausted';
    END IF;
    INSERT INTO mailtron.queue_payload_preparations(capability_hash,max_bytes,max_chunks)
        VALUES(pg_catalog.sha256(p_cap),p_max_bytes,p_max_chunks) RETURNING id INTO new_id;
    UPDATE mailtron.queue_payload_budget SET used_preparations=used_preparations+1 WHERE singleton;
    RETURN new_id;
END $$;

CREATE OR REPLACE FUNCTION mailtron.queue_payload_append(p_id bigint,p_cap bytea,p_offset bigint,p_body bytea)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations; c mailtron.queue_payload_chunks;
    b mailtron.queue_payload_budget; next_chain bytea;
BEGIN
    r:=mailtron.queue_payload_lock(p_id,p_cap);
    IF r.state<>'uploading' OR p_offset IS NULL OR p_offset<0 OR p_body IS NULL
        OR octet_length(p_body) NOT BETWEEN 1 AND 65536 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    IF p_offset<r.bytes THEN
        SELECT * INTO c FROM mailtron.queue_payload_chunks
            WHERE preparation_id=p_id AND "offset"=p_offset;
        IF NOT FOUND OR c.body<>p_body THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
        END IF;
        RETURN c.chain;
    END IF;
    IF p_offset<>r.bytes OR r.chunks>=r.max_chunks
        OR octet_length(p_body)>r.max_bytes-r.bytes THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    SELECT * INTO b FROM mailtron.queue_payload_budget WHERE singleton;
    IF b.used_chunks>=b.max_chunks OR b.used_bytes>b.max_bytes-octet_length(p_body) THEN
        RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='payload preparation budget exhausted';
    END IF;
    next_chain:=pg_catalog.sha256(r.chain || pg_catalog.int8send(p_offset)
        || pg_catalog.int4send(octet_length(p_body)) || pg_catalog.sha256(p_body));
    INSERT INTO mailtron.queue_payload_chunks(preparation_id,sequence,"offset",body,chain)
        VALUES(p_id,r.chunks,p_offset,p_body,next_chain);
    UPDATE mailtron.queue_payload_preparations
        SET bytes=bytes+octet_length(p_body),chunks=chunks+1,chain=next_chain WHERE id=p_id;
    UPDATE mailtron.queue_payload_budget
        SET used_bytes=used_bytes+octet_length(p_body),used_chunks=used_chunks+1 WHERE singleton;
    RETURN next_chain;
END $$;

CREATE OR REPLACE FUNCTION mailtron.queue_payload_abort(p_id bigint,p_cap bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r mailtron.queue_payload_preparations; removed_bytes bigint; removed_chunks bigint;
BEGIN
    r:=mailtron.queue_payload_lock(p_id,p_cap);
    IF r.state NOT IN ('uploading','sealed','aborted') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    WITH removed AS (DELETE FROM mailtron.queue_payload_chunks
        WHERE preparation_id=p_id RETURNING octet_length(body) AS size)
        SELECT coalesce(sum(size),0)::bigint,count(*) INTO removed_bytes,removed_chunks FROM removed;
    UPDATE mailtron.queue_payload_budget
        SET used_bytes=used_bytes-removed_bytes,used_chunks=used_chunks-removed_chunks WHERE singleton;
    UPDATE mailtron.queue_payload_preparations SET state='aborted',raw_sha256=NULL WHERE id=p_id;
    -- Historical totals remain, and the tombstone STILL occupies its parent slot.
    RETURN true;
END $$;

CREATE FUNCTION mailtron.queue_payload_reap(p_max_parents integer,p_max_chunks integer,p_max_bytes bigint)
RETURNS TABLE(parents_deleted bigint,chunks_deleted bigint,bytes_deleted bigint,
    parents_started bigint,more_expired boolean)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b mailtron.queue_payload_budget; p record; c record;
BEGIN
    IF session_user <> 'mailtron_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload maintenance role required';
    END IF;
    IF p_max_parents IS NULL OR p_max_parents NOT BETWEEN 1 AND 128
        OR p_max_chunks IS NULL OR p_max_chunks NOT BETWEEN 1 AND 4096
        OR p_max_bytes IS NULL OR p_max_bytes NOT BETWEEN 65536 AND 67108864 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload reaping limits';
    END IF;
    b:=mailtron.queue_payload_budget_lock();
    parents_deleted:=0; chunks_deleted:=0; bytes_deleted:=0; parents_started:=0;
    <<parent_loop>>
    FOR p IN SELECT id,state FROM mailtron.queue_payload_preparations
        WHERE expires_at<=clock_timestamp() AND state IN ('uploading','sealed','aborted','reaping')
        ORDER BY expires_at,id LIMIT p_max_parents FOR UPDATE SKIP LOCKED
    LOOP
        IF p.state<>'reaping' THEN
            UPDATE mailtron.queue_payload_preparations SET state='reaping',raw_sha256=NULL WHERE id=p.id;
            parents_started:=parents_started+1;
        END IF;
        FOR c IN SELECT sequence,octet_length(body) AS size FROM mailtron.queue_payload_chunks
            WHERE preparation_id=p.id ORDER BY sequence
            LIMIT (p_max_chunks-chunks_deleted) FOR UPDATE SKIP LOCKED
        LOOP
            IF c.size>p_max_bytes-bytes_deleted THEN EXIT; END IF;
            DELETE FROM mailtron.queue_payload_chunks WHERE preparation_id=p.id AND sequence=c.sequence;
            chunks_deleted:=chunks_deleted+1; bytes_deleted:=bytes_deleted+c.size;
        END LOOP;
        IF NOT EXISTS (SELECT 1 FROM mailtron.queue_payload_chunks WHERE preparation_id=p.id) THEN
            DELETE FROM mailtron.queue_payload_preparations WHERE id=p.id;
            parents_deleted:=parents_deleted+1;
        END IF;
        IF chunks_deleted>=p_max_chunks OR bytes_deleted>=p_max_bytes THEN EXIT parent_loop; END IF;
    END LOOP;
    UPDATE mailtron.queue_payload_budget SET used_preparations=used_preparations-parents_deleted,
        used_chunks=used_chunks-chunks_deleted,used_bytes=used_bytes-bytes_deleted WHERE singleton;
    SELECT EXISTS(SELECT 1 FROM mailtron.queue_payload_preparations
        WHERE expires_at<=clock_timestamp() AND state IN ('uploading','sealed','aborted','reaping')) INTO more_expired;
    RETURN NEXT;
END $$;

REVOKE ALL ON FUNCTION mailtron.queue_payload_budget_lock(),
    mailtron.queue_payload_lock(bigint,bytea),mailtron.queue_payload_reap(integer,integer,bigint)
    FROM PUBLIC,mailtron_app,mailtron_dovecot;
-- Existing service functions retain only their precise M11 EXECUTE grants.
