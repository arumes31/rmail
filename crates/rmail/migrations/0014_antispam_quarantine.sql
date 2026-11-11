-- Durable quarantine intent over a sealed, unpublished payload preparation.
-- A quarantine job is NOT a delivery job, SMTP acceptance, header mutation or
-- owner decision. The app may only enqueue, inspect, release or delete through
-- capability-checked functions; it cannot read or write these tables directly.
--
-- Retention: enqueue extends the payload preparation's expiry to the job's
-- retention deadline, and the payload reaper skips every referenced parent.
-- Terminal job rows are tombstones; only the migrator may purge deleted
-- tombstones after their age bound, which then lets the payload reaper remove
-- the unreferenced parent.

CREATE TABLE rmail.antispam_quarantine_jobs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    preparation_id bigint NOT NULL UNIQUE
        REFERENCES rmail.queue_payload_preparations(id) ON DELETE RESTRICT,
    payload_sha256 bytea NOT NULL CHECK (octet_length(payload_sha256)=32),
    snapshot_digest bytea NOT NULL CHECK (octet_length(snapshot_digest)=32),
    reason text COLLATE "C" NOT NULL CHECK (reason IN ('spam','phishing')),
    flagged boolean NOT NULL,
    state text COLLATE "C" NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending','released','deleted')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    released_at timestamptz,
    deleted_at timestamptz,
    CHECK (expires_at>created_at),
    CHECK ((state='pending')=(released_at IS NULL AND deleted_at IS NULL)),
    CHECK (state<>'released' OR (released_at IS NOT NULL AND deleted_at IS NULL)),
    CHECK (state<>'deleted' OR deleted_at IS NOT NULL)
);
CREATE INDEX antispam_quarantine_pending_expiry
    ON rmail.antispam_quarantine_jobs(expires_at,id) WHERE state='pending';
CREATE INDEX antispam_quarantine_state
    ON rmail.antispam_quarantine_jobs(state,id);
REVOKE ALL ON rmail.antispam_quarantine_jobs
    FROM PUBLIC,rmail_app,rmail_dovecot;
REVOKE ALL ON SEQUENCE rmail.antispam_quarantine_jobs_id_seq
    FROM PUBLIC,rmail_app,rmail_dovecot;

-- Bounded durable backlog. pending_jobs counts only rows in state 'pending';
-- release, delete and expiry each decrement it exactly once.
CREATE TABLE rmail.antispam_quarantine_budget (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_pending bigint NOT NULL DEFAULT 4096 CHECK (max_pending BETWEEN 0 AND 1000000),
    pending_jobs bigint NOT NULL DEFAULT 0 CHECK (pending_jobs BETWEEN 0 AND max_pending)
);
INSERT INTO rmail.antispam_quarantine_budget(singleton,pending_jobs) VALUES(true,0);
REVOKE ALL ON rmail.antispam_quarantine_budget
    FROM PUBLIC,rmail_app,rmail_dovecot;

-- Internal serializer. Every quarantine mutation takes this budget row first,
-- then the queue-payload budget/parent, then the job row. The queue-payload
-- writer path never takes this lock, so the order cannot form a cycle.
CREATE FUNCTION rmail.antispam_quarantine_budget_lock()
RETURNS rmail.antispam_quarantine_budget
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b rmail.antispam_quarantine_budget;
BEGIN
    IF session_user NOT IN ('rmail_app','rmail_migrator') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    SELECT * INTO b FROM rmail.antispam_quarantine_budget WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    RETURN b;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_enqueue(
    p_preparation_id bigint,p_capability bytea,p_payload_sha256 bytea,
    p_snapshot_digest bytea,p_reason text,p_flagged boolean,
    p_retention_seconds integer)
RETURNS TABLE(job_id bigint,prep_id bigint,payload_sha256 bytea,
    snapshot_digest bytea,reason text,flagged boolean,job_state text,
    created_at_unix bigint,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r rmail.queue_payload_preparations;
    j rmail.antispam_quarantine_jobs;
    b rmail.antispam_quarantine_budget;
    v_deadline timestamptz;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_preparation_id IS NULL OR p_preparation_id<1
        OR p_capability IS NULL OR octet_length(p_capability)<>32
        OR p_payload_sha256 IS NULL OR octet_length(p_payload_sha256)<>32
        OR p_snapshot_digest IS NULL OR octet_length(p_snapshot_digest)<>32
        OR p_reason IS NULL OR p_reason NOT IN ('spam','phishing')
        OR p_flagged IS NULL
        OR p_retention_seconds IS NULL OR p_retention_seconds NOT BETWEEN 60 AND 2592000 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    b:=rmail.antispam_quarantine_budget_lock();
    -- Capability, sealed state and expiry are all checked by queue_payload_lock.
    r:=rmail.queue_payload_lock(p_preparation_id,p_capability);
    IF r.state<>'sealed' OR r.raw_sha256<>p_payload_sha256 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs
        WHERE preparation_id=p_preparation_id FOR UPDATE;
    IF FOUND THEN
        IF j.payload_sha256<>p_payload_sha256 OR j.snapshot_digest<>p_snapshot_digest
            OR j.reason<>p_reason OR j.flagged<>p_flagged THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='quarantine job conflict';
        END IF;
        RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
            j.reason,j.flagged,j.state,
            floor(extract(epoch FROM j.created_at))::bigint,
            floor(extract(epoch FROM j.expires_at))::bigint;
        RETURN;
    END IF;
    IF b.pending_jobs>=b.max_pending THEN
        RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='quarantine budget exhausted';
    END IF;
    v_deadline:=clock_timestamp()+pg_catalog.make_interval(secs=>p_retention_seconds);
    INSERT INTO rmail.antispam_quarantine_jobs(preparation_id,payload_sha256,
        snapshot_digest,reason,flagged,expires_at)
        VALUES(p_preparation_id,p_payload_sha256,p_snapshot_digest,p_reason,p_flagged,
            v_deadline)
        RETURNING * INTO j;
    UPDATE rmail.antispam_quarantine_budget
        SET pending_jobs=pending_jobs+1 WHERE singleton;
    -- Make the payload retention window real; the reaper skips this parent.
    UPDATE rmail.queue_payload_preparations
        SET expires_at=GREATEST(expires_at,v_deadline) WHERE id=p_preparation_id;
    RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
        j.reason,j.flagged,j.state,
        floor(extract(epoch FROM j.created_at))::bigint,
        floor(extract(epoch FROM j.expires_at))::bigint;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_status(p_job_id bigint,p_capability bytea)
RETURNS TABLE(job_id bigint,prep_id bigint,payload_sha256 bytea,
    snapshot_digest bytea,reason text,flagged boolean,job_state text,
    created_at_unix bigint,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs; h bytea;
BEGIN
    IF session_user NOT IN ('rmail_app','rmail_migrator') THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1
        OR p_capability IS NULL OR octet_length(p_capability)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs WHERE id=p_job_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT capability_hash INTO h FROM rmail.queue_payload_preparations
        WHERE id=j.preparation_id;
    IF NOT FOUND OR h<>pg_catalog.sha256(p_capability) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
        j.reason,j.flagged,j.state,
        floor(extract(epoch FROM j.created_at))::bigint,
        floor(extract(epoch FROM j.expires_at))::bigint;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_release(p_job_id bigint,p_capability bytea)
RETURNS TABLE(job_id bigint,prep_id bigint,payload_sha256 bytea,
    snapshot_digest bytea,reason text,flagged boolean,job_state text,
    created_at_unix bigint,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs;
    r rmail.queue_payload_preparations;
    v_prep bigint;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1
        OR p_capability IS NULL OR octet_length(p_capability)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    PERFORM rmail.antispam_quarantine_budget_lock();
    SELECT preparation_id INTO v_prep FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    -- Lock order: payload parent before job, matching delete/enqueue.
    SELECT * INTO r FROM rmail.queue_payload_preparations
        WHERE id=v_prep FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id FOR UPDATE;
    IF NOT FOUND OR j.preparation_id<>v_prep THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    IF r.capability_hash<>pg_catalog.sha256(p_capability) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    IF j.state='released' THEN
        RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
            j.reason,j.flagged,j.state,
            floor(extract(epoch FROM j.created_at))::bigint,
            floor(extract(epoch FROM j.expires_at))::bigint;
        RETURN;
    END IF;
    IF j.state<>'pending' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    -- Release means hand the still-sealed payload to the delivery stage. An
    -- erased or expired payload must never be reported as released.
    IF r.state<>'sealed' OR r.raw_sha256<>j.payload_sha256
        OR r.expires_at<=clock_timestamp() THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='quarantine payload unavailable';
    END IF;
    UPDATE rmail.antispam_quarantine_jobs
        SET state='released',released_at=clock_timestamp(),
            updated_at=clock_timestamp()
        WHERE id=p_job_id RETURNING * INTO j;
    UPDATE rmail.antispam_quarantine_budget
        SET pending_jobs=pending_jobs-1 WHERE singleton;
    RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
        j.reason,j.flagged,j.state,
        floor(extract(epoch FROM j.created_at))::bigint,
        floor(extract(epoch FROM j.expires_at))::bigint;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_delete(p_job_id bigint,p_capability bytea)
RETURNS TABLE(job_id bigint,prep_id bigint,payload_sha256 bytea,
    snapshot_digest bytea,reason text,flagged boolean,job_state text,
    created_at_unix bigint,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs;
    r rmail.queue_payload_preparations;
    v_prep bigint;
    removed_bytes bigint;
    removed_chunks bigint;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1
        OR p_capability IS NULL OR octet_length(p_capability)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    PERFORM rmail.antispam_quarantine_budget_lock();
    PERFORM rmail.queue_payload_budget_lock();
    SELECT preparation_id INTO v_prep FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO r FROM rmail.queue_payload_preparations
        WHERE id=v_prep FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id FOR UPDATE;
    IF NOT FOUND OR j.preparation_id<>v_prep THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    IF r.capability_hash<>pg_catalog.sha256(p_capability) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    IF j.state='deleted' THEN
        RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
            j.reason,j.flagged,j.state,
            floor(extract(epoch FROM j.created_at))::bigint,
            floor(extract(epoch FROM j.expires_at))::bigint;
        RETURN;
    END IF;
    -- Erase the retained representation and keep the payload budget exact.
    WITH removed AS (DELETE FROM rmail.queue_payload_chunks
        WHERE preparation_id=v_prep RETURNING octet_length(body) AS size)
        SELECT coalesce(sum(size),0)::bigint,count(*) INTO removed_bytes,removed_chunks
        FROM removed;
    UPDATE rmail.queue_payload_budget
        SET used_bytes=used_bytes-removed_bytes,used_chunks=used_chunks-removed_chunks
        WHERE singleton;
    UPDATE rmail.queue_payload_preparations
        SET state='aborted',raw_sha256=NULL WHERE id=v_prep;
    IF j.state='pending' THEN
        UPDATE rmail.antispam_quarantine_budget
            SET pending_jobs=pending_jobs-1 WHERE singleton;
    END IF;
    UPDATE rmail.antispam_quarantine_jobs
        SET state='deleted',deleted_at=clock_timestamp(),updated_at=clock_timestamp()
        WHERE id=p_job_id RETURNING * INTO j;
    RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
        j.reason,j.flagged,j.state,
        floor(extract(epoch FROM j.created_at))::bigint,
        floor(extract(epoch FROM j.expires_at))::bigint;
END $$;

-- Migrator-only maintenance: expire pending jobs, erase their payload, and
-- mark them deleted. The capability is intentionally not required here; this
-- is retention enforcement, not a service action.
CREATE FUNCTION rmail.antispam_quarantine_expire(p_limit integer)
RETURNS TABLE(expired_jobs bigint,chunks_deleted bigint,bytes_deleted bigint,
    more_expired boolean)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cand record; j rmail.antispam_quarantine_jobs;
    r rmail.queue_payload_preparations;
    removed_bytes bigint; removed_chunks bigint;
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine maintenance role required';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine maintenance limits';
    END IF;
    PERFORM rmail.antispam_quarantine_budget_lock();
    PERFORM rmail.queue_payload_budget_lock();
    expired_jobs:=0; chunks_deleted:=0; bytes_deleted:=0;
    FOR cand IN SELECT id,preparation_id FROM rmail.antispam_quarantine_jobs
        WHERE state='pending' AND expires_at<=clock_timestamp()
        ORDER BY preparation_id,id LIMIT p_limit
    LOOP
        SELECT * INTO r FROM rmail.queue_payload_preparations
            WHERE id=cand.preparation_id FOR UPDATE;
        SELECT * INTO j FROM rmail.antispam_quarantine_jobs
            WHERE id=cand.id FOR UPDATE;
        IF NOT FOUND OR j.state<>'pending' OR j.expires_at>clock_timestamp() THEN
            CONTINUE;
        END IF;
        WITH removed AS (DELETE FROM rmail.queue_payload_chunks
            WHERE preparation_id=cand.preparation_id RETURNING octet_length(body) AS size)
            SELECT coalesce(sum(size),0)::bigint,count(*) INTO removed_bytes,removed_chunks
            FROM removed;
        UPDATE rmail.queue_payload_budget
            SET used_bytes=used_bytes-removed_bytes,
                used_chunks=used_chunks-removed_chunks WHERE singleton;
        UPDATE rmail.queue_payload_preparations
            SET state='aborted',raw_sha256=NULL WHERE id=cand.preparation_id;
        UPDATE rmail.antispam_quarantine_jobs
            SET state='deleted',deleted_at=clock_timestamp(),updated_at=clock_timestamp()
            WHERE id=cand.id;
        UPDATE rmail.antispam_quarantine_budget
            SET pending_jobs=pending_jobs-1 WHERE singleton;
        expired_jobs:=expired_jobs+1;
        chunks_deleted:=chunks_deleted+removed_chunks;
        bytes_deleted:=bytes_deleted+removed_bytes;
    END LOOP;
    SELECT EXISTS(SELECT 1 FROM rmail.antispam_quarantine_jobs
        WHERE state='pending' AND expires_at<=clock_timestamp()) INTO more_expired;
    RETURN NEXT;
END $$;

-- Migrator-only tombstone purge. Only already-deleted rows are purged; a
-- released row still backs a pending delivery handoff.
CREATE FUNCTION rmail.antispam_quarantine_purge(p_limit integer,p_tombstone_age interval)
RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE purged bigint;
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine maintenance role required';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 128
        OR p_tombstone_age IS NULL OR p_tombstone_age<interval '1 hour'
        OR p_tombstone_age>interval '365 days' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine maintenance limits';
    END IF;
    PERFORM rmail.antispam_quarantine_budget_lock();
    WITH removed AS (
        DELETE FROM rmail.antispam_quarantine_jobs WHERE id IN (
            SELECT id FROM rmail.antispam_quarantine_jobs
            WHERE state='deleted' AND deleted_at<=clock_timestamp()-p_tombstone_age
            ORDER BY id LIMIT p_limit
        ) RETURNING id
    ) SELECT count(*) INTO purged FROM removed;
    RETURN purged;
END $$;

-- Aborting a payload that still backs a quarantine handoff would silently
-- destroy the retained message. Only an already-deleted (erased) job permits
-- abort; quarantine_delete erases the chunks itself.
CREATE OR REPLACE FUNCTION rmail.queue_payload_abort(p_id bigint,p_cap bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE r rmail.queue_payload_preparations; removed_bytes bigint; removed_chunks bigint;
BEGIN
    r:=rmail.queue_payload_lock(p_id,p_cap);
    IF r.state NOT IN ('uploading','sealed','aborted') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload preparation';
    END IF;
    IF EXISTS (SELECT 1 FROM rmail.antispam_quarantine_jobs
        WHERE preparation_id=p_id AND state<>'deleted') THEN
        RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='payload is quarantined';
    END IF;
    WITH removed AS (DELETE FROM rmail.queue_payload_chunks
        WHERE preparation_id=p_id RETURNING octet_length(body) AS size)
        SELECT coalesce(sum(size),0)::bigint,count(*) INTO removed_bytes,removed_chunks FROM removed;
    UPDATE rmail.queue_payload_budget
        SET used_bytes=used_bytes-removed_bytes,used_chunks=used_chunks-removed_chunks WHERE singleton;
    UPDATE rmail.queue_payload_preparations SET state='aborted',raw_sha256=NULL WHERE id=p_id;
    RETURN true;
END $$;

-- The payload reaper must never touch a parent referenced by a quarantine job;
-- otherwise the FK would abort the batch and an unreleased message could lose
-- its retained representation.
CREATE OR REPLACE FUNCTION rmail.queue_payload_reap(p_max_parents integer,
    p_max_chunks integer,p_max_bytes bigint)
RETURNS TABLE(parents_deleted bigint,chunks_deleted bigint,bytes_deleted bigint,
    parents_started bigint,more_expired boolean)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE b rmail.queue_payload_budget; p record; c record;
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='payload maintenance role required';
    END IF;
    IF p_max_parents IS NULL OR p_max_parents NOT BETWEEN 1 AND 128
        OR p_max_chunks IS NULL OR p_max_chunks NOT BETWEEN 1 AND 4096
        OR p_max_bytes IS NULL OR p_max_bytes NOT BETWEEN 65536 AND 67108864 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid payload reaping limits';
    END IF;
    b:=rmail.queue_payload_budget_lock();
    parents_deleted:=0; chunks_deleted:=0; bytes_deleted:=0; parents_started:=0;
    <<parent_loop>>
    FOR p IN SELECT id,state FROM rmail.queue_payload_preparations pp
        WHERE expires_at<=clock_timestamp() AND state IN ('uploading','sealed','aborted','reaping')
        AND NOT EXISTS (SELECT 1 FROM rmail.antispam_quarantine_jobs q
            WHERE q.preparation_id=pp.id)
        ORDER BY expires_at,id LIMIT p_max_parents FOR UPDATE SKIP LOCKED
    LOOP
        IF p.state<>'reaping' THEN
            UPDATE rmail.queue_payload_preparations SET state='reaping',raw_sha256=NULL WHERE id=p.id;
            parents_started:=parents_started+1;
        END IF;
        FOR c IN SELECT sequence,octet_length(body) AS size FROM rmail.queue_payload_chunks
            WHERE preparation_id=p.id ORDER BY sequence
            LIMIT (p_max_chunks-chunks_deleted) FOR UPDATE SKIP LOCKED
        LOOP
            IF c.size>p_max_bytes-bytes_deleted THEN EXIT; END IF;
            DELETE FROM rmail.queue_payload_chunks WHERE preparation_id=p.id AND sequence=c.sequence;
            chunks_deleted:=chunks_deleted+1; bytes_deleted:=bytes_deleted+c.size;
        END LOOP;
        IF NOT EXISTS (SELECT 1 FROM rmail.queue_payload_chunks WHERE preparation_id=p.id) THEN
            DELETE FROM rmail.queue_payload_preparations WHERE id=p.id;
            parents_deleted:=parents_deleted+1;
        END IF;
        IF chunks_deleted>=p_max_chunks OR bytes_deleted>=p_max_bytes THEN EXIT parent_loop; END IF;
    END LOOP;
    UPDATE rmail.queue_payload_budget SET used_preparations=used_preparations-parents_deleted,
        used_chunks=used_chunks-chunks_deleted,used_bytes=used_bytes-bytes_deleted WHERE singleton;
    SELECT EXISTS(SELECT 1 FROM rmail.queue_payload_preparations pp
        WHERE expires_at<=clock_timestamp() AND state IN ('uploading','sealed','aborted','reaping')
        AND NOT EXISTS (SELECT 1 FROM rmail.antispam_quarantine_jobs q
            WHERE q.preparation_id=pp.id)) INTO more_expired;
    RETURN NEXT;
END $$;

REVOKE ALL ON FUNCTION rmail.antispam_quarantine_budget_lock(),
    rmail.antispam_quarantine_enqueue(bigint,bytea,bytea,bytea,text,boolean,integer),
    rmail.antispam_quarantine_status(bigint,bytea),
    rmail.antispam_quarantine_release(bigint,bytea),
    rmail.antispam_quarantine_delete(bigint,bytea),
    rmail.antispam_quarantine_expire(integer),
    rmail.antispam_quarantine_purge(integer,interval)
    FROM PUBLIC,rmail_app,rmail_dovecot;
GRANT EXECUTE ON FUNCTION
    rmail.antispam_quarantine_enqueue(bigint,bytea,bytea,bytea,text,boolean,integer),
    rmail.antispam_quarantine_status(bigint,bytea),
    rmail.antispam_quarantine_release(bigint,bytea),
    rmail.antispam_quarantine_delete(bigint,bytea)
    TO rmail_app;
