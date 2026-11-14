-- Privileged delivery access for released quarantine jobs.
-- The worker runs as rmail_migrator and holds the claim locks for one
-- transaction. The app role never gets these functions: a capability is not
-- needed here because this is a trusted post-acceptance delivery step, not a
-- service action.

CREATE FUNCTION rmail.antispam_quarantine_claim(p_limit integer)
RETURNS TABLE(job_id bigint,prep_id bigint,payload_sha256 bytea,
    snapshot_digest bytea,reason text,flagged boolean,payload_bytes bigint,
    payload_chunks integer,expires_at_unix bigint)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine delivery role required';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine delivery limits';
    END IF;
    RETURN QUERY
    WITH candidates AS (
        SELECT j.id
        FROM rmail.antispam_quarantine_jobs j
        JOIN rmail.queue_payload_preparations p ON p.id=j.preparation_id
        WHERE j.state='released' AND p.state='sealed'
            AND p.raw_sha256=j.payload_sha256
            AND j.expires_at>clock_timestamp()
        ORDER BY j.id LIMIT p_limit
    )
    SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,j.reason,
        j.flagged,p.bytes,p.chunks,
        floor(extract(epoch FROM j.expires_at))::bigint
    FROM rmail.queue_payload_preparations p
    JOIN rmail.antispam_quarantine_jobs j ON j.preparation_id=p.id
    WHERE j.id IN (SELECT id FROM candidates)
    ORDER BY j.id
    FOR UPDATE OF p,j SKIP LOCKED;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_read_chunk(p_job_id bigint,
    p_sequence integer)
RETURNS bytea LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs; data bytea;
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine delivery role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1 OR p_sequence IS NULL OR p_sequence<0 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine delivery chunk';
    END IF;
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs WHERE id=p_job_id;
    IF NOT FOUND OR j.state<>'released' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine delivery chunk';
    END IF;
    SELECT body INTO data FROM rmail.queue_payload_chunks
        WHERE preparation_id=j.preparation_id AND sequence=p_sequence;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine delivery chunk';
    END IF;
    RETURN data;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_complete(p_job_id bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs;
    removed_bytes bigint; removed_chunks bigint;
BEGIN
    IF session_user <> 'rmail_migrator' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine delivery role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine delivery job';
    END IF;
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id FOR UPDATE;
    IF NOT FOUND OR j.state<>'released' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine delivery job';
    END IF;
    WITH removed AS (DELETE FROM rmail.queue_payload_chunks
        WHERE preparation_id=j.preparation_id RETURNING octet_length(body) AS size)
        SELECT coalesce(sum(size),0)::bigint,count(*) INTO removed_bytes,removed_chunks
        FROM removed;
    UPDATE rmail.queue_payload_budget
        SET used_bytes=used_bytes-removed_bytes,
            used_chunks=used_chunks-removed_chunks WHERE singleton;
    UPDATE rmail.queue_payload_preparations
        SET state='aborted',raw_sha256=NULL WHERE id=j.preparation_id;
    UPDATE rmail.antispam_quarantine_jobs
        SET state='deleted',deleted_at=clock_timestamp(),updated_at=clock_timestamp()
        WHERE id=p_job_id;
    RETURN true;
END $$;

REVOKE ALL ON FUNCTION rmail.antispam_quarantine_claim(integer),
    rmail.antispam_quarantine_read_chunk(bigint,integer),
    rmail.antispam_quarantine_complete(bigint)
    FROM PUBLIC,rmail_app,rmail_dovecot;
