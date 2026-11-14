-- Admin quarantine views and actions. The existing capability functions stay the
-- owner-facing contract; these functions are for the authenticated admin API
-- only. They never return message bytes and never expose the capability. Actions
-- intentionally authorize through the admin session (checked in Rust) instead of
-- the transient capability, while preserving the same lock order, state checks,
-- budget accounting and payload availability rules.

CREATE FUNCTION rmail.antispam_quarantine_admin_list(
    p_limit integer, p_before_id bigint)
RETURNS TABLE(job_id bigint, prep_id bigint, payload_sha256 bytea,
    snapshot_digest bytea, reason text, flagged boolean, job_state text,
    created_at_unix bigint, expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 500
        OR (p_before_id IS NOT NULL AND p_before_id<1) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    RETURN QUERY
        SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
            j.reason,j.flagged,j.state,
            floor(extract(epoch FROM j.created_at))::bigint,
            floor(extract(epoch FROM j.expires_at))::bigint
        FROM rmail.antispam_quarantine_jobs j
        WHERE p_before_id IS NULL OR j.id<p_before_id
        ORDER BY j.id DESC
        LIMIT p_limit;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_admin_get(p_job_id bigint)
RETURNS TABLE(job_id bigint, prep_id bigint, payload_sha256 bytea,
    snapshot_digest bytea, reason text, flagged boolean, job_state text,
    created_at_unix bigint, expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    RETURN QUERY
        SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
            j.reason,j.flagged,j.state,
            floor(extract(epoch FROM j.created_at))::bigint,
            floor(extract(epoch FROM j.expires_at))::bigint
        FROM rmail.antispam_quarantine_jobs j
        WHERE j.id=p_job_id;
END $$;

CREATE FUNCTION rmail.antispam_quarantine_admin_release(p_job_id bigint)
RETURNS TABLE(job_id bigint, prep_id bigint, payload_sha256 bytea,
    snapshot_digest bytea, reason text, flagged boolean, job_state text,
    created_at_unix bigint, expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs;
    r rmail.queue_payload_preparations;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    PERFORM rmail.antispam_quarantine_budget_lock();
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO r FROM rmail.queue_payload_preparations
        WHERE id=j.preparation_id FOR UPDATE;
    IF NOT FOUND THEN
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

CREATE FUNCTION rmail.antispam_quarantine_admin_delete(p_job_id bigint)
RETURNS TABLE(job_id bigint, prep_id bigint, payload_sha256 bytea,
    snapshot_digest bytea, reason text, flagged boolean, job_state text,
    created_at_unix bigint, expires_at_unix bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j rmail.antispam_quarantine_jobs;
    r rmail.queue_payload_preparations;
    removed_bytes bigint;
    removed_chunks bigint;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='quarantine service role required';
    END IF;
    IF p_job_id IS NULL OR p_job_id<1 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    PERFORM rmail.antispam_quarantine_budget_lock();
    PERFORM rmail.queue_payload_budget_lock();
    SELECT * INTO j FROM rmail.antispam_quarantine_jobs
        WHERE id=p_job_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    SELECT * INTO r FROM rmail.queue_payload_preparations
        WHERE id=j.preparation_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid quarantine job';
    END IF;
    IF j.state='deleted' THEN
        RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
            j.reason,j.flagged,j.state,
            floor(extract(epoch FROM j.created_at))::bigint,
            floor(extract(epoch FROM j.expires_at))::bigint;
        RETURN;
    END IF;
    WITH removed AS (DELETE FROM rmail.queue_payload_chunks
        WHERE preparation_id=j.preparation_id RETURNING octet_length(body) AS size)
        SELECT coalesce(sum(size),0)::bigint,count(*) INTO removed_bytes,removed_chunks
        FROM removed;
    UPDATE rmail.queue_payload_budget
        SET used_bytes=used_bytes-removed_bytes,used_chunks=used_chunks-removed_chunks
        WHERE singleton;
    UPDATE rmail.queue_payload_preparations
        SET state='aborted',raw_sha256=NULL WHERE id=j.preparation_id;
    IF j.state='pending' THEN
        UPDATE rmail.antispam_quarantine_budget
            SET pending_jobs=pending_jobs-1 WHERE singleton;
    END IF;
    UPDATE rmail.antispam_quarantine_jobs
        SET state='deleted',deleted_at=clock_timestamp(),
            updated_at=clock_timestamp()
        WHERE id=p_job_id RETURNING * INTO j;
    RETURN QUERY SELECT j.id,j.preparation_id,j.payload_sha256,j.snapshot_digest,
        j.reason,j.flagged,j.state,
        floor(extract(epoch FROM j.created_at))::bigint,
        floor(extract(epoch FROM j.expires_at))::bigint;
END $$;

REVOKE ALL ON FUNCTION rmail.antispam_quarantine_admin_list(integer,bigint),
    rmail.antispam_quarantine_admin_get(bigint),
    rmail.antispam_quarantine_admin_release(bigint),
    rmail.antispam_quarantine_admin_delete(bigint)
    FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.antispam_quarantine_admin_list(integer,bigint),
    rmail.antispam_quarantine_admin_get(bigint),
    rmail.antispam_quarantine_admin_release(bigint),
    rmail.antispam_quarantine_admin_delete(bigint)
    TO rmail_app;
