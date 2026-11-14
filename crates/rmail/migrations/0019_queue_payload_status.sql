-- Read-only recovery status for unpublished payload preparations. A commit
-- outcome can be unknown (lost COMMIT response, connection loss); the caller
-- keeps its capability and can call this function to learn whether a row
-- exists, what state it reached and whether it can still be sealed. No publish
-- right, receipt or linkage is introduced here.

CREATE FUNCTION rmail.queue_payload_status(p_cap bytea)
RETURNS TABLE(id bigint, state text, bytes bigint, chunks integer,
    raw_sha256 bytea, chain bytea, expired boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',
            MESSAGE='payload service role required';
    END IF;
    IF p_cap IS NULL OR octet_length(p_cap)<>32 THEN
        RAISE EXCEPTION USING ERRCODE='22023',
            MESSAGE='invalid payload preparation';
    END IF;
    RETURN QUERY
        SELECT r.id, r.state, r.bytes, r.chunks, r.raw_sha256, r.chain,
            r.expires_at<=clock_timestamp()
        FROM rmail.queue_payload_preparations r
        WHERE r.capability_hash=pg_catalog.sha256(p_cap);
END $$;

REVOKE ALL ON FUNCTION rmail.queue_payload_status(bytea)
    FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.queue_payload_status(bytea) TO rmail_app;
