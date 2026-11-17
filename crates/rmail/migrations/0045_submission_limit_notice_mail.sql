-- Limit notice mails. When a submission is refused by a box, domain or relay
-- day limit, rmail mails the affected user (and an optional admin address)
-- once per user, limit and local policy day. The claim lives in the
-- migration-13 notice store under its own `mail|` key prefix, so it survives
-- restarts exactly like the day counters it reports on. Same contract as the
-- counter writers: app role only, exclusive advisory lock, exact live policy
-- version, storage budget re-checked.

CREATE FUNCTION rmail.smtp_submission_limit_notice_claim(p_version bigint, p_scope text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE cfg rmail.smtp_submission_limits_profile; observed_at timestamptz;
    next_day timestamp; key text; claimed boolean;
BEGIN
    cfg:=rmail.smtp_submission_limits_entry(p_version);
    IF p_scope IS NULL OR octet_length(p_scope) NOT BETWEEN 1 AND 1024
        OR p_scope ~ '[[:cntrl:]]'
        OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names n WHERE n.name=cfg.timezone) THEN
        RAISE EXCEPTION USING ERRCODE='22023',
            MESSAGE='invalid Submission limit notice claim';
    END IF;
    observed_at:=clock_timestamp();
    next_day:=date_trunc('day',observed_at AT TIME ZONE cfg.timezone)+interval '1 day';
    key:='mail|'||p_scope;
    -- Bounded purge of expired claims before budgeting.
    DELETE FROM rmail.smtp_submission_notices WHERE notice_key IN (
        SELECT notice_key FROM rmail.smtp_submission_notices
            WHERE notice_key LIKE 'mail|%' AND expires_at<=observed_at
            LIMIT 256 FOR UPDATE SKIP LOCKED);
    -- The day counters reset at local midnight; so does the claim.
    INSERT INTO rmail.smtp_submission_notices(notice_key,raw_value,expires_at)
        VALUES(key,convert_to('mail','UTF8'),next_day AT TIME ZONE cfg.timezone)
        ON CONFLICT(notice_key) DO UPDATE SET raw_value=EXCLUDED.raw_value,
            expires_at=EXCLUDED.expires_at
            WHERE rmail.smtp_submission_notices.expires_at<=observed_at
        RETURNING true INTO claimed;
    IF claimed IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM rmail.smtp_submission_limits_budget(cfg);
    -- When the limit resets, for the notice text.
    RETURN to_char(next_day,'YYYY-MM-DD HH24:MI')||' '||cfg.timezone;
END $$;

REVOKE ALL ON FUNCTION rmail.smtp_submission_limit_notice_claim(bigint,text)
    FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.smtp_submission_limit_notice_claim(bigint,text)
    TO rmail_app;
