-- Box/domain submission counter charging. Migration 13 reads the day
-- counters `limit|<box>|YYYYMMDD` and `limit|@<domain>|YYYYMMDD` but nothing
-- wrote them, so box/domain day limits could never trigger. Same contract as
-- the relay writer (migration 18): app role only, under the exclusive
-- advisory lock, exact live policy version, storage budget re-checked. Called
-- only after an accepted message was durably queued.

CREATE FUNCTION rmail.smtp_submission_counter_charge(
    p_version bigint, p_timezone text, p_target text, p_amount bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE cfg rmail.smtp_submission_limits_profile; day text; key text;
    raw bytea; current_value numeric; charged numeric; observed_at timestamptz;
    local_day timestamp; expiry timestamptz; expiry_old timestamptz;
BEGIN
    -- Validates session_user, read-committed isolation, the exclusive advisory
    -- lock and the exact live policy version.
    cfg:=rmail.smtp_submission_limits_entry(p_version);
    IF p_timezone IS NULL OR octet_length(p_timezone) NOT BETWEEN 1 AND 128
        OR p_target IS NULL OR octet_length(p_target) NOT BETWEEN 1 AND 1024
        OR left(p_target,6)='relay|' OR p_target ~ '[|[:cntrl:]]'
        OR p_amount IS NULL OR p_amount NOT BETWEEN 1 AND 4096
        OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names n WHERE n.name=p_timezone) THEN
        RAISE EXCEPTION USING ERRCODE='22023',
            MESSAGE='invalid Submission counter charge';
    END IF;
    observed_at:=clock_timestamp();
    local_day:=date_trunc('day',observed_at AT TIME ZONE p_timezone);
    day:=to_char(local_day,'YYYYMMDD');
    -- Readers only consult today's key; expire after the local day plus one
    -- hour so retained day rows cannot exhaust the storage budget.
    expiry:=((local_day+interval '1 day') AT TIME ZONE p_timezone)+interval '1 hour';
    key:='limit|'||p_target||'|'||day;
    IF octet_length(key)>2048 THEN
        RAISE EXCEPTION USING ERRCODE='54000',
            MESSAGE='Submission counter key too large';
    END IF;
    -- Bounded purge of expired box/domain counters before budgeting.
    DELETE FROM rmail.smtp_submission_counters WHERE counter_key IN (
        SELECT counter_key FROM rmail.smtp_submission_counters
            WHERE counter_key LIKE 'limit|%' AND counter_key NOT LIKE 'limit|relay|%'
                AND expires_at<=observed_at
            LIMIT 256 FOR UPDATE SKIP LOCKED);
    current_value:=0;
    SELECT raw_value,expires_at INTO raw,expiry_old FROM rmail.smtp_submission_counters
        WHERE counter_key=key FOR UPDATE;
    IF FOUND AND (expiry_old IS NULL OR expiry_old>observed_at) THEN
        IF octet_length(raw)>20 OR raw IS NULL
            OR convert_from(raw,'UTF8') !~ '^[0-9]{1,20}$' THEN
            RAISE EXCEPTION USING ERRCODE='22023',
                MESSAGE='invalid Submission counter value';
        END IF;
        current_value:=convert_from(raw,'UTF8')::numeric;
    END IF;
    charged:=current_value+p_amount;
    IF charged>9007199254740991 THEN
        RAISE EXCEPTION USING ERRCODE='22003',
            MESSAGE='Submission counter overflow';
    END IF;
    INSERT INTO rmail.smtp_submission_counters(counter_key,raw_value,expires_at)
        VALUES(key,convert_to(charged::text,'UTF8'),expiry)
        ON CONFLICT(counter_key) DO UPDATE SET raw_value=EXCLUDED.raw_value,
            expires_at=EXCLUDED.expires_at;
    PERFORM rmail.smtp_submission_limits_budget(cfg);
    RETURN charged::bigint;
END $$;

REVOKE ALL ON FUNCTION rmail.smtp_submission_counter_charge(bigint,text,text,bigint)
    FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.smtp_submission_counter_charge(bigint,text,text,bigint)
    TO rmail_app;
