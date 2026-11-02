-- Authoritative Rust Submission limits/guard bookkeeping; not mailbox quota.
-- No effective profile or rule is invented by this migration. Configuration
-- writers are trusted/cooperative and must enter MTRONAUT before their SQL.
CREATE SEQUENCE mailtron.smtp_submission_limits_version_seq AS bigint NO CYCLE;
REVOKE ALL ON SEQUENCE mailtron.smtp_submission_limits_version_seq
    FROM PUBLIC,mailtron_app,mailtron_dovecot;

CREATE TABLE mailtron.smtp_submission_limits_profile (
    singleton boolean PRIMARY KEY CHECK (singleton),
    enabled boolean NOT NULL,
    profile text COLLATE "C" NOT NULL CHECK (profile='LegacySubmissionLimitsV1'),
    source_key text COLLATE "C" NOT NULL CHECK (octet_length(source_key) BETWEEN 1 AND 256),
    timezone text COLLATE "C" NOT NULL CHECK (octet_length(timezone) BETWEEN 1 AND 128),
    policy_version bigint NOT NULL CHECK (policy_version>0),
    max_events bigint NOT NULL DEFAULT 4096 CHECK (max_events BETWEEN 0 AND 1000000),
    max_state_rows bigint NOT NULL DEFAULT 100000 CHECK (max_state_rows BETWEEN 0 AND 1000000),
    max_payload_bytes bigint NOT NULL DEFAULT 67108864 CHECK (max_payload_bytes BETWEEN 0 AND 1099511627776)
);
CREATE TABLE mailtron.smtp_submission_box_limits (
    identifier text COLLATE "C" PRIMARY KEY CHECK (octet_length(identifier) BETWEEN 1 AND 1024),
    day_limit bigint CHECK (day_limit BETWEEN -9007199254740991 AND 9007199254740991),
    block boolean NOT NULL,
    notify_admin boolean NOT NULL,
    notify_domain_admin boolean NOT NULL,
    notify_box boolean NOT NULL
);
CREATE TABLE mailtron.smtp_submission_domain_limits (
    identifier text COLLATE "C" PRIMARY KEY CHECK (octet_length(identifier) BETWEEN 1 AND 1024),
    day_limit bigint CHECK (day_limit BETWEEN -9007199254740991 AND 9007199254740991),
    block boolean NOT NULL,
    notify_admin boolean NOT NULL,
    notify_domain_admin boolean NOT NULL
);

CREATE FUNCTION mailtron.smtp_submission_limits_profile_version() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=NEW.timezone) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid Submission limits timezone';
    END IF;
    -- Every profile update is a new incarnation, including explicit attempts
    -- to restore an earlier version and rule-triggered invalidations.
    NEW.policy_version:=nextval('mailtron.smtp_submission_limits_version_seq'::regclass);
    RETURN NEW;
END $$;
CREATE TRIGGER smtp_submission_limits_profile_version BEFORE INSERT OR UPDATE
    ON mailtron.smtp_submission_limits_profile FOR EACH ROW
    EXECUTE FUNCTION mailtron.smtp_submission_limits_profile_version();

CREATE FUNCTION mailtron.smtp_submission_limits_rules_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE mailtron.smtp_submission_limits_profile SET policy_version=policy_version WHERE singleton;
    RETURN NULL;
END $$;
CREATE TRIGGER smtp_submission_box_limits_changed AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON mailtron.smtp_submission_box_limits FOR EACH STATEMENT
    EXECUTE FUNCTION mailtron.smtp_submission_limits_rules_changed();
CREATE TRIGGER smtp_submission_domain_limits_changed AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON mailtron.smtp_submission_domain_limits FOR EACH STATEMENT
    EXECUTE FUNCTION mailtron.smtp_submission_limits_rules_changed();

CREATE FUNCTION mailtron.smtp_submission_guard_fields_valid(p_fields jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE WHEN jsonb_typeof(p_fields)='object' THEN
        NOT EXISTS (SELECT 1 FROM jsonb_each(p_fields) f WHERE jsonb_typeof(f.value)<>'string')
        ELSE false END
$$;
CREATE TABLE mailtron.smtp_submission_guards (
    guard_key text COLLATE "C" PRIMARY KEY CHECK (octet_length(guard_key) BETWEEN 1 AND 2048),
    fields jsonb NOT NULL CHECK (mailtron.smtp_submission_guard_fields_valid(fields))
        CHECK (octet_length(fields::text)<=65536),
    expires_at timestamptz
);
CREATE TABLE mailtron.smtp_submission_counters (
    counter_key text COLLATE "C" PRIMARY KEY CHECK (octet_length(counter_key) BETWEEN 1 AND 2048),
    raw_value bytea NOT NULL CHECK (octet_length(raw_value)<=4096),
    expires_at timestamptz
);
CREATE TABLE mailtron.smtp_submission_notices (
    notice_key text COLLATE "C" PRIMARY KEY CHECK (octet_length(notice_key) BETWEEN 1 AND 2048),
    raw_value bytea NOT NULL CHECK (octet_length(raw_value)<=4096),
    expires_at timestamptz
);
CREATE TABLE mailtron.smtp_submission_limit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_version bigint NOT NULL CHECK (policy_version>0),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('limit-hit','limit-notice')),
    selector text COLLATE "C" NOT NULL CHECK (octet_length(selector) BETWEEN 1 AND 1024),
    target text COLLATE "C" NOT NULL CHECK (octet_length(target) BETWEEN 1 AND 1024),
    subject_kind text COLLATE "C" NOT NULL CHECK (subject_kind IN ('box','domain')),
    reverse text CHECK (octet_length(reverse)<=1024),
    comment text NOT NULL CHECK (octet_length(comment)<=8192),
    notify_admin boolean NOT NULL,
    notify_domain_admin boolean NOT NULL,
    notify_box boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    delivered_at timestamptz
);

CREATE VIEW mailtron.smtp_submission_limits_settings WITH (security_barrier=true) AS
    SELECT singleton,enabled,profile,source_key,timezone,policy_version,
        max_events,max_state_rows,max_payload_bytes FROM mailtron.smtp_submission_limits_profile;
CREATE VIEW mailtron.smtp_submission_box_limits_settings WITH (security_barrier=true) AS
    SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box
        FROM mailtron.smtp_submission_box_limits;
CREATE VIEW mailtron.smtp_submission_domain_limits_settings WITH (security_barrier=true) AS
    SELECT identifier,day_limit,block,notify_admin,notify_domain_admin
        FROM mailtron.smtp_submission_domain_limits;
CREATE VIEW mailtron.smtp_submission_guards_state WITH (security_barrier=true) AS
    SELECT guard_key,fields::text AS fields_json,expires_at FROM mailtron.smtp_submission_guards;
CREATE VIEW mailtron.smtp_submission_counters_state WITH (security_barrier=true) AS
    SELECT counter_key,raw_value,expires_at FROM mailtron.smtp_submission_counters;
CREATE VIEW mailtron.smtp_submission_notices_state WITH (security_barrier=true) AS
    SELECT notice_key,raw_value,expires_at FROM mailtron.smtp_submission_notices;

REVOKE ALL ON mailtron.smtp_submission_limits_profile,mailtron.smtp_submission_box_limits,
    mailtron.smtp_submission_domain_limits,mailtron.smtp_submission_guards,
    mailtron.smtp_submission_counters,mailtron.smtp_submission_notices,
    mailtron.smtp_submission_limit_events FROM PUBLIC,mailtron_app,mailtron_dovecot;
REVOKE ALL ON SEQUENCE mailtron.smtp_submission_limit_events_id_seq
    FROM PUBLIC,mailtron_app,mailtron_dovecot;
REVOKE ALL ON mailtron.smtp_submission_limits_settings,
    mailtron.smtp_submission_box_limits_settings,mailtron.smtp_submission_domain_limits_settings,
    mailtron.smtp_submission_guards_state,mailtron.smtp_submission_counters_state,
    mailtron.smtp_submission_notices_state FROM PUBLIC,mailtron_app,mailtron_dovecot;
GRANT SELECT ON mailtron.smtp_submission_limits_settings,
    mailtron.smtp_submission_box_limits_settings,mailtron.smtp_submission_domain_limits_settings,
    mailtron.smtp_submission_guards_state,mailtron.smtp_submission_counters_state,
    mailtron.smtp_submission_notices_state TO mailtron_app;

-- Require the cooperative entry BEFORE touching authority/runtime relations.
-- This verifies an already granted lock, never acquires one late. pg_locks
-- represents a bigint advisory key as high/low32-bit OIDs, objsubid=1:
-- https://www.postgresql.org/docs/18/view-pg-locks.html
-- pg_locks does not distinguish session/xact ownership; the real Rust caller
-- uses begin_writer's transaction lock. Raw owner maintenance remains trusted.
CREATE FUNCTION mailtron.smtp_submission_limits_entry(p_version bigint)
RETURNS mailtron.smtp_submission_limits_profile
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cfg mailtron.smtp_submission_limits_profile;
BEGIN
    IF session_user<>'mailtron_app'
        OR current_setting('transaction_isolation')<>'read committed'
        OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks l
            WHERE l.locktype='advisory' AND l.pid=pg_backend_pid() AND l.granted
            AND l.mode='ExclusiveLock' AND l.classid=1297371727::oid
            AND l.objid=1312904532::oid AND l.objsubid=1
            AND l.database=(SELECT d.oid FROM pg_catalog.pg_database d
                WHERE d.datname=current_database())) THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Submission limits writer entry required';
    END IF;
    SELECT * INTO cfg FROM mailtron.smtp_submission_limits_profile WHERE singleton FOR SHARE;
    IF NOT FOUND OR p_version IS NULL OR NOT cfg.enabled OR cfg.policy_version<>p_version THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='Submission limits profile changed';
    END IF;
    RETURN cfg;
END $$;

-- Count retained rows and their actual defined payload bytes, including
-- expired states and delivered events until privileged physical cleanup.
-- Recounting under the common exclusive guard permits cooperative raw import
-- and maintenance without a stale usage ledger. No physical disk/WAL claim.
CREATE FUNCTION mailtron.smtp_submission_limits_budget(p_cfg mailtron.smtp_submission_limits_profile)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE state_rows bigint; event_rows bigint; payload_bytes bigint;
BEGIN
    SELECT (SELECT count(*) FROM mailtron.smtp_submission_guards)
        +(SELECT count(*) FROM mailtron.smtp_submission_counters)
        +(SELECT count(*) FROM mailtron.smtp_submission_notices),
        (SELECT count(*) FROM mailtron.smtp_submission_limit_events),
        coalesce((SELECT sum(octet_length(guard_key)+octet_length(fields::text))
            FROM mailtron.smtp_submission_guards),0)
        +coalesce((SELECT sum(octet_length(counter_key)+octet_length(raw_value))
            FROM mailtron.smtp_submission_counters),0)
        +coalesce((SELECT sum(octet_length(notice_key)+octet_length(raw_value))
            FROM mailtron.smtp_submission_notices),0)
        +coalesce((SELECT sum(octet_length(kind)+octet_length(selector)+octet_length(target)
            +octet_length(subject_kind)+coalesce(octet_length(reverse),0)+octet_length(comment))
            FROM mailtron.smtp_submission_limit_events),0)
        INTO state_rows,event_rows,payload_bytes;
    IF state_rows>p_cfg.max_state_rows OR event_rows>p_cfg.max_events
        OR payload_bytes>p_cfg.max_payload_bytes THEN
        RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='Submission limits storage budget exhausted';
    END IF;
END $$;

CREATE FUNCTION mailtron.smtp_submission_guard_hit(p_key text,p_version bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cfg mailtron.smtp_submission_limits_profile; old_fields jsonb; expiry timestamptz;
    hit text; next_hit bigint; observed_at timestamptz;
BEGIN
    cfg:=mailtron.smtp_submission_limits_entry(p_version);
    IF p_key IS NULL OR octet_length(p_key) NOT BETWEEN 1 AND 2048
        OR (left(p_key,6)<>'guard|' AND left(p_key,13)<>'guard-manual|') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid Submission guard key';
    END IF;
    SELECT fields,expires_at INTO old_fields,expiry FROM mailtron.smtp_submission_guards
        WHERE guard_key=p_key FOR UPDATE;
    observed_at:=clock_timestamp();
    IF NOT FOUND OR (expiry IS NOT NULL AND expiry<=observed_at) THEN
        old_fields:='{}'::jsonb; expiry:=NULL;
    END IF;
    hit:=old_fields->>'hits';
    IF hit IS NULL THEN
        next_hit:=1;
    ELSE
        -- Redis canonical signed64 integer, not JS parseInt or an SQL cast of
        -- arbitrary counter bytes. Invalid/overflow state fails closed.
        IF octet_length(hit)>20 OR hit !~ '^(0|[1-9][0-9]*|-[1-9][0-9]*)$' THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid Submission guard hits';
        END IF;
        BEGIN
            next_hit:=hit::bigint+1;
        EXCEPTION WHEN numeric_value_out_of_range THEN
            RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid Submission guard hits';
        END;
    END IF;
    INSERT INTO mailtron.smtp_submission_guards(guard_key,fields,expires_at)
        VALUES(p_key,old_fields||jsonb_build_object('hits',next_hit::text),expiry)
        ON CONFLICT(guard_key) DO UPDATE SET fields=EXCLUDED.fields,expires_at=EXCLUDED.expires_at;
    PERFORM mailtron.smtp_submission_limits_budget(cfg);
END $$;

-- Bookkeeping only: Rust has already made the limit decision using the live
-- AUTH origin and this profile. No caller boolean is an SMTP/auth receipt.
-- p_kind is subject_kind; p_block selects the precise Source side effect.
CREATE FUNCTION mailtron.smtp_submission_limit_effect(p_version bigint,p_selector text,
    p_target text,p_kind text,p_block boolean,p_reverse text,p_comment text,
    p_notify_admin boolean,p_notify_domain boolean,p_notify_box boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cfg mailtron.smtp_submission_limits_profile; key text; old_fields jsonb;
    expiry timestamptz; marker bytea; observed_at timestamptz;
BEGIN
    cfg:=mailtron.smtp_submission_limits_entry(p_version);
    IF p_selector IS NULL OR octet_length(p_selector) NOT BETWEEN 1 AND 1024
        OR p_target IS NULL OR octet_length(p_target) NOT BETWEEN 1 AND 1024
        OR p_kind IS NULL OR p_kind NOT IN ('box','domain') OR p_block IS NULL
        OR (p_reverse IS NOT NULL AND octet_length(p_reverse)>1024)
        OR p_comment IS NULL OR octet_length(p_comment)>8192
        OR p_notify_admin IS NULL OR p_notify_domain IS NULL OR p_notify_box IS NULL
        OR (p_kind='domain' AND p_notify_box) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid Submission limits effect';
    END IF;
    IF p_block THEN
        key:='guard|'||p_target;
        SELECT fields,expires_at INTO old_fields,expiry FROM mailtron.smtp_submission_guards
            WHERE guard_key=key FOR UPDATE;
        observed_at:=clock_timestamp();
        IF NOT FOUND OR (expiry IS NOT NULL AND expiry<=observed_at) THEN
            old_fields:='{}'::jsonb; expiry:=NULL;
        END IF;
        -- Unknown PTR stays missing, never a fabricated hostname. Discard an
        -- older reverse field instead of attributing it to this observation.
        old_fields:=(old_fields-'reverse')||jsonb_build_object('hits','0','comment',p_comment,
            'block','true','automatic','true');
        IF p_reverse IS NOT NULL THEN
            old_fields:=old_fields||jsonb_build_object('reverse',p_reverse);
        END IF;
        INSERT INTO mailtron.smtp_submission_guards(guard_key,fields,expires_at)
            VALUES(key,old_fields,expiry)
            ON CONFLICT(guard_key) DO UPDATE SET fields=EXCLUDED.fields,expires_at=EXCLUDED.expires_at;
        -- The actual Source block path has no working awaited existing-block
        -- suppression. Preserve one durable hit event per invoked block effect.
    ELSE
        key:='notice|'||p_target;
        SELECT raw_value,expires_at INTO marker,expiry FROM mailtron.smtp_submission_notices
            WHERE notice_key=key FOR UPDATE;
        observed_at:=clock_timestamp();
        IF FOUND AND (expiry IS NULL OR expiry>observed_at) AND octet_length(marker)>0 THEN
            RETURN false;
        END IF;
        INSERT INTO mailtron.smtp_submission_notices(notice_key,raw_value,expires_at)
            VALUES(key,convert_to(p_kind,'UTF8'),observed_at+interval '24 hours')
            ON CONFLICT(notice_key) DO UPDATE SET raw_value=EXCLUDED.raw_value,expires_at=EXCLUDED.expires_at;
    END IF;
    INSERT INTO mailtron.smtp_submission_limit_events(policy_version,kind,selector,target,
        subject_kind,reverse,comment,notify_admin,notify_domain_admin,notify_box,created_at)
        VALUES(cfg.policy_version,CASE WHEN p_block THEN 'limit-hit' ELSE 'limit-notice' END,
            p_selector,p_target,p_kind,p_reverse,p_comment,p_notify_admin,p_notify_domain,p_notify_box,
            observed_at);
    PERFORM mailtron.smtp_submission_limits_budget(cfg);
    RETURN true;
END $$;

REVOKE ALL ON FUNCTION mailtron.smtp_submission_limits_profile_version(),
    mailtron.smtp_submission_limits_rules_changed(),mailtron.smtp_submission_guard_fields_valid(jsonb),
    mailtron.smtp_submission_limits_entry(bigint),
    mailtron.smtp_submission_limits_budget(mailtron.smtp_submission_limits_profile),
    mailtron.smtp_submission_guard_hit(text,bigint),
    mailtron.smtp_submission_limit_effect(bigint,text,text,text,boolean,text,text,boolean,boolean,boolean)
    FROM PUBLIC,mailtron_app,mailtron_dovecot;
GRANT EXECUTE ON FUNCTION mailtron.smtp_submission_guard_hit(text,bigint),
    mailtron.smtp_submission_limit_effect(bigint,text,text,text,boolean,text,text,boolean,boolean,boolean)
    TO mailtron_app;
-- No counter charging, unbounded cleanup, event delivery or ledger privileges.
