-- Relay-scoped daily Submission limits. Extends the migration-13 box/domain
-- contract with a trusted operator rule table; no profile or rule is invented.
-- The app may read only the settings view and invoke the existing effect
-- function with subject_kind='relay'.

CREATE TABLE rmail.smtp_submission_relay_limits (
    identifier text COLLATE "C" PRIMARY KEY CHECK (octet_length(identifier) BETWEEN 1 AND 1024),
    day_limit bigint CHECK (day_limit BETWEEN -9007199254740991 AND 9007199254740991),
    block boolean NOT NULL,
    notify_admin boolean NOT NULL
);
CREATE TRIGGER smtp_submission_relay_limits_changed
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON rmail.smtp_submission_relay_limits FOR EACH STATEMENT
    EXECUTE FUNCTION rmail.smtp_submission_limits_rules_changed();
REVOKE ALL ON rmail.smtp_submission_relay_limits
    FROM PUBLIC,rmail_app,rmail_dovecot;

CREATE VIEW rmail.smtp_submission_relay_limits_settings
    WITH (security_barrier=true) AS
    SELECT identifier,day_limit,block,notify_admin
        FROM rmail.smtp_submission_relay_limits;
REVOKE ALL ON rmail.smtp_submission_relay_limits_settings
    FROM PUBLIC,rmail_app,rmail_dovecot;
GRANT SELECT ON rmail.smtp_submission_relay_limits_settings TO rmail_app;

ALTER TABLE rmail.smtp_submission_limit_events
    DROP CONSTRAINT smtp_submission_limit_events_subject_kind_check;
ALTER TABLE rmail.smtp_submission_limit_events
    ADD CONSTRAINT smtp_submission_limit_events_subject_kind_check
    CHECK (subject_kind IN ('box','domain','relay'));

CREATE OR REPLACE FUNCTION rmail.smtp_submission_limit_effect(p_version bigint,p_selector text,
    p_target text,p_kind text,p_block boolean,p_reverse text,p_comment text,
    p_notify_admin boolean,p_notify_domain boolean,p_notify_box boolean)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cfg rmail.smtp_submission_limits_profile; key text; old_fields jsonb;
    expiry timestamptz; marker bytea; observed_at timestamptz;
BEGIN
    cfg:=rmail.smtp_submission_limits_entry(p_version);
    IF p_selector IS NULL OR octet_length(p_selector) NOT BETWEEN 1 AND 1024
        OR p_target IS NULL OR octet_length(p_target) NOT BETWEEN 1 AND 1024
        OR p_kind IS NULL OR p_kind NOT IN ('box','domain','relay') OR p_block IS NULL
        OR (p_reverse IS NOT NULL AND octet_length(p_reverse)>1024)
        OR p_comment IS NULL OR octet_length(p_comment)>8192
        OR p_notify_admin IS NULL OR p_notify_domain IS NULL OR p_notify_box IS NULL
        OR (p_kind='domain' AND p_notify_box)
        OR (p_kind='relay' AND (p_notify_box OR p_notify_domain)) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid Submission limits effect';
    END IF;
    IF p_block THEN
        key:='guard|'||CASE WHEN p_kind='relay' THEN 'relay|' ELSE '' END||p_target;
        SELECT fields,expires_at INTO old_fields,expiry FROM rmail.smtp_submission_guards
            WHERE guard_key=key FOR UPDATE;
        observed_at:=clock_timestamp();
        IF NOT FOUND OR (expiry IS NOT NULL AND expiry<=observed_at) THEN
            old_fields:='{}'::jsonb; expiry:=NULL;
        END IF;
        old_fields:=(old_fields-'reverse')||jsonb_build_object('hits','0','comment',p_comment,
            'block','true','automatic','true');
        IF p_reverse IS NOT NULL THEN
            old_fields:=old_fields||jsonb_build_object('reverse',p_reverse);
        END IF;
        INSERT INTO rmail.smtp_submission_guards(guard_key,fields,expires_at)
            VALUES(key,old_fields,expiry)
            ON CONFLICT(guard_key) DO UPDATE SET fields=EXCLUDED.fields,expires_at=EXCLUDED.expires_at;
    ELSE
        key:='notice|'||CASE WHEN p_kind='relay' THEN 'relay|' ELSE '' END||p_target;
        SELECT raw_value,expires_at INTO marker,expiry FROM rmail.smtp_submission_notices
            WHERE notice_key=key FOR UPDATE;
        observed_at:=clock_timestamp();
        IF FOUND AND (expiry IS NULL OR expiry>observed_at) AND octet_length(marker)>0 THEN
            RETURN false;
        END IF;
        INSERT INTO rmail.smtp_submission_notices(notice_key,raw_value,expires_at)
            VALUES(key,convert_to(p_kind,'UTF8'),observed_at+interval '24 hours')
            ON CONFLICT(notice_key) DO UPDATE SET raw_value=EXCLUDED.raw_value,expires_at=EXCLUDED.expires_at;
    END IF;
    INSERT INTO rmail.smtp_submission_limit_events(policy_version,kind,selector,target,
        subject_kind,reverse,comment,notify_admin,notify_domain_admin,notify_box,created_at)
        VALUES(cfg.policy_version,CASE WHEN p_block THEN 'limit-hit' ELSE 'limit-notice' END,
            p_selector,p_target,p_kind,p_reverse,p_comment,p_notify_admin,p_notify_domain,p_notify_box,
            observed_at);
    PERFORM rmail.smtp_submission_limits_budget(cfg);
    RETURN true;
END $$;

REVOKE ALL ON FUNCTION rmail.smtp_submission_limit_effect(bigint,text,text,text,boolean,text,text,boolean,boolean,boolean)
    FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.smtp_submission_limit_effect(bigint,text,text,text,boolean,text,text,boolean,boolean,boolean)
    TO rmail_app;
