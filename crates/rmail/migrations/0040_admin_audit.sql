-- Admin audit log: who changed what, from where. Append-only for the app
-- role (no UPDATE/DELETE), written and read only through the functions below.
CREATE TABLE rmail.admin_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text COLLATE "C" NOT NULL CHECK (octet_length(actor) BETWEEN 1 AND 320),
    action text COLLATE "C" NOT NULL CHECK (action ~ '^[a-z0-9_.-]{1,64}$'),
    target text COLLATE "C" NOT NULL CHECK (octet_length(target) <= 512),
    client_ip inet,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(detail::text) <= 8192)
);
CREATE INDEX admin_audit_at ON rmail.admin_audit (at DESC);
REVOKE ALL ON rmail.admin_audit FROM PUBLIC, rmail_app, rmail_dovecot;

CREATE FUNCTION rmail.admin_audit_record(p_actor text, p_action text, p_target text,
    p_client_ip inet, p_detail jsonb)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin audit service role required';
    END IF;
    INSERT INTO rmail.admin_audit(actor,action,target,client_ip,detail)
        VALUES(p_actor,p_action,coalesce(p_target,''),p_client_ip,coalesce(p_detail,'{}'::jsonb));
END $$;

-- Newest first, at most 1000 rows, optionally since a point in time.
CREATE FUNCTION rmail.admin_audit_list(p_since timestamptz, p_limit integer)
RETURNS TABLE(id bigint, at timestamptz, actor text, action text, target text,
    client_ip text, detail jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin audit service role required';
    END IF;
    RETURN QUERY
        SELECT a.id,a.at,a.actor::text,a.action::text,a.target::text,
            host(a.client_ip),a.detail
        FROM rmail.admin_audit a
        WHERE p_since IS NULL OR a.at >= p_since
        ORDER BY a.at DESC, a.id DESC
        LIMIT least(greatest(coalesce(p_limit,200),1),1000);
END $$;

REVOKE ALL ON FUNCTION rmail.admin_audit_record(text,text,text,inet,jsonb),
    rmail.admin_audit_list(timestamptz,integer)
    FROM PUBLIC, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_audit_record(text,text,text,inet,jsonb),
    rmail.admin_audit_list(timestamptz,integer)
    TO rmail_app;
