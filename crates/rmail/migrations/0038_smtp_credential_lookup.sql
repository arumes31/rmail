-- The app role could SELECT every password hash through the two SMTP views.
-- Replace that with per-address SECURITY DEFINER lookups: same rows and
-- columns as the views, only for one address at a time, only for rmail_app.
CREATE FUNCTION rmail.identity_smtp_credentials_for(p_address text)
RETURNS SETOF rmail.identity_smtp_credentials
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='smtp authentication service role required';
    END IF;
    RETURN QUERY
        SELECT c.* FROM rmail.identity_smtp_credentials c WHERE c.address=p_address;
END $$;

CREATE FUNCTION rmail.identity_smtp_candidates_for(p_address text)
RETURNS SETOF rmail.identity_smtp_candidates
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='smtp authentication service role required';
    END IF;
    RETURN QUERY
        SELECT c.* FROM rmail.identity_smtp_candidates c WHERE c.address=p_address;
END $$;

REVOKE ALL ON FUNCTION rmail.identity_smtp_credentials_for(text),
    rmail.identity_smtp_candidates_for(text)
    FROM PUBLIC, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.identity_smtp_credentials_for(text),
    rmail.identity_smtp_candidates_for(text)
    TO rmail_app;

REVOKE SELECT ON rmail.identity_smtp_credentials, rmail.identity_smtp_candidates
    FROM rmail_app;
