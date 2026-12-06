-- Security alerts (migration 50) also list what outlives a stolen admin
-- session or shows someone guessing with a known password: a new admin
-- account, a changed one (password, role, disabled), a new API token, a new
-- TLS certificate, and a sign-in or step-up whose password was right but
-- whose authenticator code was not. Same signature, so the grants stay.
CREATE OR REPLACE FUNCTION rmail.admin_security_alerts(p_since timestamptz, p_limit integer)
RETURNS TABLE(id bigint, at timestamptz, actor text, action text, target text,
    client_ip text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin audit service role required';
    END IF;
    RETURN QUERY
        SELECT a.id,a.at,a.actor::text,a.action::text,a.target::text,host(a.client_ip)
        FROM rmail.admin_audit a
        WHERE a.at >= p_since
          AND (a.action IN ('session.totp.disable','passkey.delete','security.mfa',
                            'security.allowlist','security.lockout','logins.unblock',
                            'admin.create','admin.update','token.create',
                            'tls.upload','session.login.failed')
               OR (a.action IN ('session.login','session.passkey')
                   AND a.client_ip IS NOT NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM rmail.admin_audit b
                       WHERE b.action IN ('session.login','session.passkey')
                         AND b.actor = a.actor AND b.client_ip = a.client_ip
                         AND b.id < a.id)))
        ORDER BY a.id DESC
        LIMIT least(greatest(coalesce(p_limit,100),1),500);
END $$;
