-- API tokens belong to the admin who created them and expire; deleting the
-- owner deletes its tokens, disabling it suspends them. Admins remember the
-- last accepted TOTP time step so a code cannot be replayed.
ALTER TABLE rmail.admin_api_tokens
    ADD COLUMN owner text COLLATE "C"
        REFERENCES rmail.admin_users(username) ON DELETE CASCADE ON UPDATE CASCADE,
    -- Existing (ownerless) tokens get the default 90-day lifetime from now.
    ADD COLUMN expires_at timestamptz NOT NULL
        DEFAULT clock_timestamp() + interval '90 days';
CREATE INDEX admin_api_tokens_owner ON rmail.admin_api_tokens(owner);

ALTER TABLE rmail.admin_users ADD COLUMN totp_last_step bigint
    CHECK (totp_last_step IS NULL OR totp_last_step >= 0);

-- Tokens the serving process may accept: unexpired, owner enabled (or a
-- legacy ownerless token). The app role cannot read admin_users itself.
CREATE FUNCTION rmail.admin_api_tokens_valid()
RETURNS TABLE(token_hash text, expires_unix bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    RETURN QUERY
        SELECT t.token_hash::text, floor(extract(epoch FROM t.expires_at))::bigint
        FROM rmail.admin_api_tokens t
        LEFT JOIN rmail.admin_users a ON a.username = t.owner
        WHERE t.expires_at > clock_timestamp()
          AND (t.owner IS NULL OR a.disabled IS FALSE);
END $$;

-- Record p_step as the last accepted TOTP step; false when it is not newer
-- (a replayed code). One statement, so concurrent logins cannot both pass.
CREATE FUNCTION rmail.admin_user_totp_accept(p_username text, p_step bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    UPDATE rmail.admin_users SET totp_last_step=p_step
        WHERE username=p_username AND p_step >= 0
          AND (totp_last_step IS NULL OR totp_last_step < p_step);
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_api_tokens_valid(),
    rmail.admin_user_totp_accept(text,bigint) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_api_tokens_valid(),
    rmail.admin_user_totp_accept(text,bigint) TO rmail_app;
