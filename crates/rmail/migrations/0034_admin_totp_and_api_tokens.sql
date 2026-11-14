-- Two-factor sign-in for admin accounts (TOTP secret, base32) and API tokens
-- for automation. Only SHA-256 hashes of tokens are stored.
ALTER TABLE rmail.admin_users ADD COLUMN totp_secret text COLLATE "C"
    CHECK (totp_secret IS NULL OR totp_secret ~ '^[A-Z2-7]{16,64}$');

CREATE FUNCTION rmail.admin_user_totp(p_username text)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE secret text;
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    SELECT a.totp_secret INTO secret FROM rmail.admin_users a WHERE a.username=p_username;
    RETURN secret;
END $$;

-- NULL turns two-factor sign-in off.
CREATE FUNCTION rmail.admin_user_set_totp(p_username text, p_secret text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    UPDATE rmail.admin_users SET totp_secret=p_secret, updated_at=clock_timestamp()
        WHERE username=p_username;
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_user_totp(text), rmail.admin_user_set_totp(text,text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_user_totp(text), rmail.admin_user_set_totp(text,text)
    TO rmail_app;

CREATE TABLE rmail.admin_api_tokens (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 100),
    token_hash text COLLATE "C" NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rmail.admin_api_tokens FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.admin_api_tokens TO rmail_app;
GRANT USAGE ON SEQUENCE rmail.admin_api_tokens_id_seq TO rmail_app;
