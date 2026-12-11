-- Secrets stored before RMAIL_SECRET_KEY_FILE was set are plaintext. With a
-- key the service seals them at startup (secret_box.rs); these functions let
-- it find them and swap one stored value for its sealed form ('v1:...'),
-- never for anything else, and only while the stored value is unchanged.

-- Admin accounts whose two-factor secret is not sealed.
CREATE FUNCTION rmail.admin_totp_unsealed()
RETURNS TABLE(username text, secret text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY SELECT a.username::text, a.totp_secret::text FROM rmail.admin_users a
        WHERE a.totp_secret IS NOT NULL AND left(a.totp_secret,3)<>'v1:';
END $$;

-- updated_at stays: the account did not change.
CREATE FUNCTION rmail.admin_totp_reseal(p_username text, p_old text, p_sealed text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.admin_users SET totp_secret=p_sealed
        WHERE username=p_username AND totp_secret=p_old
          AND left(p_old,3)<>'v1:' AND left(p_sealed,3)='v1:';
    RETURN FOUND;
END $$;

-- The app role may add the VAPID key, never change it (migration 53); this
-- is the one exception.
CREATE FUNCTION rmail.jmap_vapid_reseal(p_old text, p_sealed text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.jmap_vapid_key SET private_key=p_sealed
        WHERE private_key=p_old AND left(p_old,3)<>'v1:' AND left(p_sealed,3)='v1:';
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_totp_unsealed(), rmail.admin_totp_reseal(text,text,text),
    rmail.jmap_vapid_reseal(text,text) FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_totp_unsealed(), rmail.admin_totp_reseal(text,text,text),
    rmail.jmap_vapid_reseal(text,text) TO rmail_app;
