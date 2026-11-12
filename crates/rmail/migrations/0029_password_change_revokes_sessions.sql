-- A new mailbox password ends imported WebAuthn session passwords too, so a
-- reset after a compromise cannot be bypassed with an unexpired session
-- password (the credential views accept those until they expire).
CREATE FUNCTION rmail.identity_users_password_revokes_sessions() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE rmail.identity_webauthn
        SET session_password = NULL, session_password_expires_legacy = NULL
        WHERE generation_id = NEW.generation_id AND box_address = NEW.address
            AND session_password IS NOT NULL;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION rmail.identity_users_password_revokes_sessions() FROM PUBLIC;

CREATE TRIGGER identity_users_password_revokes_sessions
    AFTER UPDATE OF password ON rmail.identity_users
    FOR EACH ROW WHEN (NEW.password IS DISTINCT FROM OLD.password)
    EXECUTE FUNCTION rmail.identity_users_password_revokes_sessions();
