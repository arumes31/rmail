-- Deleting a mailbox must not archive a home another mailbox still uses:
-- return '' then (the service archives nothing for an empty home).
CREATE OR REPLACE FUNCTION rmail.admin_mailbox_delete(p_address text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations; deleted_home text;
BEGIN
    PERFORM rmail.admin_require_app();
    gen:=rmail.admin_identity_generation();
    -- Unexpired WebAuthn session passwords join by address; a later mailbox
    -- with the same address must not inherit them.
    DELETE FROM rmail.identity_webauthn WHERE generation_id=gen.id AND box_address=p_address;
    DELETE FROM rmail.identity_users WHERE generation_id=gen.id AND address=p_address
        RETURNING home INTO deleted_home;
    IF deleted_home IS NOT NULL AND EXISTS (SELECT 1 FROM rmail.identity_users
            WHERE generation_id=gen.id AND home=deleted_home) THEN
        RETURN '';
    END IF;
    RETURN deleted_home;
END $$;
