-- Catch-all per domain (Legacy's "domain bin"): unknown recipients of the
-- domain go to one address. MX routing already reads domain_bin/_address.
DROP FUNCTION rmail.admin_domain_list();
CREATE FUNCTION rmail.admin_domain_list()
RETURNS TABLE(name text, disabled boolean, mailboxes bigint, catch_all text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT d.name::text, coalesce(d.disabled,false),
            (SELECT count(*) FROM rmail.identity_users u
                WHERE u.generation_id=d.generation_id AND u.domain_name=d.name),
            CASE WHEN coalesce(d.domain_bin,false) THEN d.domain_bin_address::text END
        FROM rmail.identity_activation a
        JOIN rmail.identity_domains d ON d.generation_id=a.generation_id
        WHERE a.singleton
        ORDER BY d.name;
END $$;

-- '' or NULL turns the catch-all off.
CREATE FUNCTION rmail.admin_domain_catch_all(p_name text, p_address text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations;
BEGIN
    PERFORM rmail.admin_require_app();
    IF p_address IS NOT NULL AND p_address <> '' AND (octet_length(p_address)>320
            OR p_address COLLATE "C" !~ '^[^@[:space:][:cntrl:]]{1,64}@[^@[:space:][:cntrl:]]+$') THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid catch-all address';
    END IF;
    gen:=rmail.admin_identity_generation();
    UPDATE rmail.identity_domains
        SET domain_bin = coalesce(p_address,'') <> '',
            domain_bin_address = nullif(lower(p_address),'')
        WHERE generation_id=gen.id AND name=p_name;
    RETURN FOUND;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_domain_list(), rmail.admin_domain_catch_all(text,text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_domain_list(), rmail.admin_domain_catch_all(text,text)
    TO rmail_app;
