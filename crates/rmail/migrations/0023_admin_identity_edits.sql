-- Native admin edits of domains and mailboxes in the ACTIVE identity
-- generation. The app role cannot touch identity tables directly; it may only
-- call these narrow functions. New rows get synthetic import rows under
-- reserved table ordinals so the existing foreign keys, auth-version and
-- routing triggers keep working. Without any import yet, the first edit
-- creates and activates a native generation.

CREATE FUNCTION rmail.admin_identity_generation()
RETURNS rmail.identity_generations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations; imp bigint;
BEGIN
    -- Serialize every native edit on the activation row.
    PERFORM 1 FROM rmail.identity_activation WHERE singleton FOR UPDATE;
    SELECT g.* INTO gen FROM rmail.identity_activation a
        JOIN rmail.identity_generations g ON g.id=a.generation_id
        WHERE a.singleton AND g.status='active';
    IF FOUND THEN
        RETURN gen;
    END IF;
    INSERT INTO rmail.identity_imports(source_key,codec_version,descriptor,fingerprint,table_count,row_count)
        VALUES('rmail-native-'||to_char(clock_timestamp(),'YYYYMMDDHH24MISSUS'),1,
            '\x00'::bytea,decode(repeat('00',32),'hex'),0,0)
        RETURNING id INTO imp;
    INSERT INTO rmail.identity_generations(import_id,mapping,projection_version,domain_count,user_count,status)
        VALUES(imp,'\x00'::bytea,1,0,0,'active') RETURNING * INTO gen;
    UPDATE rmail.identity_activation SET generation_id=gen.id WHERE singleton;
    RETURN gen;
END $$;

-- Reserved ordinals: 1000000 native domains, 1000001 native mailboxes.
CREATE FUNCTION rmail.admin_identity_row(p_import bigint, p_table bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint;
BEGIN
    SELECT coalesce(max(ordinal)+1,0) INTO n FROM rmail.identity_import_rows
        WHERE import_id=p_import AND table_ordinal=p_table;
    INSERT INTO rmail.identity_import_rows(import_id,table_ordinal,ordinal,payload)
        VALUES(p_import,p_table,n,'\x00'::bytea);
    RETURN n;
END $$;

CREATE FUNCTION rmail.admin_require_app()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user<>'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
END $$;

CREATE FUNCTION rmail.admin_valid_domain(p_name text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT p_name IS NOT NULL AND octet_length(p_name) BETWEEN 3 AND 253
        AND p_name COLLATE "C" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
$$;

CREATE FUNCTION rmail.admin_domain_list()
RETURNS TABLE(name text, disabled boolean, mailboxes bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT d.name::text, coalesce(d.disabled,false),
            (SELECT count(*) FROM rmail.identity_users u
                WHERE u.generation_id=d.generation_id AND u.domain_name=d.name)
        FROM rmail.identity_activation a
        JOIN rmail.identity_domains d ON d.generation_id=a.generation_id
        WHERE a.singleton
        ORDER BY d.name;
END $$;

CREATE FUNCTION rmail.admin_domain_upsert(p_name text, p_disabled boolean)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations; n bigint;
BEGIN
    PERFORM rmail.admin_require_app();
    IF NOT rmail.admin_valid_domain(p_name) OR p_disabled IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid domain';
    END IF;
    gen:=rmail.admin_identity_generation();
    UPDATE rmail.identity_domains SET disabled=p_disabled
        WHERE generation_id=gen.id AND name=p_name;
    IF NOT FOUND THEN
        n:=rmail.admin_identity_row(gen.import_id,1000000);
        INSERT INTO rmail.identity_domains(generation_id,import_id,source_table_ordinal,
                source_row_ordinal,name,disabled,domain_bin,forward,force_route)
            VALUES(gen.id,gen.import_id,1000000,n,p_name,p_disabled,false,false,false);
    END IF;
END $$;

CREATE FUNCTION rmail.admin_domain_delete(p_name text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations;
BEGIN
    PERFORM rmail.admin_require_app();
    gen:=rmail.admin_identity_generation();
    IF EXISTS (SELECT 1 FROM rmail.identity_users
            WHERE generation_id=gen.id AND domain_name=p_name) THEN
        RAISE EXCEPTION USING ERRCODE='23503',MESSAGE='domain still has mailboxes';
    END IF;
    DELETE FROM rmail.identity_domains WHERE generation_id=gen.id AND name=p_name;
    RETURN FOUND;
END $$;

CREATE FUNCTION rmail.admin_mailbox_list(p_domain text)
RETURNS TABLE(address text, name text, disabled boolean, redirect_to text,
    redirect_only boolean, domain_admin boolean, super_admin boolean, has_password boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT u.address::text, u.name::text, coalesce(u.disabled,false),
            u.redirect_to_legacy::text, coalesce(u.redirect_only,false),
            coalesce(u.domain_admin,false), coalesce(u.super_admin,false),
            left(u.password,1)='$'
        FROM rmail.identity_activation a
        JOIN rmail.identity_users u ON u.generation_id=a.generation_id
        WHERE a.singleton AND (p_domain IS NULL OR u.domain_name=p_domain)
        ORDER BY u.address
        LIMIT 10000;
END $$;

-- Every NULL argument keeps the stored value (a partial update never wipes
-- other fields); '' clears name/redirect_to. The password is required on
-- create unless redirect-only. Hashes are produced by the service.
CREATE FUNCTION rmail.admin_mailbox_upsert(p_address text, p_name text,
    p_password_hash text, p_disabled boolean, p_redirect_to text,
    p_redirect_only boolean, p_domain_admin boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations; n bigint; local text; dom text;
BEGIN
    PERFORM rmail.admin_require_app();
    local:=split_part(p_address,'@',1);
    dom:=split_part(p_address,'@',2);
    IF p_address IS NULL OR octet_length(p_address)>320
        OR p_address COLLATE "C" !~ '^[a-z0-9._%+-]{1,64}@[^@]+$'
        OR NOT rmail.admin_valid_domain(dom)
        OR (p_name IS NOT NULL AND (octet_length(p_name)>256 OR p_name ~ '[[:cntrl:]]'))
        OR (p_password_hash IS NOT NULL AND (left(p_password_hash,3)<>'$6$'
            OR octet_length(p_password_hash)>256))
        OR (p_redirect_to IS NOT NULL AND (octet_length(p_redirect_to)>8192
            OR p_redirect_to ~ '[[:cntrl:]]')) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid mailbox';
    END IF;
    gen:=rmail.admin_identity_generation();
    IF NOT EXISTS (SELECT 1 FROM rmail.identity_domains
            WHERE generation_id=gen.id AND name=dom) THEN
        RAISE EXCEPTION USING ERRCODE='23503',MESSAGE='unknown domain';
    END IF;
    UPDATE rmail.identity_users SET
            name=CASE WHEN p_name IS NULL THEN name ELSE nullif(p_name,'') END,
            password=coalesce(p_password_hash,password),
            disabled=coalesce(p_disabled,disabled),
            redirect_to_legacy=CASE WHEN p_redirect_to IS NULL THEN redirect_to_legacy
                ELSE nullif(p_redirect_to,'') END,
            redirect_only=coalesce(p_redirect_only,redirect_only),
            domain_admin=coalesce(p_domain_admin,domain_admin)
        WHERE generation_id=gen.id AND address=p_address;
    IF FOUND THEN
        RETURN false;
    END IF;
    IF p_password_hash IS NULL AND NOT coalesce(p_redirect_only,false) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password required';
    END IF;
    n:=rmail.admin_identity_row(gen.import_id,1000001);
    INSERT INTO rmail.identity_users(generation_id,import_id,source_table_ordinal,
            source_row_ordinal,address,username,password,home,uid,domain_name,name,
            disabled,domain_admin,super_admin,strict_from_disabled,redirect_only,
            discard,internal_only,redirect_to_legacy)
        VALUES(gen.id,gen.import_id,1000001,n,p_address,local,
            coalesce(p_password_hash,'!'),'/data/domains/'||dom||'/'||local,10001,dom,
            nullif(p_name,''),coalesce(p_disabled,false),coalesce(p_domain_admin,false),
            false,false,coalesce(p_redirect_only,false),false,false,nullif(p_redirect_to,''));
    RETURN true;
END $$;

-- Returns the deleted mailbox's stored home (so the service can archive a
-- home-override Maildir), or NULL when no such mailbox exists.
CREATE FUNCTION rmail.admin_mailbox_delete(p_address text)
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
    RETURN deleted_home;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_identity_generation(),
    rmail.admin_identity_row(bigint,bigint), rmail.admin_require_app(),
    rmail.admin_valid_domain(text), rmail.admin_domain_list(),
    rmail.admin_domain_upsert(text,boolean), rmail.admin_domain_delete(text),
    rmail.admin_mailbox_list(text),
    rmail.admin_mailbox_upsert(text,text,text,boolean,text,boolean,boolean),
    rmail.admin_mailbox_delete(text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_domain_list(),
    rmail.admin_domain_upsert(text,boolean), rmail.admin_domain_delete(text),
    rmail.admin_mailbox_list(text),
    rmail.admin_mailbox_upsert(text,text,text,boolean,text,boolean,boolean),
    rmail.admin_mailbox_delete(text)
    TO rmail_app;
