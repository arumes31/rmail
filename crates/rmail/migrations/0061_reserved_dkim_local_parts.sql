-- No mailbox with storage may be named like a DKIM key file. The shipped
-- layout keeps a domain's key files beside its mailboxes
-- (/data/domains/<domain>/private, selector, public and the .next staging
-- names, see dkim_admin.rs), so a mailbox home of that name would collide
-- with them. Refused: creating such an address, and turning an existing
-- redirect-only one into a mailbox. An existing mailbox stays updatable.
-- Body copied from 0039; only the `reserved` checks are new.
CREATE OR REPLACE FUNCTION rmail.admin_mailbox_upsert(p_address text, p_name text,
    p_password_hash text, p_disabled boolean, p_redirect_to text,
    p_redirect_only boolean, p_domain_admin boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations; n bigint; local text; dom text; reserved boolean;
BEGIN
    PERFORM rmail.admin_require_app();
    local:=split_part(p_address,'@',1);
    dom:=split_part(p_address,'@',2);
    reserved:=local IN ('private','selector','public','private.next','selector.next');
    IF p_address IS NULL OR octet_length(p_address)>320
        OR p_address COLLATE "C" !~ '^[a-z0-9_%+-][a-z0-9._%+-]{0,63}@[^@]+$'
        OR position('..' in local)>0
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
    IF reserved AND p_redirect_only IS FALSE AND EXISTS (SELECT 1 FROM rmail.identity_users
            WHERE generation_id=gen.id AND address=p_address AND redirect_only) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='reserved mailbox name';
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
    IF reserved THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='reserved mailbox name';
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
-- CREATE OR REPLACE keeps the 0023 grants (EXECUTE to rmail_app only).
