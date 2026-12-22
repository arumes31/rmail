-- Round 2 audit fixes:
-- 1. Match imported mixed-case mailboxes case-insensitively in
--    admin_mailbox_delete and admin_mailbox_upsert.
-- 2. Share passkey ceremonies across instances (rmail.passkey_challenges).
-- 3. Share admin impersonation codes and used quarantine digest release links
--    across instances.
-- 4. Share known (client, login) pairs across instances so distributed attacks
--    cannot lock legitimate users out on peer instances.

CREATE OR REPLACE FUNCTION rmail.admin_mailbox_delete(p_address text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE gen rmail.identity_generations; deleted_home text;
BEGIN
    PERFORM rmail.admin_require_app();
    gen:=rmail.admin_identity_generation();
    -- Unexpired WebAuthn session passwords join by address; a later mailbox
    -- with the same address must not inherit them.
    DELETE FROM rmail.identity_webauthn
        WHERE generation_id=gen.id AND lower(box_address)=lower(p_address);
    DELETE FROM rmail.identity_users
        WHERE ctid=(SELECT ctid FROM rmail.identity_users
            WHERE generation_id=gen.id AND lower(address)=lower(p_address)
            ORDER BY (address=p_address) DESC, source_row_ordinal LIMIT 1)
        RETURNING home INTO deleted_home;
    IF deleted_home IS NULL THEN
        RETURN NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM rmail.identity_users
            WHERE generation_id=gen.id AND home=deleted_home) THEN
        deleted_home:='';
    END IF;
    INSERT INTO rmail.mailbox_pending_cleanup(address,home)
        VALUES(lower(p_address),deleted_home) ON CONFLICT DO NOTHING;
    -- The records are keyed by the lower-case address: they stay while
    -- another mailbox (stored in another case, or with it as login) has it.
    IF NOT rmail.mailbox_has_address(gen.id,p_address) THEN
        PERFORM rmail.mailbox_forget(p_address);
        INSERT INTO rmail.mailbox_deleted(address) VALUES(lower(p_address))
            ON CONFLICT DO NOTHING;
    END IF;
    RETURN deleted_home;
END $$;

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
            WHERE generation_id=gen.id AND lower(address)=p_address AND redirect_only) THEN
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
        WHERE ctid=(SELECT ctid FROM rmail.identity_users
            WHERE generation_id=gen.id AND lower(address)=p_address
            ORDER BY (address=p_address) DESC, source_row_ordinal LIMIT 1);
    IF FOUND THEN
        RETURN false;
    END IF;
    IF reserved THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='reserved mailbox name';
    END IF;
    IF p_password_hash IS NULL AND NOT coalesce(p_redirect_only,false) THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='password required';
    END IF;
    -- Every native edit holds the activation row lock (admin_identity_generation),
    -- so a delete's reservation is either visible here or not made yet.
    IF EXISTS (SELECT 1 FROM rmail.mailbox_pending_cleanup WHERE address=p_address) THEN
        RAISE EXCEPTION USING ERRCODE='55006',
            MESSAGE='the address is reserved until the data of its deleted mailbox is removed';
    END IF;
    DELETE FROM rmail.mailbox_deleted WHERE address=p_address;
    -- Not while an imported mailbox signs in with this address.
    IF FOUND AND NOT rmail.mailbox_has_address(gen.id,p_address) THEN
        PERFORM rmail.mailbox_forget(p_address);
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

CREATE TABLE rmail.passkey_challenges (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('reg', 'admin', 'mail')),
    owner text COLLATE "C" NOT NULL CHECK (octet_length(owner) <= 320),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 65536),
    expires_at timestamptz NOT NULL
);
CREATE INDEX passkey_challenges_expires ON rmail.passkey_challenges (expires_at);
CREATE INDEX passkey_challenges_kind_owner ON rmail.passkey_challenges (kind, owner);
REVOKE ALL ON rmail.passkey_challenges FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.passkey_challenges TO rmail_app;

CREATE TABLE rmail.impersonation_codes (
    code_hash bytea PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    address text COLLATE "C" NOT NULL CHECK (octet_length(address) BETWEEN 3 AND 320),
    actor text COLLATE "C" NOT NULL CHECK (octet_length(actor) <= 320),
    expires_at timestamptz NOT NULL
);
CREATE INDEX impersonation_codes_expires ON rmail.impersonation_codes (expires_at);
REVOKE ALL ON rmail.impersonation_codes FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.impersonation_codes TO rmail_app;

CREATE TABLE rmail.quarantine_used_links (
    link_hash bytea PRIMARY KEY CHECK (octet_length(link_hash) = 32),
    expires_at timestamptz NOT NULL
);
CREATE INDEX quarantine_used_links_expires ON rmail.quarantine_used_links (expires_at);
REVOKE ALL ON rmail.quarantine_used_links FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.quarantine_used_links TO rmail_app;

CREATE TABLE rmail.login_known_clients (
    scope text COLLATE "C" NOT NULL CHECK (octet_length(scope) BETWEEN 1 AND 32),
    pair_hash bytea NOT NULL CHECK (octet_length(pair_hash) = 32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (scope, pair_hash)
);
CREATE INDEX login_known_clients_expires ON rmail.login_known_clients (expires_at);
REVOKE ALL ON rmail.login_known_clients FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.login_known_clients TO rmail_app;
