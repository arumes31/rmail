-- A deleted mailbox leaves nothing for the next mailbox of that address.
--
-- 1. rmail.mailbox_forget removes every record keyed by a mailbox address:
--    the side tables of migrations 49, 50 and 59 (so far deleted by the
--    service) and those a delete left behind: webmail preferences (saved
--    replies, signature, PGP key, trusted senders, folder policies), Web Push
--    and JMAP push subscriptions, the mailbox's own allow/block lists and
--    IMAP annotations. A mailbox delete calls it, and so does the creation of
--    a mailbox whose address had one before (rmail.mailbox_deleted): whatever
--    a late session wrote for the old mailbox is gone before the new one
--    exists. Records stored for an address that never had a mailbox (an
--    import, an allow list made ahead) stay.
-- 2. A delete reserves the address in rmail.mailbox_pending_cleanup until the
--    service has moved the stored mail and removed the DAV, Sieve and
--    quarantine data (mailbox_admin.rs); no mailbox or alias is created with
--    a reserved address.
-- 3. Records whose mailbox is already gone are removed now.

CREATE TABLE rmail.mailbox_pending_cleanup (
    address text COLLATE "C" NOT NULL
        CHECK (octet_length(address) BETWEEN 3 AND 320 AND address = lower(address)),
    -- The deleted row's home; '' when another mailbox still uses it.
    home text COLLATE "C" NOT NULL,
    deleted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- The instance doing the cleanup holds it until then (a lease, so no
    -- transaction stays open across the file work).
    claimed_until timestamptz,
    PRIMARY KEY (address, home)
);
REVOKE ALL ON rmail.mailbox_pending_cleanup FROM PUBLIC, rmail_app, rmail_dovecot;
-- The service lists the pending cleanups, claims and ends one; only a delete
-- adds one.
GRANT SELECT, DELETE, UPDATE (claimed_until) ON rmail.mailbox_pending_cleanup TO rmail_app;

-- Addresses whose mailbox was deleted and that have none since.
CREATE TABLE rmail.mailbox_deleted (
    address text COLLATE "C" PRIMARY KEY CHECK (address = lower(address)),
    deleted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rmail.mailbox_deleted FROM PUBLIC, rmail_app, rmail_dovecot;

CREATE FUNCTION rmail.mailbox_forget(p_address text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE addr text := lower(p_address);
BEGIN
    DELETE FROM rmail.alias_expiry WHERE address=addr;
    DELETE FROM rmail.mailbox_shares WHERE mailbox=addr OR member=addr;
    DELETE FROM rmail.mailbox_last_seen WHERE address=addr;
    DELETE FROM rmail.mailbox_app_passwords WHERE address=addr;
    DELETE FROM rmail.mailbox_resources WHERE address=addr;
    DELETE FROM rmail.server_settings WHERE key='user-prefs:'||addr;
    DELETE FROM rmail.webmail_push_subscriptions WHERE lower(address)=addr;
    DELETE FROM rmail.jmap_push_subscriptions WHERE lower(address)=addr;
    DELETE FROM rmail.jmap_push_creates WHERE lower(address)=addr;
    DELETE FROM rmail.sender_lists WHERE owner<>'' AND lower(owner)=addr;
    DELETE FROM rmail.imap_annotations WHERE lower(owner)=addr OR lower(viewer)=addr;
END $$;
REVOKE ALL ON FUNCTION rmail.mailbox_forget(text) FROM PUBLIC, rmail_app, rmail_dovecot;

-- Whether a mailbox of the generation has the address, in any case, as its
-- stored address or as its login (username@domain): an imported row may
-- differ in the two, and its records are kept under either.
CREATE FUNCTION rmail.mailbox_has_address(p_generation bigint, p_address text)
RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM rmail.identity_users u
        WHERE u.generation_id=p_generation
            AND lower(p_address) IN (lower(u.address),
                lower(concat_ws('@',u.username,u.domain_name))));
$$;
REVOKE ALL ON FUNCTION rmail.mailbox_has_address(bigint,text)
    FROM PUBLIC, rmail_app, rmail_dovecot;

-- Body copied from 0030; new: the forget and the reservation.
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

-- Body copied from 0061; new: an address a mailbox has in another case or
-- that is reserved is refused, and a new mailbox starts without records of
-- an earlier one.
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
    -- A mailbox stored in another case (an import) has this address and its
    -- records: no second one, and nothing of it is forgotten below.
    IF EXISTS (SELECT 1 FROM rmail.identity_users
            WHERE generation_id=gen.id AND lower(address)=p_address) THEN
        RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='already exists';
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
-- CREATE OR REPLACE keeps the 0023 grants (EXECUTE to rmail_app only).

-- Records of mailboxes that no longer exist. Without an active generation
-- (nothing imported or created yet) nothing is judged an orphan.
DO $$
DECLARE gen bigint;
BEGIN
    SELECT g.id INTO gen FROM rmail.identity_activation a
        JOIN rmail.identity_generations g ON g.id=a.generation_id
        WHERE a.singleton AND g.status='active';
    IF gen IS NULL THEN
        RETURN;
    END IF;
    DELETE FROM rmail.server_settings s WHERE s.key LIKE 'user-prefs:%'
        AND NOT rmail.mailbox_has_address(gen,substr(s.key,12));
    DELETE FROM rmail.webmail_push_subscriptions s
        WHERE NOT rmail.mailbox_has_address(gen,s.address);
    DELETE FROM rmail.jmap_push_subscriptions s
        WHERE NOT rmail.mailbox_has_address(gen,s.address);
    DELETE FROM rmail.jmap_push_creates s
        WHERE NOT rmail.mailbox_has_address(gen,s.address);
    DELETE FROM rmail.sender_lists s WHERE s.owner<>''
        AND NOT rmail.mailbox_has_address(gen,s.owner);
    DELETE FROM rmail.imap_annotations s
        WHERE NOT rmail.mailbox_has_address(gen,s.owner)
           OR (s.viewer<>'' AND NOT rmail.mailbox_has_address(gen,s.viewer));
END $$;
