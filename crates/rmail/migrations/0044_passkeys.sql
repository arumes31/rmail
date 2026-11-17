-- Passkey (WebAuthn) sign-in for admin accounts and mailboxes. The passkey
-- column holds the WebAuthn library's credential record (public key, counter,
-- flags; no secret). The app role reaches the tables only through the
-- SECURITY DEFINER functions below.
CREATE TABLE rmail.admin_passkeys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    admin_id bigint NOT NULL REFERENCES rmail.admin_users(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 100),
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    user_handle uuid NOT NULL,
    passkey jsonb NOT NULL CHECK (jsonb_typeof(passkey)='object' AND octet_length(passkey::text)<=16384),
    sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz
);
CREATE INDEX admin_passkeys_admin ON rmail.admin_passkeys(admin_id);

-- Mailbox passkeys belong to one mailbox row: deleting the mailbox deletes
-- them, so a later mailbox with the same address never inherits them.
CREATE TABLE rmail.mailbox_passkeys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    generation_id bigint NOT NULL,
    address text COLLATE "C" NOT NULL,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 100),
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    user_handle uuid NOT NULL,
    passkey jsonb NOT NULL CHECK (jsonb_typeof(passkey)='object' AND octet_length(passkey::text)<=16384),
    sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz,
    FOREIGN KEY (generation_id, address)
        REFERENCES rmail.identity_users(generation_id, address) ON DELETE CASCADE
);
CREATE INDEX mailbox_passkeys_owner ON rmail.mailbox_passkeys(generation_id, address);

REVOKE ALL ON rmail.admin_passkeys, rmail.mailbox_passkeys FROM PUBLIC, rmail_app, rmail_dovecot;
REVOKE ALL ON SEQUENCE rmail.admin_passkeys_id_seq, rmail.mailbox_passkeys_id_seq
    FROM PUBLIC, rmail_app, rmail_dovecot;

-- At most this many passkeys per account or mailbox.
CREATE FUNCTION rmail.passkey_limit() RETURNS integer
LANGUAGE sql IMMUTABLE AS $$ SELECT 20 $$;

---------------------------------------------------------------- admin

CREATE FUNCTION rmail.admin_passkey_list(p_username text)
RETURNS TABLE(id bigint, name text, credential_id bytea, created_at timestamptz,
    last_used_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT p.id, p.name, p.credential_id, p.created_at, p.last_used_at
        FROM rmail.admin_passkeys p JOIN rmail.admin_users a ON a.id=p.admin_id
        WHERE a.username=p_username ORDER BY p.id;
END $$;

-- False when the account is missing, at its limit, or the credential exists.
CREATE FUNCTION rmail.admin_passkey_add(p_username text, p_name text, p_credential_id bytea,
    p_user_handle uuid, p_passkey jsonb)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE owner_id bigint;
BEGIN
    PERFORM rmail.admin_require_app();
    SELECT a.id INTO owner_id FROM rmail.admin_users a WHERE a.username=p_username FOR UPDATE;
    IF owner_id IS NULL OR (SELECT count(*) FROM rmail.admin_passkeys p
            WHERE p.admin_id=owner_id) >= rmail.passkey_limit() THEN
        RETURN false;
    END IF;
    INSERT INTO rmail.admin_passkeys(admin_id,name,credential_id,user_handle,passkey)
        VALUES(owner_id,p_name,p_credential_id,p_user_handle,p_passkey)
        ON CONFLICT (credential_id) DO NOTHING;
    RETURN FOUND;
END $$;

CREATE FUNCTION rmail.admin_passkey_find(p_credential_id bytea)
RETURNS TABLE(owner text, user_handle uuid, passkey jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT a.username::text, p.user_handle, p.passkey
        FROM rmail.admin_passkeys p JOIN rmail.admin_users a ON a.id=p.admin_id
        WHERE p.credential_id=p_credential_id;
END $$;

-- Record a verified sign-in. A nonzero counter must grow: false refuses a
-- cloned authenticator or a concurrent use of the same counter value.
CREATE FUNCTION rmail.admin_passkey_used(p_credential_id bytea, p_passkey jsonb,
    p_sign_count bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.admin_passkeys p SET passkey=p_passkey, sign_count=p_sign_count,
            last_used_at=clock_timestamp()
        WHERE p.credential_id=p_credential_id
          AND (p_sign_count=0 AND p.sign_count=0 OR p_sign_count>p.sign_count);
    RETURN FOUND;
END $$;

CREATE FUNCTION rmail.admin_passkey_rename(p_username text, p_id bigint, p_name text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.admin_passkeys p SET name=p_name FROM rmail.admin_users a
        WHERE a.id=p.admin_id AND a.username=p_username AND p.id=p_id;
    RETURN FOUND;
END $$;

CREATE FUNCTION rmail.admin_passkey_delete(p_username text, p_id bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    DELETE FROM rmail.admin_passkeys p USING rmail.admin_users a
        WHERE a.id=p.admin_id AND a.username=p_username AND p.id=p_id;
    RETURN FOUND;
END $$;

---------------------------------------------------------------- mailbox

-- The mailbox row of the active identity generation (address case-insensitive).
CREATE FUNCTION rmail.mailbox_passkey_owner(p_address text)
RETURNS TABLE(generation_id bigint, address text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT u.generation_id, u.address::text
    FROM rmail.identity_activation act
    JOIN rmail.identity_generations g ON g.id=act.generation_id AND g.status='active'
    JOIN rmail.identity_users u ON u.generation_id=g.id
    WHERE act.singleton AND lower(u.address)=lower(p_address)
    ORDER BY u.address LIMIT 1
$$;

CREATE FUNCTION rmail.mailbox_passkey_list(p_address text)
RETURNS TABLE(id bigint, name text, credential_id bytea, created_at timestamptz,
    last_used_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT p.id, p.name, p.credential_id, p.created_at, p.last_used_at
        FROM rmail.mailbox_passkey_owner(p_address) o
        JOIN rmail.mailbox_passkeys p ON p.generation_id=o.generation_id AND p.address=o.address
        ORDER BY p.id;
END $$;

CREATE FUNCTION rmail.mailbox_passkey_add(p_address text, p_name text, p_credential_id bytea,
    p_user_handle uuid, p_passkey jsonb)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE o record;
BEGIN
    PERFORM rmail.admin_require_app();
    SELECT * INTO o FROM rmail.mailbox_passkey_owner(p_address);
    IF o.address IS NULL THEN
        RETURN false;
    END IF;
    -- Serialize concurrent additions for one mailbox before counting.
    PERFORM pg_advisory_xact_lock(hashtextextended('rmail.mailbox_passkeys:'||o.address, o.generation_id));
    IF (SELECT count(*) FROM rmail.mailbox_passkeys p
            WHERE p.generation_id=o.generation_id AND p.address=o.address) >= rmail.passkey_limit() THEN
        RETURN false;
    END IF;
    INSERT INTO rmail.mailbox_passkeys(generation_id,address,name,credential_id,user_handle,passkey)
        VALUES(o.generation_id,o.address,p_name,p_credential_id,p_user_handle,p_passkey)
        ON CONFLICT (credential_id) DO NOTHING;
    RETURN FOUND;
END $$;

-- Only passkeys of the active generation sign in; the caller still checks
-- that the mailbox is enabled.
CREATE FUNCTION rmail.mailbox_passkey_find(p_credential_id bytea)
RETURNS TABLE(owner text, user_handle uuid, passkey jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    RETURN QUERY
        SELECT p.address::text, p.user_handle, p.passkey
        FROM rmail.mailbox_passkeys p
        JOIN rmail.identity_activation act ON act.singleton AND act.generation_id=p.generation_id
        JOIN rmail.identity_generations g ON g.id=p.generation_id AND g.status='active'
        WHERE p.credential_id=p_credential_id;
END $$;

CREATE FUNCTION rmail.mailbox_passkey_used(p_credential_id bytea, p_passkey jsonb,
    p_sign_count bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.mailbox_passkeys p SET passkey=p_passkey, sign_count=p_sign_count,
            last_used_at=clock_timestamp()
        WHERE p.credential_id=p_credential_id
          AND (p_sign_count=0 AND p.sign_count=0 OR p_sign_count>p.sign_count);
    RETURN FOUND;
END $$;

CREATE FUNCTION rmail.mailbox_passkey_rename(p_address text, p_id bigint, p_name text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.mailbox_passkeys p SET name=p_name
        FROM rmail.mailbox_passkey_owner(p_address) o
        WHERE p.generation_id=o.generation_id AND p.address=o.address AND p.id=p_id;
    RETURN FOUND;
END $$;

CREATE FUNCTION rmail.mailbox_passkey_delete(p_address text, p_id bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM rmail.admin_require_app();
    DELETE FROM rmail.mailbox_passkeys p USING rmail.mailbox_passkey_owner(p_address) o
        WHERE p.generation_id=o.generation_id AND p.address=o.address AND p.id=p_id;
    RETURN FOUND;
END $$;

-- A new password ends the account's passkeys: a reset after a compromise
-- must not leave a passkey an attacker added with a stolen session.
CREATE FUNCTION rmail.admin_password_drops_passkeys() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    DELETE FROM rmail.admin_passkeys WHERE admin_id=NEW.id;
    RETURN NULL;
END $$;
CREATE TRIGGER admin_password_drops_passkeys
    AFTER UPDATE OF password_hash ON rmail.admin_users
    FOR EACH ROW WHEN (NEW.password_hash IS DISTINCT FROM OLD.password_hash)
    EXECUTE FUNCTION rmail.admin_password_drops_passkeys();

CREATE FUNCTION rmail.mailbox_password_drops_passkeys() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    DELETE FROM rmail.mailbox_passkeys
        WHERE generation_id=NEW.generation_id AND address=NEW.address;
    RETURN NULL;
END $$;
CREATE TRIGGER mailbox_password_drops_passkeys
    AFTER UPDATE OF password ON rmail.identity_users
    FOR EACH ROW WHEN (NEW.password IS DISTINCT FROM OLD.password)
    EXECUTE FUNCTION rmail.mailbox_password_drops_passkeys();

REVOKE ALL ON FUNCTION rmail.admin_password_drops_passkeys(),
    rmail.mailbox_password_drops_passkeys() FROM PUBLIC, rmail_app, rmail_dovecot;

REVOKE ALL ON FUNCTION rmail.passkey_limit(), rmail.mailbox_passkey_owner(text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
REVOKE ALL ON FUNCTION
    rmail.admin_passkey_list(text), rmail.admin_passkey_add(text,text,bytea,uuid,jsonb),
    rmail.admin_passkey_find(bytea), rmail.admin_passkey_used(bytea,jsonb,bigint),
    rmail.admin_passkey_rename(text,bigint,text), rmail.admin_passkey_delete(text,bigint),
    rmail.mailbox_passkey_list(text), rmail.mailbox_passkey_add(text,text,bytea,uuid,jsonb),
    rmail.mailbox_passkey_find(bytea), rmail.mailbox_passkey_used(bytea,jsonb,bigint),
    rmail.mailbox_passkey_rename(text,bigint,text), rmail.mailbox_passkey_delete(text,bigint)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION
    rmail.admin_passkey_list(text), rmail.admin_passkey_add(text,text,bytea,uuid,jsonb),
    rmail.admin_passkey_find(bytea), rmail.admin_passkey_used(bytea,jsonb,bigint),
    rmail.admin_passkey_rename(text,bigint,text), rmail.admin_passkey_delete(text,bigint),
    rmail.mailbox_passkey_list(text), rmail.mailbox_passkey_add(text,text,bytea,uuid,jsonb),
    rmail.mailbox_passkey_find(bytea), rmail.mailbox_passkey_used(bytea,jsonb,bigint),
    rmail.mailbox_passkey_rename(text,bigint,text), rmail.mailbox_passkey_delete(text,bigint)
    TO rmail_app;
