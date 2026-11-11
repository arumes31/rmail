-- Dedicated admin accounts, separate from mailbox identities. A username can
-- never contain '@', so it can never be confused with a mailbox address, and
-- mailbox (passdb) credentials never reach this table. The CLI manages rows as
-- the schema owner; the app role may only look up one username and record a
-- successful login through the functions below.
CREATE TABLE rmail.admin_users (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username text COLLATE "C" NOT NULL UNIQUE
        CHECK (username ~ '^[a-z0-9._-]{1,64}$' AND strpos(username,'@')=0),
    password_hash text COLLATE "C" NOT NULL
        CHECK (left(password_hash,3)='$6$' AND octet_length(password_hash)<=128),
    disabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_login_at timestamptz
);
REVOKE ALL ON rmail.admin_users FROM PUBLIC,rmail_app,rmail_dovecot;
REVOKE ALL ON SEQUENCE rmail.admin_users_id_seq FROM PUBLIC,rmail_app,rmail_dovecot;

CREATE FUNCTION rmail.admin_user_lookup(p_username text)
RETURNS TABLE(id bigint, password_hash text, disabled boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin login service role required';
    END IF;
    IF p_username IS NULL OR p_username COLLATE "C" !~ '^[a-z0-9._-]{1,64}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin username';
    END IF;
    RETURN QUERY
        SELECT a.id,a.password_hash::text,a.disabled
        FROM rmail.admin_users a
        WHERE a.username=p_username;
END $$;

CREATE FUNCTION rmail.admin_user_record_login(p_id bigint)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin login service role required';
    END IF;
    IF p_id IS NULL OR p_id<1 THEN
        RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid admin user';
    END IF;
    UPDATE rmail.admin_users a SET last_login_at=clock_timestamp() WHERE a.id=p_id;
END $$;

REVOKE ALL ON FUNCTION rmail.admin_user_lookup(text),
    rmail.admin_user_record_login(bigint)
    FROM PUBLIC,rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_user_lookup(text),
    rmail.admin_user_record_login(bigint)
    TO rmail_app;
