-- Mailbox administration extras: alias expiry, last activity, shared
-- mailboxes (delegated webmail access) and "sign out everywhere". Side tables
-- keyed by the lower-case address, so the identity tables and their imports
-- stay unchanged; a mailbox delete removes its rows (mailbox_admin.rs).

-- An alias (redirect_only) stops delivering once expires_at has passed: the
-- MX lookup rejects it like an unknown address and it grants no send-as.
CREATE TABLE rmail.alias_expiry (
    address text COLLATE "C" PRIMARY KEY
        CHECK (octet_length(address) BETWEEN 3 AND 320 AND address = lower(address)),
    expires_at timestamptz NOT NULL
);

-- Most recent sign-in or use (IMAP, POP3, Sieve, webmail, SMTP submission,
-- ActiveSync); written at most once a minute per mailbox by the service.
CREATE TABLE rmail.mailbox_last_seen (
    address text COLLATE "C" PRIMARY KEY
        CHECK (octet_length(address) BETWEEN 3 AND 320 AND address = lower(address)),
    at timestamptz NOT NULL,
    via text COLLATE "C" NOT NULL CHECK (via ~ '^[a-z0-9]{1,16}$')
);

-- Shared mailboxes: `member` may open `mailbox` read-only in the webmail
-- (no send-as). A mailbox with at least one grant is a shared mailbox.
CREATE TABLE rmail.mailbox_shares (
    mailbox text COLLATE "C" NOT NULL
        CHECK (octet_length(mailbox) BETWEEN 3 AND 320 AND mailbox = lower(mailbox)),
    member text COLLATE "C" NOT NULL
        CHECK (octet_length(member) BETWEEN 3 AND 320 AND member = lower(member)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (mailbox, member),
    CHECK (mailbox <> member)
);
CREATE INDEX mailbox_shares_member ON rmail.mailbox_shares (member);

REVOKE ALL ON rmail.alias_expiry, rmail.mailbox_last_seen, rmail.mailbox_shares
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON rmail.alias_expiry, rmail.mailbox_last_seen, rmail.mailbox_shares TO rmail_app;

-- Sign out everywhere: like a password change (migration 29), end the
-- mailbox's imported WebAuthn session passwords. Returns how many ended.
CREATE FUNCTION rmail.admin_mailbox_revoke_sessions(p_address text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint;
BEGIN
    PERFORM rmail.admin_require_app();
    UPDATE rmail.identity_webauthn w
        SET session_password = NULL, session_password_expires_legacy = NULL
        FROM rmail.identity_activation a
        WHERE a.singleton AND w.generation_id = a.generation_id
            AND lower(w.box_address) = lower(p_address)
            AND w.session_password IS NOT NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION rmail.admin_mailbox_revoke_sessions(text)
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT EXECUTE ON FUNCTION rmail.admin_mailbox_revoke_sessions(text) TO rmail_app;
