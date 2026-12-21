-- Audit fixes:
-- 1. Track device setup link owners so one mailbox cannot exhaust MAX_PENDING.
-- 2. Clear totp_last_step when two-factor sign-in is turned off.
-- 3. Key webmail push subscriptions by SHA-256 of the plaintext endpoint so
--    endpoints can be sealed with RMAIL_SECRET_KEY_FILE without breaking PKs.
-- 4. Index imap_annotations by (owner, changed) for NOTIFY polling.

ALTER TABLE rmail.device_setup_links
    ADD COLUMN owner text COLLATE "C"
        CHECK (owner IS NULL OR octet_length(owner) BETWEEN 1 AND 320);
CREATE INDEX device_setup_links_owner
    ON rmail.device_setup_links (owner) WHERE owner IS NOT NULL;

CREATE OR REPLACE FUNCTION rmail.admin_user_set_totp(p_username text, p_secret text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'rmail_app' THEN
        RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admin service role required';
    END IF;
    UPDATE rmail.admin_users
       SET totp_secret = p_secret,
           totp_last_step = CASE WHEN p_secret IS NULL THEN NULL ELSE totp_last_step END,
           updated_at = clock_timestamp()
     WHERE username = p_username;
    RETURN FOUND;
END $$;

ALTER TABLE rmail.webmail_push_subscriptions
    ADD COLUMN endpoint_hash text COLLATE "C";
UPDATE rmail.webmail_push_subscriptions
   SET endpoint_hash = encode(sha256(convert_to(endpoint, 'UTF8')), 'hex')
 WHERE endpoint_hash IS NULL;
ALTER TABLE rmail.webmail_push_subscriptions
    ALTER COLUMN endpoint_hash SET NOT NULL,
    ADD CONSTRAINT webmail_push_subscriptions_endpoint_hash_check
        CHECK (endpoint_hash ~ '^[0-9a-f]{64}$');
DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname
      FROM pg_constraint
     WHERE conrelid = 'rmail.webmail_push_subscriptions'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%endpoint%'
       AND pg_get_constraintdef(oid) NOT LIKE '%endpoint_hash%';
    IF cname IS NOT NULL THEN
        EXECUTE format('ALTER TABLE rmail.webmail_push_subscriptions DROP CONSTRAINT %I', cname);
    END IF;
END $$;
ALTER TABLE rmail.webmail_push_subscriptions
    ADD CONSTRAINT webmail_push_subscriptions_endpoint_check
        CHECK (octet_length(endpoint) BETWEEN 1 AND 4096),
    DROP CONSTRAINT webmail_push_subscriptions_pkey,
    ADD PRIMARY KEY (address, endpoint_hash);

CREATE INDEX imap_annotations_owner_changed
    ON rmail.imap_annotations (owner, changed);
