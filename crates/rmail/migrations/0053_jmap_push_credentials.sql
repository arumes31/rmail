-- JMAP push, continued:
-- * Each subscription is bound to the credential that created it
--   (`credential`: SmtpAuthGrant::binding, i.e. row ids and auth versions,
--   never a secret). Subscriptions from 0052 were bound to the address only;
--   they are dropped (clients recreate them; they lived at most 7 days).
-- * A failed push pauses its subscription in `paused_until`, so every web
--   instance honours the pause.
-- * Creates per address and hour are counted here, across instances.
-- * The VAPID (RFC 8292) P-256 key, PKCS#8, sealed with the secret box when
--   one is configured. The app role may add the one row, never change it.
DELETE FROM rmail.jmap_push_subscriptions;
ALTER TABLE rmail.jmap_push_subscriptions
    ADD COLUMN credential text NOT NULL CHECK (octet_length(credential) BETWEEN 1 AND 512),
    ADD COLUMN paused_until timestamptz;
CREATE INDEX jmap_push_subscriptions_credential
    ON rmail.jmap_push_subscriptions (credential);

CREATE TABLE rmail.jmap_push_creates (
    address text PRIMARY KEY CHECK (octet_length(address) BETWEEN 3 AND 320),
    window_start timestamptz NOT NULL,
    creates integer NOT NULL CHECK (creates > 0)
);
REVOKE ALL ON rmail.jmap_push_creates FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.jmap_push_creates TO rmail_app;

CREATE TABLE rmail.jmap_vapid_key (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    private_key text NOT NULL CHECK (octet_length(private_key) BETWEEN 1 AND 4096),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rmail.jmap_vapid_key FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT ON rmail.jmap_vapid_key TO rmail_app;
