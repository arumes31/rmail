-- JMAP PushSubscriptions (RFC 8620 7.2), shared by every web instance. The
-- push URL and Web Push keys are sealed with the secret box when one is
-- configured (they are bearer capabilities of the client's push service).
-- `pushed` is the last StateChange sent: an instance claims a delivery by
-- moving it, so two instances never push the same change twice.
CREATE TABLE rmail.jmap_push_subscriptions (
    id text PRIMARY KEY CHECK (id ~ '^P[0-9a-f]{24}$'),
    address text NOT NULL CHECK (octet_length(address) BETWEEN 3 AND 320),
    device_client_id text NOT NULL CHECK (octet_length(device_client_id) BETWEEN 1 AND 255),
    url text NOT NULL CHECK (octet_length(url) BETWEEN 1 AND 8192),
    keys text CHECK (octet_length(keys) <= 8192),
    verification_code text NOT NULL CHECK (verification_code ~ '^[0-9a-f]{32}$'),
    verified boolean NOT NULL DEFAULT false,
    types text[] CHECK (cardinality(types) <= 32),
    expires_at timestamptz NOT NULL,
    pushed text CHECK (octet_length(pushed) <= 65536)
);
CREATE INDEX jmap_push_subscriptions_address ON rmail.jmap_push_subscriptions (address);
CREATE INDEX jmap_push_subscriptions_expires ON rmail.jmap_push_subscriptions (expires_at);
REVOKE ALL ON rmail.jmap_push_subscriptions FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.jmap_push_subscriptions TO rmail_app;
