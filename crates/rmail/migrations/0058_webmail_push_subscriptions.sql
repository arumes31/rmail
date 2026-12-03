-- Webmail Web Push: one row per browser that turned on "new mail"
-- notifications. Pushes carry no payload (VAPID only, the key of
-- rmail.jmap_vapid_key), so the browser's p256dh/auth keys are not needed.
-- `last_push` throttles to one push per device and minute across instances;
-- a 404/410 from the push service deletes the row.
CREATE TABLE rmail.webmail_push_subscriptions (
    address text NOT NULL CHECK (octet_length(address) BETWEEN 3 AND 320),
    endpoint text NOT NULL CHECK (octet_length(endpoint) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_push timestamptz,
    last_ok timestamptz,
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    PRIMARY KEY (address, endpoint)
);
REVOKE ALL ON rmail.webmail_push_subscriptions FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.webmail_push_subscriptions TO rmail_app;
