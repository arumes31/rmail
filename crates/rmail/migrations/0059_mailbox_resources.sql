-- Resource mailboxes (rooms, equipment): a side table keyed by the
-- lower-case address, like migration 49's extras, so the identity tables
-- and their imports stay unchanged; a mailbox delete removes its row
-- (mailbox_admin.rs). Mail an authenticated user of the same domain submits
-- to a resource books it automatically (resources.rs).
CREATE TABLE rmail.mailbox_resources (
    address text COLLATE "C" PRIMARY KEY
        CHECK (octet_length(address) BETWEEN 3 AND 320 AND address = lower(address)),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('room', 'equipment')),
    capacity integer CHECK (capacity BETWEEN 1 AND 100000)
);

REVOKE ALL ON rmail.mailbox_resources FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.mailbox_resources TO rmail_app;
