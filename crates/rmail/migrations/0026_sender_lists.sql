-- Allow/block lists: admin-wide (owner '') and per mailbox (owner = address).
-- Patterns are an IP or CIDR (admin-wide only), a domain (matches it and its
-- subdomains) or an exact address; the service validates and lowercases.
CREATE TABLE rmail.sender_lists (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner text COLLATE "C" NOT NULL CHECK (octet_length(owner) <= 320),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('allow', 'block')),
    pattern text COLLATE "C" NOT NULL CHECK (octet_length(pattern) BETWEEN 1 AND 320),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (owner, kind, pattern)
);
REVOKE ALL ON rmail.sender_lists FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.sender_lists TO rmail_app;
GRANT USAGE ON SEQUENCE rmail.sender_lists_id_seq TO rmail_app;
