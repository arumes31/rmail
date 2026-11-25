-- Device setup links (one-time .mobileconfig downloads), shared by every web
-- instance and kept over restarts. Only the SHA-256 of the link token is
-- stored; the profile is sealed with a key derived from the token itself, so
-- a row (or a backup) cannot be read without the link.
CREATE TABLE rmail.device_setup_links (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 17 AND 262144),
    expires_at timestamptz NOT NULL
);
CREATE INDEX device_setup_links_expires ON rmail.device_setup_links (expires_at);
REVOKE ALL ON rmail.device_setup_links FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.device_setup_links TO rmail_app;
