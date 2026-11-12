-- Mail flow (transport) rules: ordered by priority, all conditions of a rule
-- must match, actions apply in order. Conditions/actions are JSON validated
-- by the service before they are stored.
CREATE TABLE rmail.mail_rules (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 200),
    priority integer NOT NULL DEFAULT 100 CHECK (priority BETWEEN 0 AND 100000),
    enabled boolean NOT NULL DEFAULT true,
    applies_to text COLLATE "C" NOT NULL DEFAULT 'inbound'
        CHECK (applies_to IN ('inbound', 'outbound', 'all')),
    conditions jsonb NOT NULL CHECK (octet_length(conditions::text) <= 16384),
    actions jsonb NOT NULL CHECK (octet_length(actions::text) <= 16384),
    stop boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rmail.mail_rules FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.mail_rules TO rmail_app;
GRANT USAGE ON SEQUENCE rmail.mail_rules_id_seq TO rmail_app;
