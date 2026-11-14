-- Message trace / delivery reports: one row per message event (received,
-- sent, quarantined, rejected, delivered, deferred, bounced). Metadata only,
-- never message content; rows older than 30 days are removed by the service.
CREATE TABLE rmail.message_trace (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    direction text COLLATE "C" NOT NULL CHECK (direction IN ('inbound', 'outbound', 'delivery')),
    event text COLLATE "C" NOT NULL CHECK (octet_length(event) BETWEEN 1 AND 32),
    sender text COLLATE "C" NOT NULL CHECK (octet_length(sender) <= 320),
    recipients text[] COLLATE "C" NOT NULL CHECK (cardinality(recipients) <= 1000),
    subject text NOT NULL CHECK (octet_length(subject) <= 512),
    message_id text COLLATE "C" NOT NULL CHECK (octet_length(message_id) <= 512),
    detail text NOT NULL CHECK (octet_length(detail) <= 512)
);
CREATE INDEX message_trace_at ON rmail.message_trace (at DESC);
CREATE INDEX message_trace_sender ON rmail.message_trace (lower(sender), at DESC);
CREATE INDEX message_trace_recipients ON rmail.message_trace USING gin (recipients);
CREATE INDEX message_trace_message_id ON rmail.message_trace (message_id);
REVOKE ALL ON rmail.message_trace FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, DELETE ON rmail.message_trace TO rmail_app;
GRANT USAGE ON SEQUENCE rmail.message_trace_id_seq TO rmail_app;
