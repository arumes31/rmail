-- Effective sender policy must be explicitly imported/configured. There is no
-- initial row or default profile: absence is not permission to send mail.
CREATE SEQUENCE mailtron.smtp_sender_policy_version_seq AS bigint NO CYCLE;
REVOKE ALL ON SEQUENCE mailtron.smtp_sender_policy_version_seq
    FROM PUBLIC, mailtron_app, mailtron_dovecot;

CREATE TABLE mailtron.smtp_sender_policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    enabled boolean NOT NULL,
    alias_profile text COLLATE "C" NOT NULL
        CHECK (alias_profile IN ('LegacySqliteLikeV1', 'LiteralListV1')),
    address_profile text COLLATE "C" NOT NULL
        CHECK (address_profile = 'HarakaJavascriptV1'),
    source_key text COLLATE "C" NOT NULL
        CHECK (octet_length(source_key) BETWEEN 1 AND 256),
    policy_version bigint NOT NULL CHECK (policy_version > 0)
);

-- Keep policy tokens separate from AUTH invalidation. A fresh token covers
-- this row only; account/alias mutations and queue commit still need their
-- own common version/locking contract before any durable acceptance.
CREATE FUNCTION mailtron.smtp_sender_policy_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.policy_version := nextval('mailtron.smtp_sender_policy_version_seq'::regclass);
    ELSIF ROW(NEW.singleton, NEW.enabled, NEW.alias_profile,
              NEW.address_profile, NEW.source_key)
        IS DISTINCT FROM ROW(OLD.singleton, OLD.enabled, OLD.alias_profile,
                              OLD.address_profile, OLD.source_key) THEN
        NEW.policy_version := nextval('mailtron.smtp_sender_policy_version_seq'::regclass);
    ELSE
        -- No-op updates cannot reset tokens, even with caller-supplied NULL.
        NEW.policy_version := OLD.policy_version;
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON mailtron.smtp_sender_policy
    FROM PUBLIC, mailtron_app, mailtron_dovecot;
REVOKE ALL ON FUNCTION mailtron.smtp_sender_policy_version()
    FROM PUBLIC, mailtron_app, mailtron_dovecot;
CREATE TRIGGER smtp_sender_policy_version BEFORE INSERT OR UPDATE
    ON mailtron.smtp_sender_policy FOR EACH ROW
    EXECUTE FUNCTION mailtron.smtp_sender_policy_version();

CREATE VIEW mailtron.smtp_sender_policy_settings WITH (security_barrier = true) AS
    SELECT enabled, alias_profile, address_profile, source_key, policy_version
    FROM mailtron.smtp_sender_policy;

-- A direct alias candidate is selected by exact (generation_id, address).
-- Preserve raw redirect TEXT and the reference's lack of disabled/redirect-only/
-- domain filters. This projection alone does not establish send-as permission.
CREATE VIEW mailtron.identity_sender_aliases WITH (security_barrier = true) AS
    SELECT u.generation_id, u.address, u.redirect_to_legacy
    FROM mailtron.identity_users u
    JOIN mailtron.identity_generations g ON g.id = u.generation_id
    JOIN mailtron.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active';

REVOKE ALL ON mailtron.smtp_sender_policy_settings, mailtron.identity_sender_aliases
    FROM PUBLIC, mailtron_app, mailtron_dovecot;
GRANT SELECT ON mailtron.smtp_sender_policy_settings, mailtron.identity_sender_aliases
    TO mailtron_app;
