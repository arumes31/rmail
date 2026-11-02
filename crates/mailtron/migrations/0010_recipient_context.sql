-- Recipient metadata and mutation tokens are observations, not MAIL/RCPT,
-- relay, DATA or queue authority. No effective recipient policy is invented.
CREATE SEQUENCE mailtron.smtp_recipient_policy_version_seq AS bigint NO CYCLE;
CREATE SEQUENCE mailtron.smtp_recipient_routing_version_seq AS bigint NO CYCLE;
REVOKE ALL ON SEQUENCE mailtron.smtp_recipient_policy_version_seq,
    mailtron.smtp_recipient_routing_version_seq
    FROM PUBLIC, mailtron_app, mailtron_dovecot;

CREATE TABLE mailtron.smtp_recipient_policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    enabled boolean NOT NULL,
    profile text COLLATE "C" NOT NULL CHECK (profile = 'LegacyRecipientV1'),
    source_key text COLLATE "C" NOT NULL
        CHECK (octet_length(source_key) BETWEEN 1 AND 256),
    authenticated_relay boolean NOT NULL,
    policy_version bigint NOT NULL CHECK (policy_version > 0)
);

CREATE TABLE mailtron.smtp_recipient_routing (
    singleton boolean PRIMARY KEY CHECK (singleton),
    routing_version bigint NOT NULL CHECK (routing_version > 0)
);

CREATE FUNCTION mailtron.smtp_recipient_policy_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.policy_version := nextval('mailtron.smtp_recipient_policy_version_seq'::regclass);
    ELSIF ROW(NEW.singleton, NEW.enabled, NEW.profile, NEW.source_key,
              NEW.authenticated_relay)
        IS DISTINCT FROM ROW(OLD.singleton, OLD.enabled, OLD.profile,
                              OLD.source_key, OLD.authenticated_relay) THEN
        NEW.policy_version := nextval('mailtron.smtp_recipient_policy_version_seq'::regclass);
    ELSE
        NEW.policy_version := OLD.policy_version;
    END IF;
    RETURN NEW;
END;
$$;

-- Every private epoch-row write gets a fresh incarnation, even a caller's
-- explicit assignment of an old token. Identity triggers write only when their
-- relevant values change. Privileged sequence reset/database restore remains an
-- operator boundary requiring invalidation of process-held observations.
CREATE FUNCTION mailtron.smtp_recipient_routing_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    NEW.routing_version := nextval('mailtron.smtp_recipient_routing_version_seq'::regclass);
    RETURN NEW;
END;
$$;

CREATE TRIGGER smtp_recipient_policy_version BEFORE INSERT OR UPDATE
    ON mailtron.smtp_recipient_policy FOR EACH ROW
    EXECUTE FUNCTION mailtron.smtp_recipient_policy_version();
CREATE TRIGGER smtp_recipient_routing_version BEFORE INSERT OR UPDATE
    ON mailtron.smtp_recipient_routing FOR EACH ROW
    EXECUTE FUNCTION mailtron.smtp_recipient_routing_version();
INSERT INTO mailtron.smtp_recipient_routing(singleton, routing_version) VALUES (true, 1);

CREATE FUNCTION mailtron.identity_recipient_domains_changed() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF ROW(NEW.generation_id, NEW.name, NEW.disabled, NEW.forward,
               NEW.forward_domain, NEW.force_route, NEW.force_route_host,
               NEW.domain_bin, NEW.domain_bin_address, NEW.outbound_ip,
               NEW.outbound_ehlo, NEW.source_table_ordinal, NEW.source_row_ordinal)
            IS NOT DISTINCT FROM ROW(OLD.generation_id, OLD.name, OLD.disabled,
               OLD.forward, OLD.forward_domain, OLD.force_route, OLD.force_route_host,
               OLD.domain_bin, OLD.domain_bin_address, OLD.outbound_ip,
               OLD.outbound_ehlo, OLD.source_table_ordinal, OLD.source_row_ordinal) THEN
            RETURN NULL;
        END IF;
    END IF;
    UPDATE mailtron.smtp_recipient_routing SET routing_version = routing_version WHERE singleton;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recipient routing state is missing' USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION mailtron.identity_recipient_users_changed() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF ROW(NEW.generation_id, NEW.address, NEW.username, NEW.domain_name,
               NEW.disabled, NEW.redirect_only, NEW.redirect_to_legacy,
               NEW.discard, NEW.internal_only, NEW.source_table_ordinal,
               NEW.source_row_ordinal)
            IS NOT DISTINCT FROM ROW(OLD.generation_id, OLD.address, OLD.username,
               OLD.domain_name, OLD.disabled, OLD.redirect_only, OLD.redirect_to_legacy,
               OLD.discard, OLD.internal_only, OLD.source_table_ordinal,
               OLD.source_row_ordinal) THEN
            RETURN NULL;
        END IF;
    END IF;
    UPDATE mailtron.smtp_recipient_routing SET routing_version = routing_version WHERE singleton;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recipient routing state is missing' USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END;
$$;

-- Statement triggers also invalidate observations when an empty table is
-- truncated. Domain/user DELETE triggers cover individual reincarnations.
CREATE FUNCTION mailtron.smtp_recipient_routing_truncated() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE mailtron.smtp_recipient_routing SET routing_version = routing_version WHERE singleton;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recipient routing state is missing' USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER identity_recipient_domains_changed AFTER INSERT OR UPDATE OR DELETE
    ON mailtron.identity_domains FOR EACH ROW
    EXECUTE FUNCTION mailtron.identity_recipient_domains_changed();
CREATE TRIGGER identity_recipient_users_changed AFTER INSERT OR UPDATE OR DELETE
    ON mailtron.identity_users FOR EACH ROW
    EXECUTE FUNCTION mailtron.identity_recipient_users_changed();
CREATE TRIGGER identity_recipient_domains_truncated AFTER TRUNCATE
    ON mailtron.identity_domains FOR EACH STATEMENT
    EXECUTE FUNCTION mailtron.smtp_recipient_routing_truncated();
CREATE TRIGGER identity_recipient_users_truncated AFTER TRUNCATE
    ON mailtron.identity_users FOR EACH STATEMENT
    EXECUTE FUNCTION mailtron.smtp_recipient_routing_truncated();

REVOKE ALL ON mailtron.smtp_recipient_policy, mailtron.smtp_recipient_routing
    FROM PUBLIC, mailtron_app, mailtron_dovecot;
REVOKE ALL ON FUNCTION mailtron.smtp_recipient_policy_version(),
    mailtron.smtp_recipient_routing_version(), mailtron.identity_recipient_domains_changed(),
    mailtron.identity_recipient_users_changed(), mailtron.smtp_recipient_routing_truncated()
    FROM PUBLIC, mailtron_app, mailtron_dovecot;

CREATE VIEW mailtron.smtp_recipient_policy_settings WITH (security_barrier = true) AS
    SELECT enabled, profile, source_key, authenticated_relay, policy_version
    FROM mailtron.smtp_recipient_policy;
CREATE VIEW mailtron.smtp_recipient_routing_state WITH (security_barrier = true) AS
    SELECT routing_version FROM mailtron.smtp_recipient_routing;

-- Keep raw nullable flags and text: direct/recursive lookup policy must not
-- confuse a disabled row with an absent row. Consumers bound text before
-- transmission and must bind these observations to a concrete fresh grant.
CREATE VIEW mailtron.identity_recipient_domains WITH (security_barrier = true) AS
    SELECT d.generation_id, d.name, d.disabled, d.forward, d.forward_domain,
        d.force_route, d.force_route_host, d.domain_bin, d.domain_bin_address,
        d.outbound_ip, d.outbound_ehlo, d.source_table_ordinal, d.source_row_ordinal
    FROM mailtron.identity_domains d
    JOIN mailtron.identity_generations g ON g.id = d.generation_id
    JOIN mailtron.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active';
CREATE VIEW mailtron.identity_recipient_users WITH (security_barrier = true) AS
    SELECT u.generation_id, u.address, u.username, u.domain_name, u.disabled,
        u.redirect_only, u.redirect_to_legacy, u.discard, u.internal_only,
        u.source_table_ordinal, u.source_row_ordinal
    FROM mailtron.identity_users u
    JOIN mailtron.identity_generations g ON g.id = u.generation_id
    JOIN mailtron.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active';

REVOKE ALL ON mailtron.smtp_recipient_policy_settings,
    mailtron.smtp_recipient_routing_state, mailtron.identity_recipient_domains,
    mailtron.identity_recipient_users FROM PUBLIC, mailtron_app, mailtron_dovecot;
GRANT SELECT ON mailtron.smtp_recipient_policy_settings,
    mailtron.smtp_recipient_routing_state, mailtron.identity_recipient_domains,
    mailtron.identity_recipient_users TO mailtron_app;
