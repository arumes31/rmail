-- A minimal current account context for a separately validated SMTP grant.
-- Preserve exact C-collated identity and nullable policy fields. This view is
-- not a send-as relation, a policy-version contract or queue authorization.
CREATE VIEW rmail.identity_sender_accounts WITH (security_barrier = true) AS
    SELECT u.address, u.disabled, u.strict_from_disabled, u.domain_name,
        u.generation_id, u.revision AS user_revision,
        u.account_auth_version,
        g.auth_version AS generation_auth_version,
        a.auth_version AS activation_auth_version
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active';
-- Do not expose hashes, raw redirect lists, private tables or staged accounts.
-- A consumer must validate its exact credential source and all auth tokens in
-- the same fresh statement rather than reading this context after a recheck.
REVOKE ALL ON rmail.identity_sender_accounts
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT ON rmail.identity_sender_accounts TO rmail_app;
