-- Credential-specific candidates for a future revocable SMTP identity proof.
-- Keep migration 5's deduplicated password API unchanged. This projection must
-- retain separate credential origins even when their password bytes coincide.
CREATE VIEW mailtron.identity_smtp_credentials WITH (security_barrier = true) AS
    SELECT u.address, u.password, u.disabled,
        u.generation_id, u.revision AS user_revision,
        a.revision AS activation_revision,
        'main'::text COLLATE "C" AS credential_kind,
        NULL::bigint AS credential_id,
        u.revision AS credential_revision,
        NULL::text COLLATE "C" AS expires_legacy
    FROM mailtron.identity_users u
    JOIN mailtron.identity_generations g ON g.id = u.generation_id
    JOIN mailtron.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
    UNION ALL
    SELECT u.address, w.session_password AS password, u.disabled,
        u.generation_id, u.revision AS user_revision,
        a.revision AS activation_revision,
        'session'::text COLLATE "C" AS credential_kind,
        w.id AS credential_id,
        w.revision AS credential_revision,
        w.session_password_expires_legacy AS expires_legacy
    FROM mailtron.identity_webauthn w
    JOIN mailtron.identity_users u
        ON u.generation_id = w.generation_id AND u.address = w.box_address
    JOIN mailtron.identity_generations g ON g.id = u.generation_id
    JOIN mailtron.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
        AND w.session_password_expires_legacy >
            to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') COLLATE "C";
-- Disabled/NULL, missing domains and NULL/empty hashes remain observable to
-- the password verifier; none of these rows grants permission to send mail.
-- Revisions are metadata, not automatic invalidation: all writers still need
-- a shared monotonic mutation/locking contract before grants can rely on them.
REVOKE ALL ON mailtron.identity_smtp_credentials
    FROM PUBLIC, mailtron_app, mailtron_dovecot;
GRANT SELECT ON mailtron.identity_smtp_credentials TO mailtron_app;
