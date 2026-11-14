-- SMTP password proof uses the full account address and all distinct current
-- password candidates. Disabled state is returned for later authorization;
-- neither account nor domain flags grant or suppress this password proof.
CREATE VIEW rmail.identity_smtp_candidates WITH (security_barrier = true) AS
    SELECT u.address, u.password, u.disabled,
        u.generation_id, u.revision AS user_revision
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
    UNION
    SELECT u.address, w.session_password AS password, u.disabled,
        u.generation_id, u.revision AS user_revision
    FROM rmail.identity_webauthn w
    JOIN rmail.identity_users u
        ON u.generation_id = w.generation_id AND u.address = w.box_address
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
        AND w.session_password_expires_legacy >
            to_char(statement_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') COLLATE "C";
-- UNION reproduces per-address (password,disabled) deduplication: generation
-- and user revision are identical for every candidate of that active account.
-- NULL and empty hashes are preserved here; the verifier skips those values.
-- Expiry remains the admitted legacy UTC TEXT profile, with no timestamp cast.
REVOKE ALL ON rmail.identity_smtp_candidates
    FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT ON rmail.identity_smtp_candidates TO rmail_app;
