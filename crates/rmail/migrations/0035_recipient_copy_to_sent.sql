-- Submission reads the imported copyToSent flag (the legacy server: file a copy of
-- mail sent over SMTP into the sender's Sent folder). Appended column only.
CREATE OR REPLACE VIEW rmail.identity_recipient_users WITH (security_barrier = true) AS
    SELECT u.generation_id, u.address, u.username, u.domain_name, u.disabled,
        u.redirect_only, u.redirect_to_legacy, u.discard, u.internal_only,
        u.source_table_ordinal, u.source_row_ordinal, u.copy_to_sent
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active';
