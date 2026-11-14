-- Send-as permission: only an enabled forward-only alias (redirect_only) may be
-- used as sender by the mailboxes it redirects to. A normal mailbox that also
-- forwards (or a disabled alias) grants no send-as right. Same columns, so
-- CREATE OR REPLACE keeps the security barrier and the 0009 grants.
CREATE OR REPLACE VIEW rmail.identity_sender_aliases WITH (security_barrier = true) AS
    SELECT u.generation_id, u.address, u.redirect_to_legacy
    FROM rmail.identity_users u
    JOIN rmail.identity_generations g ON g.id = u.generation_id
    JOIN rmail.identity_activation a ON a.generation_id = g.id AND a.singleton
    WHERE g.status = 'active'
        AND u.redirect_only IS TRUE
        AND u.disabled IS NOT TRUE;

REVOKE ALL ON rmail.identity_sender_aliases FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT ON rmail.identity_sender_aliases TO rmail_app;
