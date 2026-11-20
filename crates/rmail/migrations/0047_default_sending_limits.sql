-- Default outbound sending limits, so one phished mailbox cannot send
-- unlimited mail on a fresh install: every mailbox may send to 500
-- recipients a day, every domain to 2000; past that, mail is refused for the
-- rest of the day and the admin is notified. No lasting block: there is no
-- admin screen to lift one (set `block` to true per row for that; lift with
--   DELETE FROM rmail.smtp_submission_guards WHERE guard_key='guard|user@example.com';).
-- Only installs without a limits profile get them; an existing profile and
-- its rules stay exactly as configured. Admins tune the
-- `*` rows or add per-mailbox / per-domain rows (exact identifier wins).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM rmail.smtp_submission_limits_profile) THEN
        INSERT INTO rmail.smtp_submission_limits_profile
            (singleton, enabled, profile, source_key, timezone, policy_version)
            VALUES (true, true, 'RmailSubmissionLimitsV1', 'rmail-default', 'UTC', 1);
        INSERT INTO rmail.smtp_submission_box_limits
            (identifier, day_limit, block, notify_admin, notify_domain_admin, notify_box)
            VALUES ('*', 500, false, true, false, false)
            ON CONFLICT (identifier) DO NOTHING;
        INSERT INTO rmail.smtp_submission_domain_limits
            (identifier, day_limit, block, notify_admin, notify_domain_admin)
            VALUES ('*', 2000, false, true, false)
            ON CONFLICT (identifier) DO NOTHING;
    END IF;
END $$;
