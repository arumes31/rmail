-- Profile identifiers follow the rmail rename (formerly LegacyRecipientV1 and
-- LegacySubmissionLimitsV1). Stored rows move together with their CHECKs; the
-- version triggers bump policy_version, so caches reload the renamed row.
ALTER TABLE rmail.smtp_recipient_policy
    DROP CONSTRAINT smtp_recipient_policy_profile_check;
UPDATE rmail.smtp_recipient_policy
    SET profile = 'RmailRecipientV1' WHERE profile = 'LegacyRecipientV1';
ALTER TABLE rmail.smtp_recipient_policy
    ADD CONSTRAINT smtp_recipient_policy_profile_check
    CHECK (profile = 'RmailRecipientV1');

ALTER TABLE rmail.smtp_submission_limits_profile
    DROP CONSTRAINT smtp_submission_limits_profile_profile_check;
UPDATE rmail.smtp_submission_limits_profile
    SET profile = 'RmailSubmissionLimitsV1' WHERE profile = 'LegacySubmissionLimitsV1';
ALTER TABLE rmail.smtp_submission_limits_profile
    ADD CONSTRAINT smtp_submission_limits_profile_profile_check
    CHECK (profile = 'RmailSubmissionLimitsV1');
