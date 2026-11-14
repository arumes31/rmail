-- Optional quarantine tier between Junk and reject (NULL = off): mail scored
-- at or above it is held for review instead of delivered.
ALTER TABLE rmail.antispam_settings
    ADD COLUMN quarantine_score double precision,
    ADD CHECK (quarantine_score IS NULL
        OR (quarantine_score >= junk_score AND quarantine_score <= reject_score));
GRANT UPDATE (quarantine_score) ON rmail.antispam_settings TO rmail_app;
