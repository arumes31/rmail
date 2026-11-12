-- Admin-set spam score tiers (tag / Junk folder / reject) applied to the
-- rspamd score on the MX path. One row; the app role reads and updates it
-- through the admin API, the CHECK keeps the tiers ordered and finite.
CREATE TABLE rmail.antispam_settings (
    singleton boolean PRIMARY KEY CHECK (singleton),
    tag_score double precision NOT NULL,
    junk_score double precision NOT NULL,
    reject_score double precision NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (tag_score >= -100 AND reject_score <= 1000
        AND tag_score <= junk_score AND junk_score <= reject_score)
);
INSERT INTO rmail.antispam_settings (singleton, tag_score, junk_score, reject_score)
    VALUES (true, 4, 6, 15);
REVOKE ALL ON rmail.antispam_settings FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, UPDATE (tag_score, junk_score, reject_score, updated_at)
    ON rmail.antispam_settings TO rmail_app;
