-- IMAP per-message annotations (RFC 5257 ANNOTATE-EXPERIMENT-1), keyed by
-- the Maildir owner, the stored mailbox name, its UIDVALIDITY and the UID:
-- a recreated folder (new UIDVALIDITY) never sees old values. `viewer` is the
-- user a `.priv` value belongs to, '' for `.shared` ones. Every write takes a
-- fresh `changed` value, so sessions polling for AnnotationChange (RFC 5465)
-- see each change. Entry names are case-sensitive (RFC 5257 3.2).
CREATE SEQUENCE rmail.imap_annotation_change_seq AS bigint NO CYCLE;
REVOKE ALL ON SEQUENCE rmail.imap_annotation_change_seq
    FROM PUBLIC, rmail_app, rmail_dovecot;

CREATE TABLE rmail.imap_annotations (
    owner text COLLATE "C" NOT NULL CHECK (octet_length(owner) BETWEEN 3 AND 320),
    mailbox text COLLATE "C" NOT NULL CHECK (octet_length(mailbox) BETWEEN 1 AND 1024),
    uidvalidity bigint NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
    uid bigint NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
    entry text COLLATE "C" NOT NULL
        CHECK (octet_length(entry) BETWEEN 2 AND 256 AND left(entry, 1) = '/'),
    viewer text COLLATE "C" NOT NULL CHECK (octet_length(viewer) <= 320),
    value bytea NOT NULL CHECK (octet_length(value) <= 65536),
    changed bigint NOT NULL DEFAULT nextval('rmail.imap_annotation_change_seq'),
    PRIMARY KEY (owner, mailbox, uidvalidity, uid, entry, viewer)
);
REVOKE ALL ON rmail.imap_annotations FROM PUBLIC, rmail_app, rmail_dovecot;
GRANT SELECT, INSERT, UPDATE, DELETE ON rmail.imap_annotations TO rmail_app;
GRANT USAGE ON SEQUENCE rmail.imap_annotation_change_seq TO rmail_app;
