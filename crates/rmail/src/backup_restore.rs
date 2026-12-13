//! Browse the mailboxes of a backup and put mailboxes, folders or single
//! messages back into their live folders (admin center, [`crate::backup_web`]).
//!
//! A message file of a backup is `<mailbox>/[<folder>/](cur|new)/<name>`,
//! where `<mailbox>` is a Maildir root (`.../Maildir`) and `<folder>` a
//! Maildir++ `.Name` directory. Only those files are ever restored, so folder
//! state (`dovecot-uidlist`, keywords, mod-sequences, the search index) is
//! never copied over the live one. Each message goes through a Maildir drop
//! under its own file name ([`Maildir::restore`]); a message whose unique name
//! (before `:2,`) or Message-ID is still in the live folder is skipped, so a
//! restore can be repeated safely. The live folder is the backed-up path
//! under the data directory: a mailbox whose home moved since the backup is
//! restored to its old place.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use crate::backup::{self, Entry, Manifest};
use crate::imap::Mailbox as _;
use crate::maildir::{Maildir, MaildirError, MaildirLimits, MaildirLocation};

/// Bytes of a message read for its headers.
const HEAD_BYTES: u64 = 64 * 1024;
/// Messages read for one filtered page at most.
const SCAN_BUDGET: usize = 2000;

/// One message file of a backup.
pub struct Message<'a> {
    pub mailbox: &'a str,
    /// `""` for INBOX, else the Maildir++ directory (`.Sent`).
    pub folder: &'a str,
    pub location: MaildirLocation,
    pub name: &'a str,
    pub entry: &'a Entry,
}

pub fn message(entry: &Entry) -> Option<Message<'_>> {
    if entry.directory {
        return None;
    }
    let (rest, name) = entry.path.rsplit_once('/')?;
    let (rest, sub) = rest.rsplit_once('/')?;
    let location = match sub {
        "new" => MaildirLocation::New,
        "cur" => MaildirLocation::Cur,
        _ => return None,
    };
    let (mailbox, folder) = if rest.ends_with("/Maildir") {
        (rest, "")
    } else {
        let (mailbox, folder) = rest.rsplit_once('/')?;
        // One safe path component: a dot folder, never "." or ".." (the
        // backup may hold names outside the IMAP naming policy).
        if !folder.starts_with('.')
            || folder.trim_start_matches('.').is_empty()
            || folder.contains(['/', '\\', '\0'])
            || !mailbox.ends_with("/Maildir")
        {
            return None;
        }
        (mailbox, folder)
    };
    if name.starts_with('.') {
        return None;
    }
    Some(Message {
        mailbox,
        folder,
        location,
        name,
        entry,
    })
}

/// `user@domain` for `<top>/<domain>/<user>/Maildir`, else the path.
pub fn label(mailbox: &str) -> String {
    match mailbox.split('/').collect::<Vec<_>>().as_slice() {
        [_, domain, user, "Maildir"] => format!("{user}@{domain}"),
        _ => mailbox.to_owned(),
    }
}

/// The IMAP name of a folder directory.
pub fn folder_name(folder: &str) -> String {
    if folder.is_empty() {
        return "INBOX".to_owned();
    }
    crate::maildir_mailbox::folder_name_from_dir(folder).unwrap_or_else(|| folder.to_owned())
}

/// Mailboxes of the backup with their message counts.
pub fn mailboxes(manifest: &Manifest) -> BTreeMap<&str, usize> {
    let mut found = BTreeMap::new();
    for message in manifest.entries.iter().filter_map(message) {
        *found.entry(message.mailbox).or_default() += 1;
    }
    found
}

/// Folders of `mailbox` with their message counts.
pub fn folders<'a>(manifest: &'a Manifest, mailbox: &str) -> BTreeMap<&'a str, usize> {
    let mut found = BTreeMap::new();
    for message in manifest.entries.iter().filter_map(message) {
        if message.mailbox == mailbox {
            *found.entry(message.folder).or_default() += 1;
        }
    }
    found
}

/// One line of a folder listing.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    /// The file name, which selects the message for a restore.
    pub name: String,
    pub bytes: u64,
    pub date: String,
    pub from: String,
    pub subject: String,
}

fn fields(head: &[u8]) -> Vec<(String, String)> {
    crate::mime::header_fields(crate::mime::split(head).0)
}

fn message_id(head: &[u8]) -> Option<String> {
    let fields = fields(head);
    let id = crate::mime::header(&fields, "message-id")?.trim();
    (!id.is_empty()).then(|| id.to_owned())
}

/// The messages of a folder, newest first (Maildir names start with the
/// delivery time), from `cursor`; with a `query`, only those whose From, To
/// or Subject contain it. Returns the page and the cursor of the next one.
pub fn page(
    manifest: &Manifest,
    mailbox: &str,
    folder: &str,
    query: &str,
    cursor: usize,
    limit: usize,
) -> (Vec<Summary>, Option<usize>) {
    let mut messages: Vec<Message<'_>> = manifest
        .entries
        .iter()
        .filter_map(message)
        .filter(|message| message.mailbox == mailbox && message.folder == folder)
        .collect();
    messages.sort_unstable_by(|a, b| b.name.cmp(a.name));
    let query = query.trim().to_lowercase();
    let mut found = Vec::new();
    let mut index = cursor;
    while index < messages.len() && found.len() < limit {
        if !query.is_empty() && index - cursor >= SCAN_BUDGET {
            break;
        }
        let message = &messages[index];
        index += 1;
        let head = backup::read_head(manifest, message.entry, HEAD_BYTES).unwrap_or_default();
        let fields = fields(&head);
        let value =
            |name| crate::mime::decode_words(crate::mime::header(&fields, name).unwrap_or(""));
        let (from, subject) = (value("from"), value("subject"));
        if !query.is_empty()
            && ![&from, &subject, &value("to")]
                .iter()
                .any(|text| text.to_lowercase().contains(&query))
        {
            continue;
        }
        found.push(Summary {
            name: message.name.to_owned(),
            bytes: message.entry.bytes,
            date: crate::mime::header(&fields, "date")
                .unwrap_or("")
                .to_owned(),
            from,
            subject,
        });
    }
    (found, (index < messages.len()).then_some(index))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Restored {
    pub restored: usize,
    /// Still in the live folder (same unique name or Message-ID).
    pub skipped: usize,
    pub failed: usize,
}

/// Put the messages of `mailbox` (only `folder`, only the file `names`)
/// back into their live folders under `data`.
pub fn restore(
    data: &Path,
    manifest: &Manifest,
    mailbox: &str,
    folder: Option<&str>,
    names: Option<&HashSet<String>>,
) -> Restored {
    let mut groups: BTreeMap<&str, Vec<Message<'_>>> = BTreeMap::new();
    for message in manifest.entries.iter().filter_map(message) {
        if message.mailbox == mailbox
            && folder.is_none_or(|folder| folder == message.folder)
            && names.is_none_or(|names| names.contains(message.name))
        {
            groups.entry(message.folder).or_default().push(message);
        }
    }
    let root = data.join(mailbox);
    let mut report = Restored::default();
    let mut bytes = 0u64;
    for (folder, messages) in groups {
        let Ok(maildir) = open_or_create(&root, folder) else {
            report.failed += messages.len();
            continue;
        };
        let limits = MaildirLimits {
            max_entries: crate::maildir::MAX_ENTRY_CEILING,
            ..MaildirLimits::default()
        };
        // Without the whole listing "still there" cannot be decided.
        let listing = match maildir.list(limits) {
            Ok(listing) if !listing.truncated => listing,
            _ => {
                report.failed += messages.len();
                continue;
            }
        };
        let mut uniques: HashSet<String> =
            listing.entries.iter().map(|e| e.unique.clone()).collect();
        let mut ids: Option<HashSet<String>> = None;
        for message in messages {
            let unique = message
                .name
                .rsplit_once(":2,")
                .map_or(message.name, |(unique, _)| unique);
            if uniques.contains(unique) {
                report.skipped += 1;
                continue;
            }
            let id = backup::read_head(manifest, message.entry, HEAD_BYTES)
                .ok()
                .and_then(|head| message_id(&head));
            if let Some(id) = &id {
                let live = ids.get_or_insert_with(|| {
                    listing
                        .entries
                        .iter()
                        .filter_map(|entry| {
                            let mut head = Vec::new();
                            std::io::Read::read_to_end(
                                &mut std::io::Read::take(
                                    std::fs::File::open(&entry.path).ok()?,
                                    HEAD_BYTES,
                                ),
                                &mut head,
                            )
                            .ok()?;
                            message_id(&head)
                        })
                        .collect()
                });
                if live.contains(id) {
                    report.skipped += 1;
                    continue;
                }
            }
            let result = maildir.restore(message.name, message.location, |tmp| {
                backup::copy_verified(manifest, message.entry, tmp)
                    .map_err(|_| MaildirError::Io)?;
                // Format 1 kept no mtime: the delivery time leads the name
                // (IMAP INTERNALDATE).
                if message.entry.mtime == 0
                    && let Some(seconds) = unique.split('.').next().and_then(|s| s.parse().ok())
                {
                    let _ = std::fs::OpenOptions::new()
                        .write(true)
                        .open(tmp)
                        .and_then(|file| {
                            file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
                        });
                }
                Ok(())
            });
            match result {
                Ok(_) => {
                    report.restored += 1;
                    bytes += message.entry.bytes;
                    uniques.insert(unique.to_owned());
                }
                Err(MaildirError::Conflict) => report.skipped += 1,
                Err(_) => report.failed += 1,
            }
        }
        maildir.sync();
    }
    let address = label(mailbox);
    // The mail root is `mail` or `domains` (RMAIL_MAIL_DIR).
    let top = mailbox.split('/').next().unwrap_or_default();
    if matches!(top, "mail" | "domains") && address.contains('@') && bytes > 0 {
        crate::maildir_sink::charge_store_quota(&data.join(top), &address, &root, bytes);
    }
    report
}

/// The live folder, created (and subscribed) the way IMAP CREATE does when
/// it is gone.
fn open_or_create(root: &Path, folder: &str) -> Result<Maildir, MaildirError> {
    if folder.is_empty() {
        return Maildir::create(root);
    }
    let directory = root.join(folder);
    if std::fs::symlink_metadata(&directory).is_err() {
        Maildir::create(root)?;
        if let Some(name) = crate::maildir_mailbox::folder_name_from_dir(folder)
            && let Ok(mut mailbox) = crate::maildir_mailbox::MaildirMailbox::open(
                root,
                crate::maildir_mailbox::MaildirMailboxLimits::default(),
            )
        {
            let _ = mailbox.create_mailbox(&name);
        }
    }
    // Past the subscription limit (or an odd name) the folder is still made,
    // just not subscribed.
    Maildir::create(directory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::BackupLimits;
    use std::fs;

    fn mail(id: &str, subject: &str) -> String {
        format!(
            "From: Ann <ann@example.test>\r\nSubject: {subject}\r\nMessage-ID: <{id}>\r\nDate: Mon, 1 Jun 2026 10:00:00 +0000\r\n\r\nbody\r\n"
        )
    }

    /// A data dir with alice's INBOX (2 messages) and Sent (1), backed up.
    fn setup() -> (tempfile::TempDir, std::path::PathBuf, Manifest) {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let maildir = data.join("mail/example.test/alice/Maildir");
        for sub in ["cur", "new", "tmp", ".Sent/cur", ".Sent/new", ".Sent/tmp"] {
            fs::create_dir_all(maildir.join(sub)).unwrap();
        }
        fs::write(maildir.join("new/1700000001.a.host"), mail("a@x", "First")).unwrap();
        fs::write(
            maildir.join("cur/1700000002.b.host:2,Sa"),
            mail("b@x", "Second"),
        )
        .unwrap();
        fs::write(
            maildir.join(".Sent/cur/1700000003.c.host:2,Sb"),
            mail("c@x", "Sent one"),
        )
        .unwrap();
        fs::write(maildir.join("dovecot-uidlist"), b"3 V1 N4\n").unwrap();
        fs::write(maildir.join(".Sent/dovecot-uidlist"), b"3 V1 N2\n").unwrap();
        let backup = root.path().join("rmail-1");
        backup::create(&data, &backup, &["mail"], BackupLimits::default()).unwrap();
        let manifest = Manifest::read(&backup, BackupLimits::default()).unwrap();
        (root, data, manifest)
    }

    #[test]
    fn message_rejects_folders_that_escape_the_maildir() {
        let (_root, _data, manifest) = setup();
        let mut entry = manifest
            .entries
            .iter()
            .find(|e| !e.directory)
            .unwrap()
            .clone();
        for path in [
            "mail/example.test/alice/Maildir/../cur/x",
            "mail/example.test/alice/Maildir/./cur/x",
            "mail/example.test/alice/Maildir/.../cur/x",
        ] {
            entry.path = path.to_owned();
            assert!(message(&entry).is_none(), "{path}");
        }
        entry.path = "mail/example.test/alice/Maildir/.Sent/cur/x".to_owned();
        assert!(message(&entry).is_some());
        // A safe name outside the IMAP policy (over 128 bytes) still restores.
        let long = format!(".{}", "a".repeat(129));
        entry.path = format!("mail/example.test/alice/Maildir/{long}/cur/x");
        assert_eq!(message(&entry).map(|m| m.folder), Some(long.as_str()));
    }

    #[test]
    fn mailboxes_folders_and_pages_come_from_the_message_files() {
        let (_root, _data, manifest) = setup();
        let mailbox = "mail/example.test/alice/Maildir";
        assert_eq!(
            mailboxes(&manifest).into_iter().collect::<Vec<_>>(),
            [(mailbox, 3)]
        );
        assert_eq!(label(mailbox), "alice@example.test");
        assert_eq!(
            folders(&manifest, mailbox).into_iter().collect::<Vec<_>>(),
            [("", 2), (".Sent", 1)]
        );
        assert_eq!(folder_name(".Sent"), "Sent");

        let (first, next) = page(&manifest, mailbox, "", "", 0, 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].subject, "Second", "newest first");
        assert_eq!(first[0].from, "Ann <ann@example.test>");
        assert_eq!(next, Some(1));
        let (second, next) = page(&manifest, mailbox, "", "", 1, 1);
        assert_eq!(second[0].name, "1700000001.a.host");
        assert_eq!(next, None);
        let (found, next) = page(&manifest, mailbox, "", "FIRST", 0, 10);
        assert_eq!(
            (found.len(), found[0].subject.as_str(), next),
            (1, "First", None)
        );
    }

    #[test]
    fn restore_skips_existing_messages_and_never_writes_folder_state() {
        let (_root, data, manifest) = setup();
        let mailbox = "mail/example.test/alice/Maildir";
        let maildir = data.join(mailbox);
        // Gone since the backup: one INBOX message (another arrived under a
        // new name but with the same Message-ID) and the whole Sent folder.
        fs::remove_file(maildir.join("new/1700000001.a.host")).unwrap();
        fs::remove_file(maildir.join("cur/1700000002.b.host:2,Sa")).unwrap();
        fs::write(
            maildir.join("cur/1800000000.z.host:2,S"),
            mail("b@x", "Second"),
        )
        .unwrap();
        fs::remove_dir_all(maildir.join(".Sent")).unwrap();
        fs::write(maildir.join("dovecot-uidlist"), b"live").unwrap();

        let report = restore(&data, &manifest, mailbox, None, None);
        assert_eq!(
            report,
            Restored {
                restored: 2,
                skipped: 1,
                failed: 0
            }
        );
        assert!(maildir.join("new/1700000001.a.host").is_file());
        // Keyword letters are dropped, standard flags kept.
        assert!(maildir.join(".Sent/cur/1700000003.c.host:2,S").is_file());
        assert_eq!(fs::read(maildir.join("dovecot-uidlist")).unwrap(), b"live");
        assert!(!maildir.join(".Sent/dovecot-uidlist").exists());
        assert!(
            fs::read_to_string(maildir.join("subscriptions"))
                .unwrap()
                .contains("Sent")
        );
        assert_eq!(fs::read_dir(maildir.join("tmp")).unwrap().count(), 0);

        // Again: everything is there now.
        let again = restore(&data, &manifest, mailbox, None, None);
        assert_eq!(
            again,
            Restored {
                restored: 0,
                skipped: 3,
                failed: 0
            }
        );

        // A single message, by file name, into its folder.
        fs::remove_file(maildir.join("new/1700000001.a.host")).unwrap();
        let names = HashSet::from(["1700000001.a.host".to_owned()]);
        let one = restore(&data, &manifest, mailbox, Some(""), Some(&names));
        assert_eq!(
            one,
            Restored {
                restored: 1,
                skipped: 0,
                failed: 0
            }
        );
        let flagged = fs::read_dir(maildir.join("cur")).unwrap().count();
        assert_eq!(flagged, 1, "only the live message is in cur/");
    }
}
