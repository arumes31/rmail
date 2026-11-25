//! IMAP METADATA (RFC 5464) storage: annotations of one mailbox in
//! `rmail-metadata` inside its Maildir folder (so RENAME and DELETE carry
//! them along, like `dovecot-uidlist`), and server annotations in
//! `rmail-metadata-server` in the Maildir root. Writes go through the same
//! dotlock-and-rename as the uidlist.
//!
//! ```text
//! /private/comment<TAB><base64 value>
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use base64::Engine as _;

use crate::imap::MailboxError;

pub const MAILBOX_FILE: &str = "rmail-metadata";
pub const SERVER_FILE: &str = "rmail-metadata-server";
/// Largest value accepted (advertised as `METADATA` MAXSIZE).
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Entries per mailbox (or for the server).
pub const MAX_ENTRIES: usize = 128;
/// Longest entry name.
pub const MAX_ENTRY_BYTES: usize = 256;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// RFC 5464 3.2 entry name: `/private/...` or `/shared/...`, printable
/// ASCII, no `*`/`%`, no empty, trailing or double slash components.
pub fn valid_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("/private/")
        .or_else(|| lower.strip_prefix("/shared/"))
    else {
        return false;
    };
    name.len() <= MAX_ENTRY_BYTES
        && !rest.is_empty()
        && !rest.ends_with('/')
        && !rest.contains("//")
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'*' | b'%'))
}

pub fn read(directory: &Path, file: &str) -> Result<BTreeMap<String, Vec<u8>>, MailboxError> {
    let path = directory.join(file);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE_BYTES => {}
        Ok(_) => return Err(MailboxError::Unavailable),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err(MailboxError::Unavailable),
    }
    let text = fs::read_to_string(&path).map_err(|_| MailboxError::Unavailable)?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let Some((name, value)) = line.split_once('\t') else {
            continue;
        };
        if let Ok(value) = base64::engine::general_purpose::STANDARD.decode(value) {
            map.insert(name.to_ascii_lowercase(), value);
        }
    }
    Ok(map)
}

/// Apply `changes` (`None` removes the entry) under the lock. Fails with
/// `Limit` when the mailbox would hold more than [`MAX_ENTRIES`].
pub fn update(
    directory: &Path,
    file: &'static str,
    changes: &[(String, Option<Vec<u8>>)],
) -> Result<(), MailboxError> {
    let lock =
        crate::uidlist::Lock::acquire(directory, file).map_err(|_| MailboxError::Unavailable)?;
    let mut map = read(directory, file)?;
    for (name, value) in changes {
        let name = name.to_ascii_lowercase();
        match value {
            Some(value) => {
                map.insert(name, value.clone());
            }
            None => {
                map.remove(&name);
            }
        }
    }
    if map.len() > MAX_ENTRIES {
        return Err(MailboxError::Limit);
    }
    let mut text = String::new();
    for (name, value) in &map {
        text.push_str(name);
        text.push('\t');
        text.push_str(&base64::engine::general_purpose::STANDARD.encode(value));
        text.push('\n');
    }
    lock.commit(text.as_bytes())
        .map_err(|_| MailboxError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_round_trip_and_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read(dir.path(), MAILBOX_FILE).unwrap().is_empty());
        update(
            dir.path(),
            MAILBOX_FILE,
            &[
                ("/private/Comment".into(), Some(b"line\r\none\0".to_vec())),
                ("/shared/x".into(), Some(Vec::new())),
            ],
        )
        .unwrap();
        let map = read(dir.path(), MAILBOX_FILE).unwrap();
        assert_eq!(map["/private/comment"], b"line\r\none\0");
        assert_eq!(map["/shared/x"], b"");
        update(dir.path(), MAILBOX_FILE, &[("/shared/x".into(), None)]).unwrap();
        assert_eq!(read(dir.path(), MAILBOX_FILE).unwrap().len(), 1);
        let many: Vec<(String, Option<Vec<u8>>)> = (0..MAX_ENTRIES)
            .map(|i| (format!("/private/e{i}"), Some(vec![1])))
            .collect();
        assert_eq!(
            update(dir.path(), MAILBOX_FILE, &many),
            Err(MailboxError::Limit)
        );
        assert_eq!(read(dir.path(), MAILBOX_FILE).unwrap().len(), 1);
        for (name, ok) in [
            ("/private/comment", true),
            ("/shared/vendor/x/y", true),
            ("/private/", false),
            ("/other/x", false),
            ("/private/a//b", false),
            ("/private/a/", false),
            ("/private/a*", false),
            ("/private/a b", false),
        ] {
            assert_eq!(valid_entry(name), ok, "{name}");
        }
    }
}
