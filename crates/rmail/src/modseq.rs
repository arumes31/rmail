//! Per-folder IMAP mod-sequences (RFC 7162 CONDSTORE/QRESYNC), kept in
//! `rmail-modseq` next to `dovecot-uidlist`.
//!
//! Many writers change a Maildir besides IMAP (webmail, ActiveSync, POP3,
//! delivery, Sieve, cleanup, admin tools), and all of them change flags by
//! renaming a file and expunge by unlinking it. So mod-sequences are not
//! bumped by the writers; like Dovecot's index, [`sync`] compares the files
//! of a listing with the flags recorded at the last sync and gives every
//! new, re-flagged or vanished message a fresh mod-sequence. No writer can
//! be missed, and a change is reported at the latest on the next listing.
//! Message annotations (kept in PostgreSQL, changed only through
//! [`crate::user_mailbox`]) bump their messages directly with [`touch`].
//!
//! ```text
//! 1 V1700000000 H1700000000000123 X1700000000000120
//! 1 1700000000000101 9f2c4e01a3b4c5d6
//! ```
//!
//! Header: version, UIDVALIDITY the entries belong to, HIGHESTMODSEQ and the
//! mod-sequence of the last expunge. Entries: UID, MODSEQ, a hash of the
//! flags. A lost or unreadable file restarts from the clock (microseconds),
//! which is above every value handed out before, so HIGHESTMODSEQ never goes
//! backwards. Expunged UIDs are not remembered: QRESYNC then reports every
//! missing UID of the client's range as vanished, which RFC 7162 3.2.5.2
//! allows, unless no expunge happened since the client's mod-sequence.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::uidlist::{Lock, UidListError};

const FILE: &str = "rmail-modseq";
/// Larger files are refused rather than read into memory unbounded.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Mod-sequences of one folder after a [`sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModseqMap {
    pub highest: u64,
    /// Mod-sequence of the most recent expunge (0: none recorded).
    pub last_expunge: u64,
    pub modseq: HashMap<u32, u64>,
}

struct Parsed {
    validity: u32,
    highest: u64,
    last_expunge: u64,
    /// UID -> (MODSEQ, flag hash).
    entries: HashMap<u32, (u64, u64)>,
}

fn parse(text: &str) -> Option<Parsed> {
    let mut lines = text.lines();
    let mut header = lines.next()?.split_whitespace();
    if header.next()? != "1" {
        return None;
    }
    let (mut validity, mut highest, mut last_expunge) = (None, None, 0);
    for field in header {
        match field.split_at_checked(1)? {
            ("V", value) => validity = value.parse().ok(),
            ("H", value) => highest = value.parse().ok(),
            ("X", value) => last_expunge = value.parse().ok()?,
            _ => {}
        }
    }
    let mut entries = HashMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let mut fields = line.split(' ');
        let uid: u32 = fields.next()?.parse().ok()?;
        let modseq: u64 = fields.next()?.parse().ok()?;
        let hash = u64::from_str_radix(fields.next()?, 16).ok()?;
        entries.insert(uid, (modseq, hash));
    }
    Some(Parsed {
        validity: validity?,
        highest: highest?,
        last_expunge,
        entries,
    })
}

/// `None` for a missing or unreadable file (the caller restarts from the clock).
fn read(directory: &Path) -> Result<Option<Parsed>, UidListError> {
    let path = directory.join(FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_FILE_BYTES => {}
        Ok(_) => return Err(UidListError::Unavailable),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(UidListError::Unavailable),
    }
    let bytes = fs::read(&path).map_err(|_| UidListError::Unavailable)?;
    Ok(std::str::from_utf8(&bytes).ok().and_then(parse))
}

/// FNV-1a over the sorted, case-folded flag names.
fn flag_hash(flags: &[String]) -> u64 {
    let mut names: Vec<String> = flags.iter().map(|f| f.to_ascii_lowercase()).collect();
    names.sort_unstable();
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in names.join(" ").bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// A starting point above any mod-sequence a lost file could have held.
fn clock_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX >> 1))
}

/// What differs between `parsed` and the folder's current messages.
fn changes(parsed: &Parsed, validity: u32, current: &[(u32, &[String])]) -> (Vec<u32>, bool) {
    let same_validity = parsed.validity == validity;
    let mut changed = Vec::new();
    let mut recorded = 0usize;
    for (uid, flags) in current {
        match parsed.entries.get(uid) {
            Some((_, known)) if same_validity => {
                recorded += 1;
                if *known != flag_hash(flags) {
                    changed.push(*uid);
                }
            }
            _ => changed.push(*uid),
        }
    }
    // A recorded UID without a file: expunged.
    let gone = !same_validity || parsed.entries.len() > recorded;
    (changed, gone)
}

/// Record the folder's current messages (`(uid, flags)` of every file) and
/// return their mod-sequences, assigning a new one to each new or changed
/// message and to an expunge.
pub fn sync(
    directory: &Path,
    validity: u32,
    current: &[(u32, &[String])],
) -> Result<ModseqMap, UidListError> {
    if let Some(parsed) = read(directory)? {
        let (changed, gone) = changes(&parsed, validity, current);
        if changed.is_empty() && !gone {
            return Ok(map(&parsed));
        }
    }
    let lock = Lock::acquire(directory, FILE)?;
    // Re-read under the lock: another session may have synced meanwhile.
    let parsed = read(directory)?;
    // Written even with nothing to record: HIGHESTMODSEQ must not follow
    // the clock (backwards after a clock step) and later bumps must stick.
    let missing = parsed.is_none();
    let seed = clock_seed();
    let mut parsed = match parsed {
        Some(parsed) => parsed,
        None => Parsed {
            validity,
            highest: seed,
            last_expunge: 0,
            entries: HashMap::new(),
        },
    };
    let (changed, _) = changes(&parsed, validity, current);
    let present: std::collections::HashSet<u32> = current.iter().map(|(uid, _)| *uid).collect();
    if parsed.validity != validity {
        // New UIDs: nothing recorded applies; keep counting upwards.
        parsed.entries.clear();
        parsed.validity = validity;
        parsed.last_expunge = 0;
    }
    let before = parsed.entries.len();
    parsed.entries.retain(|uid, _| present.contains(uid));
    let expunged = parsed.entries.len() != before;
    if changed.is_empty() && !expunged {
        if missing {
            write(lock, &parsed)?;
        }
        return Ok(map(&parsed));
    }
    let next = parsed.highest.saturating_add(1);
    parsed.highest = next;
    if expunged {
        parsed.last_expunge = next;
    }
    let hashes: HashMap<u32, u64> = current
        .iter()
        .map(|(uid, flags)| (*uid, flag_hash(flags)))
        .collect();
    for uid in changed {
        parsed.entries.insert(uid, (next, hashes[&uid]));
    }
    write(lock, &parsed)?;
    Ok(map(&parsed))
}

/// Raise HIGHESTMODSEQ without a message change (mailbox METADATA).
pub fn bump(directory: &Path) -> Result<u64, UidListError> {
    let lock = Lock::acquire(directory, FILE)?;
    // No file yet: start from the clock; UIDVALIDITY 0 makes the next sync
    // record the messages while keeping this HIGHESTMODSEQ.
    let mut parsed = read(directory)?.unwrap_or_else(|| Parsed {
        validity: 0,
        highest: clock_seed(),
        last_expunge: 0,
        entries: HashMap::new(),
    });
    parsed.highest = parsed.highest.saturating_add(1);
    write(lock, &parsed)?;
    Ok(parsed.highest)
}

/// Give `uids` a fresh mod-sequence without a file change (a message
/// annotation write, RFC 5257 4.5). Their flag hashes stay, so the next
/// [`sync`] keeps the new value; UIDs not recorded yet (or of another
/// UIDVALIDITY) get a fresh one at that sync anyway.
pub fn touch(directory: &Path, validity: u32, uids: &[u32]) -> Result<u64, UidListError> {
    let lock = Lock::acquire(directory, FILE)?;
    let mut parsed = read(directory)?.unwrap_or_else(|| Parsed {
        validity: 0,
        highest: clock_seed(),
        last_expunge: 0,
        entries: HashMap::new(),
    });
    parsed.highest = parsed.highest.saturating_add(1);
    if parsed.validity == validity {
        for uid in uids {
            if let Some((modseq, _)) = parsed.entries.get_mut(uid) {
                *modseq = parsed.highest;
            }
        }
    }
    write(lock, &parsed)?;
    Ok(parsed.highest)
}

fn write(lock: Lock<'_>, parsed: &Parsed) -> Result<(), UidListError> {
    let mut text = format!(
        "1 V{} H{} X{}\n",
        parsed.validity, parsed.highest, parsed.last_expunge
    );
    let mut lines: Vec<(&u32, &(u64, u64))> = parsed.entries.iter().collect();
    lines.sort_unstable();
    for (uid, (modseq, hash)) in lines {
        text.push_str(&format!("{uid} {modseq} {hash:016x}\n"));
    }
    lock.commit(text.as_bytes())
}

fn map(parsed: &Parsed) -> ModseqMap {
    ModseqMap {
        highest: parsed.highest,
        last_expunge: parsed.last_expunge,
        modseq: parsed
            .entries
            .iter()
            .map(|(uid, (modseq, _))| (*uid, *modseq))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn changes_get_fresh_modseqs_and_highest_only_grows() {
        let dir = tempfile::tempdir().unwrap();
        let (seen, none) = (flags(&["\\Seen"]), flags(&[]));
        let first = sync(dir.path(), 7, &[(1, &seen), (2, &none)]).unwrap();
        let start = first.highest;
        assert_eq!(first.modseq[&1], start);
        assert_eq!(first.modseq[&2], start);
        // Unchanged: same answer, no write.
        let before = fs::metadata(dir.path().join(FILE))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            sync(dir.path(), 7, &[(1, &seen), (2, &none)]).unwrap(),
            first
        );
        assert_eq!(
            fs::metadata(dir.path().join(FILE))
                .unwrap()
                .modified()
                .unwrap(),
            before
        );
        // A flag change (by any writer) bumps only that message.
        let flagged = flags(&["\\Seen", "\\Flagged"]);
        let second = sync(dir.path(), 7, &[(1, &flagged), (2, &none)]).unwrap();
        assert_eq!(second.highest, start + 1);
        assert_eq!(second.modseq[&1], start + 1);
        assert_eq!(second.modseq[&2], start);
        // Case and order of flags do not count as a change.
        let same = flags(&["\\flagged", "\\SEEN"]);
        assert_eq!(
            sync(dir.path(), 7, &[(1, &same), (2, &none)]).unwrap(),
            second
        );
        // An expunge bumps HIGHESTMODSEQ and is remembered as the last one.
        let third = sync(dir.path(), 7, &[(1, &flagged)]).unwrap();
        assert_eq!((third.highest, third.last_expunge), (start + 2, start + 2));
        assert!(!third.modseq.contains_key(&2));
        // A new message gets the next value.
        let fourth = sync(dir.path(), 7, &[(1, &flagged), (3, &none)]).unwrap();
        assert_eq!(fourth.modseq[&3], start + 3);
        assert_eq!(fourth.last_expunge, start + 2);
        assert!(!dir.path().join(format!("{FILE}.lock")).exists());
    }

    #[test]
    fn a_lost_or_garbled_file_and_a_new_uidvalidity_never_go_backwards() {
        let dir = tempfile::tempdir().unwrap();
        let none = flags(&[]);
        let first = sync(dir.path(), 7, &[(1, &none)]).unwrap();
        fs::write(dir.path().join(FILE), "garbage").unwrap();
        let second = sync(dir.path(), 7, &[(1, &none)]).unwrap();
        assert!(second.highest > first.highest);
        let third = sync(dir.path(), 8, &[(1, &none)]).unwrap();
        assert!(third.highest > second.highest);
        assert_eq!(third.modseq[&1], third.highest);
        let bumped = bump(dir.path()).unwrap();
        assert_eq!(bumped, third.highest + 1);
        assert_eq!(sync(dir.path(), 8, &[(1, &none)]).unwrap().highest, bumped);
    }

    #[test]
    fn a_touch_gives_only_those_messages_a_new_modseq_that_sticks() {
        let dir = tempfile::tempdir().unwrap();
        let none = flags(&[]);
        let first = sync(dir.path(), 7, &[(1, &none), (2, &none)]).unwrap();
        let touched = touch(dir.path(), 7, &[2, 9]).unwrap();
        assert_eq!(touched, first.highest + 1);
        let after = sync(dir.path(), 7, &[(1, &none), (2, &none)]).unwrap();
        assert_eq!(after.highest, touched);
        assert_eq!(after.modseq[&1], first.highest);
        assert_eq!(after.modseq[&2], touched);
        // Another UIDVALIDITY touches no entry but still raises HIGHESTMODSEQ.
        assert_eq!(touch(dir.path(), 8, &[1]).unwrap(), touched + 1);
        assert_eq!(
            sync(dir.path(), 7, &[(1, &none), (2, &none)])
                .unwrap()
                .modseq[&1],
            first.highest
        );
    }

    #[test]
    fn an_empty_folder_keeps_a_stable_durable_highest() {
        let dir = tempfile::tempdir().unwrap();
        let first = sync(dir.path(), 3, &[]).unwrap();
        assert!(dir.path().join(FILE).exists());
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(sync(dir.path(), 3, &[]).unwrap().highest, first.highest);
        let bumped = bump(dir.path()).unwrap();
        assert_eq!(sync(dir.path(), 3, &[]).unwrap().highest, bumped);
        // A bump before any listing is kept too.
        let other = tempfile::tempdir().unwrap();
        let early = bump(other.path()).unwrap();
        let none = flags(&[]);
        let listed = sync(other.path(), 9, &[(1, &none)]).unwrap();
        assert_eq!(listed.highest, early + 1);
    }
}
