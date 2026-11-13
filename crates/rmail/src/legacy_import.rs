//! Import user data from a copy of a the legacy server data directory into rmail:
//! calendars, address books and their shares (Sabre `dav.db`), Roundcube
//! contacts (`roundcube/roundcube.db`) and each mailbox's active Sieve script
//! (`mail/<domain>/<user>/.dovecot.sieve`).
//!
//! ```text
//! rmail import-legacy <legacy-data-copy> <rmail-dav-root> <sieve-store-dir>
//! ```
//!
//! Read-only on the source (opened with SQLITE_OPEN_READ_ONLY); existing
//! rmail files with the same names are kept, so a re-run is safe. Run it on
//! a copy, never on the live the legacy server volume.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::dav_server::{Kind, Share};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub calendars: usize,
    pub events: usize,
    pub address_books: usize,
    pub cards: usize,
    pub shares: usize,
    pub roundcube_contacts: usize,
    pub sieve_scripts: usize,
    pub skipped: usize,
}

fn open(path: &Path) -> Option<Connection> {
    if !path.is_file() {
        return None;
    }
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()
}

/// `principals/ann@example.com` -> `ann@example.com`.
fn principal_address(principal: &str) -> Option<String> {
    let address = principal.rsplit('/').next()?.trim().to_ascii_lowercase();
    valid_address(&address).then_some(address)
}

fn valid_address(address: &str) -> bool {
    address.len() <= 320
        && address
            .split_once('@')
            .is_some_and(|(u, d)| !u.is_empty() && !d.is_empty())
        && !address.contains(['/', '\\'])
        && !address.contains("..")
        && !address.starts_with('.')
        && address.chars().all(|c| !c.is_control())
}

/// A safe file or collection name (Sabre URIs are client-chosen).
fn safe_name(name: &str) -> Option<String> {
    let name = name.trim().trim_matches('/');
    let ok = !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && name.chars().all(|c| !c.is_control());
    ok.then(|| name.to_owned())
}

/// Write `data` unless the file exists already.
fn write_new(path: &Path, data: &[u8]) -> std::io::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, data)?;
    Ok(true)
}

fn import_dav(
    db: &Connection,
    dav_root: &Path,
    summary: &mut ImportSummary,
) -> rusqlite::Result<()> {
    // Address books and cards.
    let mut books = db.prepare("SELECT id, principaluri, uri FROM addressbooks")?;
    let books: Vec<(i64, String, String)> = books
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get(2)?,
            ))
        })?
        .filter_map(Result::ok)
        .collect();
    for (id, principal, uri) in books {
        let (Some(owner), Some(collection)) = (principal_address(&principal), safe_name(&uri))
        else {
            summary.skipped += 1;
            continue;
        };
        let dir = dav_root.join(&owner).join("addressbooks").join(&collection);
        let _ = std::fs::create_dir_all(&dir);
        summary.address_books += 1;
        let mut cards = db.prepare("SELECT uri, carddata FROM cards WHERE addressbookid = ?1")?;
        let rows = cards.query_map([id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for (uri, data) in rows.filter_map(Result::ok) {
            match safe_name(&uri) {
                Some(name) if write_new(&dir.join(&name), &data).unwrap_or(false) => {
                    summary.cards += 1
                }
                _ => summary.skipped += 1,
            }
        }
    }

    // Calendars: the owner instance (access 1) holds the data; other
    // instances of the same calendar are shares (2 read, 3 read-write).
    let mut instances =
        db.prepare("SELECT calendarid, principaluri, uri, access FROM calendarinstances")?;
    let instances: Vec<(i64, String, String, i64)> = instances
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<i64>>(3)?.unwrap_or(1),
            ))
        })?
        .filter_map(Result::ok)
        .collect();
    let mut owners: std::collections::HashMap<i64, (String, String)> =
        std::collections::HashMap::new();
    for (calendar, principal, uri, access) in &instances {
        if *access != 1 {
            continue;
        }
        let (Some(owner), Some(collection)) = (principal_address(principal), safe_name(uri)) else {
            summary.skipped += 1;
            continue;
        };
        let dir = dav_root.join(&owner).join("calendars").join(&collection);
        let _ = std::fs::create_dir_all(&dir);
        summary.calendars += 1;
        let mut objects =
            db.prepare("SELECT uri, calendardata FROM calendarobjects WHERE calendarid = ?1")?;
        let rows = objects.query_map([calendar], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for (uri, data) in rows.filter_map(Result::ok) {
            match safe_name(&uri) {
                Some(name) if write_new(&dir.join(&name), &data).unwrap_or(false) => {
                    summary.events += 1
                }
                _ => summary.skipped += 1,
            }
        }
        owners.insert(*calendar, (owner, collection));
    }
    let mut shares: std::collections::HashMap<(String, String), Vec<Share>> =
        std::collections::HashMap::new();
    for (calendar, principal, _, access) in &instances {
        if *access == 1 {
            continue;
        }
        let (Some((owner, collection)), Some(guest)) =
            (owners.get(calendar), principal_address(principal))
        else {
            continue;
        };
        shares
            .entry((owner.clone(), collection.clone()))
            .or_default()
            .push(Share {
                address: guest,
                write: *access == 3,
            });
    }
    for ((owner, collection), list) in shares {
        summary.shares += list.len();
        let _ = crate::dav_server::set_shares(dav_root, &owner, Kind::Calendar, &collection, &list);
    }
    Ok(())
}

fn import_roundcube(
    db: &Connection,
    dav_root: &Path,
    summary: &mut ImportSummary,
) -> rusqlite::Result<()> {
    let mut contacts = db.prepare(
        "SELECT c.contact_id, u.username, c.vcard, c.name, c.email \
         FROM contacts c JOIN users u ON u.user_id = c.user_id WHERE c.del = 0",
    )?;
    let rows = contacts.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        ))
    })?;
    for (id, user, vcard, name, email) in rows.filter_map(Result::ok) {
        let owner = user.trim().to_ascii_lowercase();
        if !valid_address(&owner) {
            summary.skipped += 1;
            continue;
        }
        let card = if vcard.trim_start().starts_with("BEGIN:VCARD") {
            vcard
        } else {
            // Older rows keep only name and e-mail.
            let email = email.split(',').next().unwrap_or("").trim().to_owned();
            if name.trim().is_empty() && email.is_empty() {
                summary.skipped += 1;
                continue;
            }
            format!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:roundcube-{id}\r\nFN:{}\r\nEMAIL;TYPE=INTERNET:{}\r\nEND:VCARD\r\n",
                crate::pim::escape(name.trim()),
                crate::pim::escape(&email)
            )
        };
        let path = dav_root
            .join(&owner)
            .join("addressbooks")
            .join("default")
            .join(format!("roundcube-{id}.vcf"));
        match write_new(&path, card.as_bytes()) {
            Ok(true) => summary.roundcube_contacts += 1,
            _ => summary.skipped += 1,
        }
    }
    Ok(())
}

fn import_sieve(mail_root: &Path, sieve_dir: &Path, summary: &mut ImportSummary) {
    let Ok(library) = crate::sieve_store::SieveLibrary::shared(sieve_dir) else {
        return;
    };
    for domain in std::fs::read_dir(mail_root).into_iter().flatten().flatten() {
        let domain_name = domain.file_name().to_string_lossy().to_ascii_lowercase();
        for user in std::fs::read_dir(domain.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let address = format!(
                "{}@{domain_name}",
                user.file_name().to_string_lossy().to_ascii_lowercase()
            );
            if !valid_address(&address) || sieve_dir.join(format!("{address}.sieve")).exists() {
                continue;
            }
            // the legacy server keeps the active script as a symlink to sieve/<name>.sieve.
            let Ok(script) = std::fs::read_to_string(user.path().join(".dovecot.sieve")) else {
                continue;
            };
            if script.trim().is_empty() {
                continue;
            }
            match library.write(&address, &script) {
                Ok(()) => summary.sieve_scripts += 1,
                Err(_) => summary.skipped += 1,
            }
        }
    }
}

/// Import everything found under `legacy_data`.
pub fn import(
    legacy_data: &Path,
    dav_root: &Path,
    sieve_dir: &Path,
) -> Result<ImportSummary, String> {
    if !legacy_data.is_dir() {
        return Err(format!("{} is not a directory", legacy_data.display()));
    }
    let mut summary = ImportSummary::default();
    if let Some(db) = open(&legacy_data.join("dav.db")) {
        import_dav(&db, dav_root, &mut summary).map_err(|e| format!("dav.db: {e}"))?;
    }
    if let Some(db) = open(&legacy_data.join("roundcube").join("roundcube.db")) {
        import_roundcube(&db, dav_root, &mut summary).map_err(|e| format!("roundcube.db: {e}"))?;
    }
    import_sieve(&legacy_data.join("mail"), sieve_dir, &mut summary);
    Ok(summary)
}

/// `rmail import-legacy <legacy-data-copy> <dav-root> <sieve-dir>`.
pub fn run_cli(args: &[std::ffi::OsString]) -> Result<(), String> {
    let [_, data, dav, sieve] = args else {
        return Err(
            "usage: rmail import-legacy <legacy-data-copy> <rmail-dav-root> <sieve-store-dir>".into(),
        );
    };
    let summary = import(Path::new(data), Path::new(dav), Path::new(sieve))?;
    println!(
        "calendars {} (events {}, shares {}), address books {} (cards {}), Roundcube contacts {}, Sieve scripts {}, skipped {}",
        summary.calendars,
        summary.events,
        summary.shares,
        summary.address_books,
        summary.cards,
        summary.roundcube_contacts,
        summary.sieve_scripts,
        summary.skipped
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_dav_shares_roundcube_and_sieve_from_a_legacy_copy() {
        let legacy = tempfile::tempdir().unwrap();
        let rmail = tempfile::tempdir().unwrap();
        let dav = Connection::open(legacy.path().join("dav.db")).unwrap();
        dav.execute_batch(
            "CREATE TABLE addressbooks (id INTEGER PRIMARY KEY, principaluri TEXT, displayname TEXT, uri TEXT, description TEXT, synctoken INTEGER DEFAULT 1);
             CREATE TABLE cards (id INTEGER PRIMARY KEY, addressbookid INTEGER, carddata BLOB, uri TEXT, lastmodified INTEGER, etag TEXT, size INTEGER);
             CREATE TABLE calendarinstances (id INTEGER PRIMARY KEY, calendarid INTEGER, principaluri TEXT, access INTEGER DEFAULT 1, displayname TEXT, uri TEXT);
             CREATE TABLE calendarobjects (id INTEGER PRIMARY KEY, calendardata BLOB, uri TEXT, calendarid INTEGER);
             INSERT INTO addressbooks VALUES (1, 'principals/Ann@Example.com', 'Contacts', 'default', NULL, 1);
             INSERT INTO cards VALUES (1, 1, X'424547494E3A5643415244', 'bob.vcf', 0, 'e', 11);
             INSERT INTO cards VALUES (2, 1, X'00', '../evil.vcf', 0, 'e', 1);
             INSERT INTO calendarinstances VALUES (1, 7, 'principals/ann@example.com', 1, 'Work', 'work');
             INSERT INTO calendarinstances VALUES (2, 7, 'principals/bob@example.com', 3, 'Ann work', 'ann-work');
             INSERT INTO calendarobjects VALUES (1, X'424547494E3A5643414C454E444152', 'e1.ics', 7);",
        )
        .unwrap();
        std::fs::create_dir_all(legacy.path().join("roundcube")).unwrap();
        let rc = Connection::open(legacy.path().join("roundcube/roundcube.db")).unwrap();
        rc.execute_batch(
            "CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT);
             CREATE TABLE contacts (contact_id INTEGER PRIMARY KEY, user_id INTEGER, del INTEGER, vcard TEXT, name TEXT, email TEXT);
             INSERT INTO users VALUES (1, 'ann@example.com');
             INSERT INTO contacts VALUES (5, 1, 0, NULL, 'Carol', 'carol@example.org');
             INSERT INTO contacts VALUES (6, 1, 1, NULL, 'Deleted', 'gone@example.org');",
        )
        .unwrap();
        let home = legacy.path().join("mail/example.com/ann");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join(".dovecot.sieve"),
            "require [\"fileinto\"];\nfileinto \"Junk\";\n",
        )
        .unwrap();

        let dav_root = rmail.path().join("dav");
        let sieve = rmail.path().join("sieve");
        let summary = import(legacy.path(), &dav_root, &sieve).unwrap();
        assert_eq!(
            (
                summary.address_books,
                summary.cards,
                summary.calendars,
                summary.events,
                summary.shares
            ),
            (1, 1, 1, 1, 1)
        );
        assert_eq!(
            (
                summary.roundcube_contacts,
                summary.sieve_scripts,
                summary.skipped
            ),
            (1, 1, 1)
        );
        assert!(
            dav_root
                .join("ann@example.com/addressbooks/default/bob.vcf")
                .is_file()
        );
        assert!(
            dav_root
                .join("ann@example.com/calendars/work/e1.ics")
                .is_file()
        );
        let shares =
            std::fs::read_to_string(dav_root.join("ann@example.com/calendars/work/.shares.json"))
                .unwrap();
        assert!(
            shares.contains("bob@example.com") && shares.contains("true"),
            "{shares}"
        );
        let carol = std::fs::read_to_string(
            dav_root.join("ann@example.com/addressbooks/default/roundcube-5.vcf"),
        )
        .unwrap();
        assert!(carol.contains("FN:Carol") && carol.contains("carol@example.org"));
        assert!(sieve.join("ann@example.com.sieve").is_file());
        // A second run keeps what exists and imports nothing twice.
        let again = import(legacy.path(), &dav_root, &sieve).unwrap();
        assert_eq!(
            (
                again.cards,
                again.events,
                again.roundcube_contacts,
                again.sieve_scripts
            ),
            (0, 0, 0, 0)
        );
    }
}
