//! Import user data from a copy of a legacy server data directory into rmail:
//! calendars, address books and their shares (`dav.db`), webmail
//! contacts, default identity name/signature and canned responses
//! (`roundcube/roundcube.db`; settings need DATABASE_URL) and each mailbox's
//! active Sieve script (`domains/<domain>/<user>/.dovecot.sieve`).
//!
//! ```text
//! rmail-import import-legacy <legacy-data-copy> <rmail-dav-root> <sieve-store-dir>
//! ```
//!
//! Read-only on the source (opened with SQLITE_OPEN_READ_ONLY); existing
//! rmail files with the same names are kept, so a re-run is safe. Run it on
//! a copy, never on a live volume.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use rmail::dav_server::{
    Kind, LegacyItem, LegacyShares, LegacyState, Share, Usage, write_legacy_shares,
    write_legacy_state,
};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub calendars: usize,
    pub events: usize,
    pub address_books: usize,
    pub cards: usize,
    pub shares: usize,
    pub webmail_contacts: usize,
    pub sieve_scripts: usize,
    pub quarantined: usize,
    pub skipped: usize,
    /// Items left out because rmail could not list their collection with
    /// them (item size, item count or collection size limit).
    pub over_limits: usize,
}

/// Open a legacy SQLite copy (None when the file does not exist).
fn open(path: &Path) -> Result<Option<Connection>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    // immutable=1 never reads the -wal file, so changes still in it would be
    // missed, and never rolls back a hot -journal, so a copy taken mid
    // transaction would be read torn. The import image has no sqlite3.
    for suffix in ["-wal", "-journal"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        if std::fs::metadata(&side).is_ok_and(|m| m.len() > 0) {
            return Err(format!(
                "{} has a non-empty {suffix} file: copy the data while the legacy server is \
                 stopped, or open the copy once with sqlite3 on the host (for example \
                 `sqlite3 <copy> 'PRAGMA wal_checkpoint(TRUNCATE)'`) and import again",
                path.display()
            ));
        }
    }
    Ok(open_immutable(path))
}

fn open_immutable(path: &Path) -> Option<Connection> {
    // immutable: a copy in a directory we may not write to (WAL/-shm/locks
    // would otherwise fail with "attempt to write a readonly database").
    let uri = format!(
        "file:{}?immutable=1",
        path.to_str()?
            .replace('%', "%25")
            .replace('?', "%3f")
            .replace('#', "%23")
    );
    Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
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

/// An item file name every rmail reader lists: characters outside rmail's
/// safe set become `-` and the extension is added when missing (the UID
/// inside the file is unchanged). The flag says whether it was renamed.
fn item_name(uri: &str, extension: &str) -> Option<(String, bool)> {
    let original = safe_name(uri)?;
    let mut name: String = original
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "@._+-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    if !name.ends_with(extension) {
        name.push_str(extension);
    }
    rmail::dav_server::valid_segment(&name).then(|| {
        let renamed = name != original;
        (name, renamed)
    })
}

/// Whether `data` may be written as `path` under `usage` (the collection's
/// rmail limits); warns and counts it in `over` when not.
fn within_limits(usage: &mut Usage, path: &Path, data: &[u8], over: &mut usize) -> bool {
    let old = std::fs::metadata(path).ok().map(|m| m.len());
    if usage.admit(old, data.len()) {
        return true;
    }
    eprintln!(
        "rmail-import: warning: not imported {}: over rmail's item size, item count, collection size or per-mailbox total limit",
        path.display()
    );
    *over += 1;
    false
}

/// Write `data` unless the file exists already.
fn write_new(path: &Path, data: &[u8]) -> std::io::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Temp file + rename, so readers (rmail's startup pass) never see half a file.
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("item");
    let temp = path.with_file_name(format!(".{name}.{}.import.tmp", std::process::id()));
    let written = std::fs::write(&temp, data).and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written?;
    Ok(true)
}

/// Column names of `table` (empty when the table does not exist).
fn columns(db: &Connection, table: &str) -> Vec<String> {
    let Ok(mut statement) = db.prepare("SELECT name FROM pragma_table_info(?1)") else {
        return Vec::new();
    };
    statement
        .query_map([table], |r| r.get::<_, String>(0))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// The legacy ETag as served (quoted), if it is a plain bounded token.
fn legacy_etag(raw: &str) -> Option<String> {
    let value = raw.trim().trim_matches('"');
    let ok = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:+/=-".contains(&b));
    ok.then(|| format!("\"{value}\""))
}

const MAX_LEGACY_CHANGES: usize = 10_000;

/// Legacy sync token, oldest fully logged token and change log of the
/// collection `id` in `table` (whose changes are in `changes` by `key`).
/// Table and column names are constants, never legacy data.
fn legacy_sync(
    db: &Connection,
    table: &str,
    changes: &str,
    key: &str,
    id: i64,
) -> (u64, u64, Vec<(u64, String)>) {
    let token = if columns(db, table).iter().any(|c| c == "synctoken") {
        db.query_row(
            &format!("SELECT synctoken FROM {table} WHERE id = ?1"),
            [id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .and_then(|t| u64::try_from(t).ok())
        .unwrap_or(0)
    } else {
        0
    };
    // Without a usable log only the exact current token is honoured.
    let exact_only = (token, token.max(1), Vec::new());
    if token == 0 || columns(db, changes).is_empty() {
        return exact_only;
    }
    let Ok(mut statement) = db.prepare(&format!(
        "SELECT synctoken, uri FROM {changes} WHERE {key} = ?1 AND synctoken < ?2 \
         ORDER BY synctoken DESC LIMIT {MAX_LEGACY_CHANGES}"
    )) else {
        return exact_only;
    };
    let Ok(rows) = statement.query_map(rusqlite::params![id, token as i64], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    }) else {
        return exact_only;
    };
    let rows: Vec<(i64, String)> = rows.filter_map(Result::ok).collect();
    let log: Vec<(u64, String)> = rows
        .iter()
        .filter_map(|(at, uri)| Some((u64::try_from(*at).ok()?, safe_name(uri)?)))
        .collect();
    // A change we cannot name could be missed by an incremental sync.
    if log.len() < rows.len() {
        return exact_only;
    }
    let floor = match rows.last() {
        // Truncated: older tokens may have changes we did not keep.
        Some((oldest, _)) if rows.len() >= MAX_LEGACY_CHANGES => *oldest as u64 + 1,
        _ => 0,
    };
    (token, floor, log)
}

/// (uri, data, legacy ETag); an unreadable ETag must not drop the item.
fn item_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, Vec<u8>, Option<String>)> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get::<_, Option<String>>(2).ok().flatten(),
    ))
}

/// Write one collection's items and remember their legacy ETags. Also says
/// whether the folder now holds exactly the legacy items: if not, legacy sync
/// tokens must not be honoured, or clients keep items rmail does not have.
fn import_items(
    rows: impl Iterator<Item = rusqlite::Result<(String, Vec<u8>, Option<String>)>>,
    dir: &Path,
    extension: &str,
    imported: &mut usize,
    skipped: &mut usize,
    over: &mut usize,
) -> (std::collections::BTreeMap<String, LegacyItem>, bool) {
    let mut items = std::collections::BTreeMap::new();
    let mut exact = true;
    let mut usage = Usage::of(dir, extension);
    for row in rows {
        let Some(((name, renamed), data, etag)) = row
            .ok()
            .and_then(|(uri, data, etag)| Some((item_name(&uri, extension)?, data, etag)))
        else {
            *skipped += 1;
            exact = false;
            continue;
        };
        // A client of the legacy server knows the item by its old name.
        exact &= !renamed;
        let path = dir.join(&name);
        // rmail refuses to list a collection over its limits, so such items
        // stay in the legacy copy (with a warning) instead.
        if !within_limits(&mut usage, &path, &data, over) {
            exact = false;
            continue;
        }
        if write_new(&path, &data).unwrap_or(false) {
            *imported += 1;
        } else {
            *skipped += 1;
            // An earlier import (or a client) left other content here.
            exact &= std::fs::read(&path).is_ok_and(|current| current == data);
        }
        // An existing file with other content just gets rmail's ETag.
        if let Some(etag) = etag.as_deref().and_then(legacy_etag) {
            let hash = rmail::dav_server::content_etag(&data);
            items.insert(name, LegacyItem { hash, etag });
        }
    }
    (items, exact)
}

fn import_dav(
    db: &Connection,
    dav_root: &Path,
    summary: &mut ImportSummary,
) -> rusqlite::Result<()> {
    // Address books and cards.
    let card_etag = if columns(db, "cards").iter().any(|c| c == "etag") {
        "etag"
    } else {
        "NULL"
    };
    let object_etag = if columns(db, "calendarobjects").iter().any(|c| c == "etag") {
        "etag"
    } else {
        "NULL"
    };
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
        let mut cards = db.prepare(&format!(
            "SELECT uri, carddata, {card_etag} FROM cards WHERE addressbookid = ?1"
        ))?;
        let rows = cards.query_map([id], item_row)?;
        let (items, exact) = import_items(
            rows,
            &dir,
            ".vcf",
            &mut summary.cards,
            &mut summary.skipped,
            &mut summary.over_limits,
        );
        let (sync_token, floor, changes) = legacy_sync(
            db,
            "addressbooks",
            "addressbookchanges",
            "addressbookid",
            id,
        );
        // Without it clients resync in full; nothing is lost.
        let _ = write_legacy_state(
            &dir,
            &LegacyState {
                // Token 0 refuses every legacy token; the ETags still spare downloads.
                sync_token: if exact { sync_token } else { 0 },
                floor,
                items,
                changes,
            },
        );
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
        let mut objects = db.prepare(&format!(
            "SELECT uri, calendardata, {object_etag} FROM calendarobjects WHERE calendarid = ?1"
        ))?;
        let rows = objects.query_map([calendar], item_row)?;
        let (items, exact) = import_items(
            rows,
            &dir,
            ".ics",
            &mut summary.events,
            &mut summary.skipped,
            &mut summary.over_limits,
        );
        let (sync_token, floor, changes) =
            legacy_sync(db, "calendars", "calendarchanges", "calendarid", *calendar);
        let _ = write_legacy_state(
            &dir,
            &LegacyState {
                // Token 0 refuses every legacy token; the ETags still spare downloads.
                sync_token: if exact { sync_token } else { 0 },
                floor,
                items,
                changes,
            },
        );
        owners.insert(*calendar, (owner, collection));
    }
    let mut shares: std::collections::HashMap<(String, String), Vec<Share>> =
        std::collections::HashMap::new();
    // The sharee's old URL /dav.php/calendars/<sharee>/<instance uri>/.
    let mut sharee_urls: std::collections::BTreeMap<String, LegacyShares> =
        std::collections::BTreeMap::new();
    for (calendar, principal, uri, access) in &instances {
        if *access == 1 {
            continue;
        }
        let (Some((owner, collection)), Some(guest)) =
            (owners.get(calendar), principal_address(principal))
        else {
            continue;
        };
        if let Some(instance) = safe_name(uri) {
            sharee_urls
                .entry(guest.clone())
                .or_default()
                .insert(instance, (owner.clone(), collection.clone()));
        }
        shares
            .entry((owner.clone(), collection.clone()))
            .or_default()
            .push(Share {
                address: guest,
                write: *access == 3,
            });
    }
    for ((owner, collection), list) in shares {
        match rmail::dav_server::set_shares(dav_root, &owner, Kind::Calendar, &collection, &list) {
            Ok(()) => summary.shares += list.len(),
            Err(e) => {
                eprintln!(
                    "rmail-import: warning: shares of {owner}/{collection} not imported: {e}"
                );
                summary.skipped += list.len();
            }
        }
    }
    for (sharee, urls) in sharee_urls {
        // Without it the sharee's client rediscovers the calendar once.
        let _ = write_legacy_shares(dav_root, &sharee, &urls);
    }
    Ok(())
}

fn import_webmail_contacts(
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
    // Per address book, counted together with the cards imported before.
    let mut books: std::collections::HashMap<std::path::PathBuf, Usage> =
        std::collections::HashMap::new();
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
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:contact-{id}\r\nFN:{}\r\nEMAIL;TYPE=INTERNET:{}\r\nEND:VCARD\r\n",
                rmail::pim::escape(name.trim()),
                rmail::pim::escape(&email)
            )
        };
        let dir = dav_root.join(&owner).join("addressbooks").join("default");
        let path = dir.join(format!("contact-{id}.vcf"));
        let usage = books
            .entry(dir.clone())
            .or_insert_with(|| Usage::of(&dir, ".vcf"));
        if !within_limits(usage, &path, card.as_bytes(), &mut summary.over_limits) {
            continue;
        }
        match write_new(&path, card.as_bytes()) {
            Ok(true) => {
                summary.webmail_contacts += 1;
                // The legacy sync token of an imported "default" book does
                // not know this contact: clients must resync to get it.
                if let Some(mut state) = rmail::dav_server::read_legacy_state(&dir)
                    && state.sync_token != 0
                {
                    state.sync_token = 0;
                    let _ = write_legacy_state(&dir, &state);
                }
            }
            _ => summary.skipped += 1,
        }
    }
    Ok(())
}

// ---- webmail settings (roundcube.db) ---------------------------------------

/// What rmail's webmail keeps per user (`user-prefs:<address>` in
/// `rmail.server_settings`) that the legacy webmail also had.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WebmailSettings {
    pub display_name: String,
    pub signature: String,
    /// Canned responses: (name, text).
    pub canned: Vec<(String, String)>,
}

/// Legacy webmail data without an rmail equivalent.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WebmailDropped {
    /// Identities besides the default one (rmail derives send-as addresses).
    pub identities: usize,
    /// Reply-To, Bcc, organization, or a name/signature rmail would refuse.
    pub identity_fields: usize,
    /// Responses over rmail's limits (50 per user, name 80, text 8000).
    pub responses: usize,
    /// Users whose preferences could not be parsed.
    pub unreadable_prefs: usize,
    /// Preference names with no rmail setting (at most 64 listed).
    pub prefs: std::collections::BTreeSet<String>,
}

// Limits of rmail's webmail preferences (webmail.rs `put_prefs`).
const MAX_DISPLAY_NAME: usize = 120;
const MAX_SIGNATURE: usize = 4000;
const MAX_CANNED: usize = 50;
const MAX_CANNED_NAME_CHARS: usize = 80;
const MAX_CANNED_TEXT: usize = 8000;
const MAX_PREFS_BYTES: usize = 1024 * 1024;

/// A value of PHP's `serialize()` (Roundcube's `users.preferences`).
#[derive(Debug, PartialEq)]
enum Php {
    Null,
    Bool(bool),
    Int(i64),
    Float,
    Str(String),
    Array(Vec<(Php, Php)>),
}

impl Php {
    fn get(&self, key: &str) -> Option<&Php> {
        match self {
            Php::Array(items) => items
                .iter()
                .find(|(k, _)| matches!(k, Php::Str(s) if s == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn str(&self) -> Option<&str> {
        match self {
            Php::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Parse the subset of `serialize()` preferences use; objects, references
/// and anything malformed or deeper than 16 levels give None.
fn php_unserialize(input: &[u8]) -> Option<Php> {
    if input.len() > MAX_PREFS_BYTES {
        return None;
    }
    let mut pos = 0;
    php_value(input, &mut pos, 0)
}

fn php_value(b: &[u8], pos: &mut usize, depth: usize) -> Option<Php> {
    fn expect(b: &[u8], pos: &mut usize, what: &[u8]) -> Option<()> {
        let end = pos.checked_add(what.len())?;
        (b.get(*pos..end)? == what).then(|| *pos = end)
    }
    fn until<'a>(b: &'a [u8], pos: &mut usize, end: u8) -> Option<&'a str> {
        let len = b.get(*pos..)?.iter().position(|&c| c == end)?;
        let text = std::str::from_utf8(&b[*pos..*pos + len]).ok()?;
        *pos += len + 1;
        Some(text)
    }
    if depth > 16 {
        return None;
    }
    let tag = *b.get(*pos)?;
    if tag == b'N' {
        expect(b, pos, b"N;")?;
        return Some(Php::Null);
    }
    expect(b, pos, &[tag, b':'])?;
    match tag {
        b'b' => Some(Php::Bool(until(b, pos, b';')? != "0")),
        b'i' => Some(Php::Int(until(b, pos, b';')?.parse().ok()?)),
        b'd' => until(b, pos, b';').map(|_| Php::Float),
        b's' => {
            let len: usize = until(b, pos, b':')?.parse().ok()?;
            expect(b, pos, b"\"")?;
            let end = pos.checked_add(len)?;
            let text = String::from_utf8_lossy(b.get(*pos..end)?).into_owned();
            *pos = end;
            expect(b, pos, b"\";")?;
            Some(Php::Str(text))
        }
        b'a' => {
            let count: usize = until(b, pos, b':')?.parse().ok()?;
            expect(b, pos, b"{")?;
            // Each entry consumes input, so a huge count just runs out of it.
            let mut items = Vec::new();
            for _ in 0..count {
                let key = php_value(b, pos, depth + 1)?;
                let value = php_value(b, pos, depth + 1)?;
                items.push((key, value));
            }
            expect(b, pos, b"}")?;
            Some(Php::Array(items))
        }
        _ => None,
    }
}

/// Plain text of a legacy HTML signature or response (rmail's are text).
fn html_to_text(html: &str) -> String {
    let mut text = String::new();
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        text.push_str(&rest[..start]);
        let Some(end) = rest[start..].find('>') else {
            rest = "";
            break;
        };
        let name: String = rest[start + 1..start + end]
            .trim_start_matches('/')
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        if ["br", "p", "div", "li", "tr"].contains(&name.as_str()) {
            text.push('\n');
        }
        rest = &rest[start + end + 1..];
    }
    text.push_str(rest);
    let text = text
        .replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    lines.join("\n").trim().to_owned()
}

fn valid_display_name(name: &str) -> bool {
    name.len() <= MAX_DISPLAY_NAME && !name.chars().any(|c| c.is_control() || "<>\"".contains(c))
}

/// Add a canned response unless rmail would refuse it or has one of that name.
fn add_canned(settings: &mut WebmailSettings, dropped: &mut usize, name: &str, text: String) {
    let name = name.trim();
    if settings.canned.iter().any(|(n, _)| n == name) {
        return;
    }
    if name.is_empty()
        || name.chars().count() > MAX_CANNED_NAME_CHARS
        || name.chars().any(char::is_control)
        || text.len() > MAX_CANNED_TEXT
        || settings.canned.len() >= MAX_CANNED
    {
        *dropped += 1;
        return;
    }
    settings.canned.push((name.to_owned(), text));
}

type WebmailUsers = std::collections::BTreeMap<String, WebmailSettings>;

/// Default identity (name, signature) and canned responses per user from the
/// legacy webmail database: the `responses` table (Roundcube 1.5+) and the
/// older `compose_responses` preference.
pub fn read_webmail_settings(db: &Connection) -> rusqlite::Result<(WebmailUsers, WebmailDropped)> {
    let mut users = WebmailUsers::new();
    let mut dropped = WebmailDropped::default();
    let user_of = |name: String| {
        let name = name.trim().to_ascii_lowercase();
        valid_address(&name).then_some(name)
    };
    let text = |r: &rusqlite::Row<'_>, i: usize| -> rusqlite::Result<String> {
        Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
    };

    if !columns(db, "identities").is_empty() {
        // The default identity first, else the one of the login address.
        let mut identities = db.prepare(
            "SELECT u.username, i.name, i.signature, i.html_signature, i.\"reply-to\", i.bcc, \
             i.organization FROM identities i JOIN users u ON u.user_id = i.user_id \
             WHERE i.del = 0 ORDER BY u.user_id, i.standard DESC, \
             lower(i.email) = lower(u.username) DESC, i.identity_id",
        )?;
        let rows = identities.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                text(r, 1)?,
                text(r, 2)?,
                r.get::<_, Option<bool>>(3)?.unwrap_or(false),
                [text(r, 4)?, text(r, 5)?, text(r, 6)?],
            ))
        })?;
        let mut seen = std::collections::BTreeSet::new();
        for (user, name, signature, html, others) in rows.filter_map(Result::ok) {
            let Some(user) = user_of(user) else { continue };
            if !seen.insert(user.clone()) {
                dropped.identities += 1;
                continue;
            }
            let entry = users.entry(user).or_default();
            dropped.identity_fields += others.iter().filter(|v| !v.trim().is_empty()).count();
            let name = name.trim();
            if valid_display_name(name) {
                entry.display_name = name.to_owned();
            } else {
                dropped.identity_fields += 1;
            }
            let signature = if html {
                html_to_text(&signature)
            } else {
                signature.trim_end().to_owned()
            };
            if signature.len() <= MAX_SIGNATURE {
                entry.signature = signature;
            } else {
                dropped.identity_fields += 1;
            }
        }
    }

    let response_columns = columns(db, "responses");
    if ["name", "data", "is_html", "del"]
        .iter()
        .all(|c| response_columns.iter().any(|have| have == c))
    {
        let mut responses = db.prepare(
            "SELECT u.username, r.name, r.data, r.is_html FROM responses r \
             JOIN users u ON u.user_id = r.user_id WHERE r.del = 0 ORDER BY r.response_id",
        )?;
        let rows = responses.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                text(r, 1)?,
                text(r, 2)?,
                r.get::<_, Option<bool>>(3)?.unwrap_or(false),
            ))
        })?;
        for (user, name, data, html) in rows.filter_map(Result::ok) {
            let Some(user) = user_of(user) else { continue };
            let data = if html { html_to_text(&data) } else { data };
            add_canned(
                users.entry(user).or_default(),
                &mut dropped.responses,
                &name,
                data,
            );
        }
    }

    if columns(db, "users").iter().any(|c| c == "preferences") {
        let mut prefs = db.prepare("SELECT username, preferences FROM users ORDER BY user_id")?;
        let rows = prefs.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                match r.get_ref(1)? {
                    // TEXT or BLOB, depending on the Roundcube version.
                    rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => {
                        b.to_vec()
                    }
                    _ => Vec::new(),
                },
            ))
        })?;
        for (user, raw) in rows.filter_map(Result::ok) {
            let Some(user) = user_of(user) else { continue };
            if raw.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let Some(Php::Array(items)) = php_unserialize(&raw) else {
                dropped.unreadable_prefs += 1;
                continue;
            };
            for (key, value) in &items {
                let Some(key) = key.str() else { continue };
                if key != "compose_responses" {
                    if dropped.prefs.len() < 64 {
                        dropped.prefs.insert(key.to_owned());
                    }
                    continue;
                }
                let Php::Array(list) = value else { continue };
                for (_, response) in list {
                    let (Some(name), Some(data)) = (
                        response.get("name").and_then(Php::str),
                        response.get("text").and_then(Php::str),
                    ) else {
                        dropped.responses += 1;
                        continue;
                    };
                    let html = response.get("format").and_then(Php::str) == Some("html");
                    let data = if html {
                        html_to_text(data)
                    } else {
                        data.to_owned()
                    };
                    add_canned(
                        users.entry(user.clone()).or_default(),
                        &mut dropped.responses,
                        name,
                        data,
                    );
                }
            }
        }
    }
    users.retain(|_, s| *s != WebmailSettings::default());
    Ok((users, dropped))
}

/// Merge legacy settings into a user's stored webmail preferences: only an
/// empty name or signature is filled and responses are added by name, so
/// re-imports and settings changed in rmail since are kept. Says if it changed.
fn merge_webmail_settings(prefs: &mut serde_json::Value, legacy: &WebmailSettings) -> bool {
    if !prefs.is_object() {
        *prefs = serde_json::json!({});
    }
    let mut changed = false;
    for (field, value) in [
        ("display_name", &legacy.display_name),
        ("signature", &legacy.signature),
    ] {
        let empty = prefs[field].as_str().is_none_or(|v| v.trim().is_empty());
        if empty && !value.trim().is_empty() {
            prefs[field] = value.clone().into();
            changed = true;
        }
    }
    if !prefs["canned"].is_array() {
        prefs["canned"] = serde_json::json!([]);
    }
    if let Some(canned) = prefs["canned"].as_array_mut() {
        for (name, text) in &legacy.canned {
            let known = canned
                .iter()
                .any(|c| c["name"].as_str().map(str::trim) == Some(name.as_str()));
            if !known && canned.len() < MAX_CANNED {
                canned.push(serde_json::json!({ "name": name, "text": text }));
                changed = true;
            }
        }
    }
    changed
}

/// Store the settings in rmail (DATABASE_URL): (users changed, failures).
pub async fn store_webmail_settings(
    settings: &WebmailUsers,
    app_url: &str,
) -> Result<(usize, Vec<String>), String> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(app_url)
        .await
        .map_err(|_| "cannot connect DATABASE_URL")?;
    let (mut changed, mut failed) = (0, Vec::new());
    for (user, legacy) in settings {
        // The key rmail's webmail reads (webmail.rs `prefs_key`).
        let key = format!("user-prefs:{user}");
        let current: Result<Option<String>, _> =
            sqlx::query_scalar("SELECT value::text FROM rmail.server_settings WHERE key = $1")
                .bind(&key)
                .fetch_optional(&pool)
                .await;
        let mut prefs = match current {
            Ok(value) => value
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or_else(|| serde_json::json!({})),
            Err(e) => {
                failed.push(format!("{user}: {e}"));
                continue;
            }
        };
        if !merge_webmail_settings(&mut prefs, legacy) {
            continue;
        }
        let stored = sqlx::query(
            "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2::jsonb) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, \
             revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
        )
        .bind(&key)
        .bind(prefs.to_string())
        .execute(&pool)
        .await;
        match stored {
            Ok(_) => changed += 1,
            Err(e) => failed.push(format!("{user}: {e}")),
        }
    }
    Ok((changed, failed))
}

fn import_sieve(mail_root: &Path, sieve_dir: &Path, summary: &mut ImportSummary) {
    let Ok(library) = rmail::sieve_store::SieveLibrary::shared(sieve_dir) else {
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
            // The legacy server keeps the active script as a symlink to sieve/<name>.sieve.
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
    quarantine_dir: &Path,
) -> Result<ImportSummary, String> {
    if !legacy_data.is_dir() {
        return Err(format!("{} is not a directory", legacy_data.display()));
    }
    let mut summary = ImportSummary::default();
    if let Some(db) = open(&legacy_data.join("dav.db"))? {
        import_dav(&db, dav_root, &mut summary).map_err(|e| format!("dav.db: {e}"))?;
    }
    if let Some(db) = open(&legacy_data.join("roundcube").join("roundcube.db"))? {
        import_webmail_contacts(&db, dav_root, &mut summary)
            .map_err(|e| format!("roundcube.db: {e}"))?;
    }
    import_sieve(&legacy_data.join("domains"), sieve_dir, &mut summary);
    let legacy_quarantine = legacy_data.join("quarantine");
    if legacy_quarantine.is_dir() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // The server's authserv-id: held mail is stamped as MX mail.
        let authserv = std::env::var("MAIL_HOSTNAME")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let (imported, skipped) = rmail::quarantine_store::import_legacy(
            &legacy_quarantine,
            quarantine_dir,
            &authserv,
            now,
        )?;
        summary.quarantined += imported;
        summary.skipped += skipped;
    }
    Ok(summary)
}

/// `rmail-import import-legacy <legacy-data-copy> <dav-root> <sieve-dir> <quarantine-dir>`;
/// with DATABASE_URL also the webmail settings.
pub async fn run_cli(args: &[std::ffi::OsString]) -> Result<(), String> {
    let over_limits = import_cli(args).await?;
    if over_limits > 0 {
        return Err(format!(
            "{over_limits} items over size limits not imported (see the warnings above); the rest of the import completed"
        ));
    }
    Ok(())
}

/// The import; returns how many items were left out over rmail's limits.
async fn import_cli(args: &[std::ffi::OsString]) -> Result<usize, String> {
    let [_, data, dav, sieve, quarantine] = args else {
        return Err(
            "usage: rmail-import import-legacy <legacy-data-copy> <rmail-dav-root> <sieve-store-dir> <rmail-quarantine-dir>".into(),
        );
    };
    let summary = import(
        Path::new(data),
        Path::new(dav),
        Path::new(sieve),
        Path::new(quarantine),
    )?;
    println!(
        "calendars {} (events {}, shares {}), address books {} (cards {}), webmail contacts {}, Sieve scripts {}, quarantined messages {}, skipped {}, over size limits not imported {}",
        summary.calendars,
        summary.events,
        summary.shares,
        summary.address_books,
        summary.cards,
        summary.webmail_contacts,
        summary.sieve_scripts,
        summary.quarantined,
        summary.skipped,
        summary.over_limits
    );
    let over_limits = summary.over_limits;
    let Some(db) = open(&Path::new(data).join("roundcube").join("roundcube.db"))? else {
        return Ok(over_limits);
    };
    let (settings, dropped) =
        read_webmail_settings(&db).map_err(|e| format!("roundcube.db: {e}"))?;
    let Ok(app_url) = std::env::var("DATABASE_URL") else {
        println!(
            "  note: webmail settings of {} users not imported (set DATABASE_URL)",
            settings.len()
        );
        return Ok(over_limits);
    };
    let (changed, failed) = store_webmail_settings(&settings, &app_url).await?;
    println!(
        "webmail settings (name, signature, responses) {changed} of {} users updated, failed {}",
        settings.len(),
        failed.len()
    );
    for failure in &failed {
        println!("  failed: {failure}");
    }
    println!(
        "  not imported (no rmail equivalent): {} further identities, {} Reply-To/Bcc/organization \
         or invalid name/signature fields, {} responses over limits, {} unreadable preference sets",
        dropped.identities, dropped.identity_fields, dropped.responses, dropped.unreadable_prefs
    );
    if !dropped.prefs.is_empty() {
        let names: Vec<&str> = dropped.prefs.iter().map(String::as_str).collect();
        println!("  preferences not imported: {}", names.join(", "));
    }
    if failed.is_empty() {
        Ok(over_limits)
    } else {
        Err("some webmail settings were not imported".into())
    }
}

// ---- accounts (users.db) -------------------------------------------------

/// One `users` row of a legacy server `users.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyUser {
    pub address: String,
    pub name: Option<String>,
    /// SHA512-CRYPT without the `{SHA512-CRYPT}` scheme prefix.
    pub password_hash: Option<String>,
    pub disabled: bool,
    pub domain_admin: bool,
    pub super_admin: bool,
    pub strict_from_disabled: bool,
    pub redirect_only: bool,
    pub redirect_to: Option<String>,
    pub discard: bool,
    pub internal_only: bool,
    pub copy_to_sent: bool,
    pub quota: Option<i64>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LegacyAccounts {
    /// (name, disabled)
    pub domains: Vec<(String, bool)>,
    pub users: Vec<LegacyUser>,
    /// (CIDR, block) from the `guard` table.
    pub guard: Vec<(String, bool)>,
    /// Rows in tables rmail does not import (limits, passkeys).
    pub not_imported: Vec<(String, i64)>,
}

/// Read accounts, domains and IP allow/block entries (read-only).
pub fn read_accounts(users_db: &Path) -> Result<LegacyAccounts, String> {
    let db = open(users_db)?.ok_or_else(|| format!("cannot open {}", users_db.display()))?;
    let flag =
        |r: &rusqlite::Row<'_>, i: usize| r.get::<_, Option<bool>>(i).map(|v| v.unwrap_or(false));
    let mut accounts = LegacyAccounts::default();
    let mut domains = db
        .prepare("SELECT name, disabled FROM domains ORDER BY name")
        .map_err(|e| e.to_string())?;
    accounts.domains = domains
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?.to_ascii_lowercase(), flag(r, 1)?))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let mut users = db
        .prepare(
            "SELECT address, name, password, disabled, domainAdmin, superAdmin, strictFromDisabled, \
             redirectOnly, redirectTo, discard, internalOnly, copyToSent, quota FROM users ORDER BY address",
        )
        .map_err(|e| e.to_string())?;
    accounts.users = users
        .query_map([], |r| {
            let password: String = r.get::<_, Option<String>>(2)?.unwrap_or_default();
            let hash = password
                .strip_prefix("{SHA512-CRYPT}")
                .or_else(|| password.strip_prefix("{CRYPT}"))
                .unwrap_or(&password)
                .to_owned();
            let address = r.get::<_, String>(0)?.to_ascii_lowercase();
            // Only SHA512-crypt is verifiable here; say which accounts arrive
            // without a usable password instead of importing them silently.
            if !hash.is_empty() && !hash.starts_with("$6$") {
                eprintln!(
                    "rmail-import: {address}: password hash scheme is not SHA512-CRYPT; \
                     imported without a password (set a new one)"
                );
            }
            Ok(LegacyUser {
                address,
                name: r
                    .get::<_, Option<String>>(1)?
                    .filter(|n| !n.trim().is_empty()),
                password_hash: Some(hash).filter(|h| h.starts_with("$6$")),
                disabled: flag(r, 3)?,
                domain_admin: flag(r, 4)?,
                super_admin: flag(r, 5)?,
                strict_from_disabled: flag(r, 6)?,
                redirect_only: flag(r, 7)?,
                redirect_to: r
                    .get::<_, Option<String>>(8)?
                    .filter(|t| !t.trim().is_empty()),
                discard: flag(r, 9)?,
                internal_only: flag(r, 10)?,
                copy_to_sent: flag(r, 11)?,
                quota: r.get(12)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    if let Ok(mut guard) = db.prepare("SELECT identifier, block FROM guard ORDER BY identifier") {
        accounts.guard = guard
            .query_map([], |r| Ok((r.get::<_, String>(0)?, flag(r, 1)?)))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
    }
    for table in ["limits_domain", "limits_box", "limits_ip_relay", "webauthn"] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap_or(0);
        if count > 0 {
            accounts.not_imported.push((table.to_owned(), count));
        }
    }
    Ok(accounts)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AccountImportSummary {
    pub domains: usize,
    pub mailboxes: usize,
    pub aliases: usize,
    pub flags_set: usize,
    pub list_entries: usize,
    pub failed: Vec<String>,
}

/// What a (re-)import writes for one account, so settings removed in the legacy server
/// are cleared too: admin_mailbox_upsert keeps a NULL name/redirect but
/// clears it for '', and the flags are written even when all are false.
#[derive(Debug, PartialEq, Eq)]
struct UserWrite<'a> {
    name: &'a str,
    redirect_to: &'a str,
    /// strict_from_disabled, discard, internal_only, copy_to_sent, super_admin
    flags: [bool; 5],
}

fn user_write(user: &LegacyUser) -> UserWrite<'_> {
    UserWrite {
        name: user.name.as_deref().unwrap_or(""),
        redirect_to: user.redirect_to.as_deref().unwrap_or(""),
        flags: [
            user.strict_from_disabled,
            user.discard,
            user.internal_only,
            user.copy_to_sent,
            user.super_admin,
        ],
    }
}

/// Create domains, mailboxes (with their existing password hashes), aliases
/// and IP allow/block entries in rmail, then copy the account flags the admin
/// functions do not take. Re-running updates instead of duplicating.
pub async fn import_accounts(
    accounts: &LegacyAccounts,
    app_url: &str,
    migrator_url: &str,
) -> Result<AccountImportSummary, String> {
    let app = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(app_url)
        .await
        .map_err(|_| "cannot connect DATABASE_URL")?;
    let owner = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(migrator_url)
        .await
        .map_err(|_| "cannot connect MIGRATION_DATABASE_URL")?;
    let mut summary = AccountImportSummary::default();
    for (name, disabled) in &accounts.domains {
        match sqlx::query("SELECT rmail.admin_domain_upsert($1,$2)")
            .bind(name)
            .bind(disabled)
            .execute(&app)
            .await
        {
            Ok(_) => summary.domains += 1,
            Err(e) => summary.failed.push(format!("domain {name}: {e}")),
        }
    }
    for user in &accounts.users {
        let plan = user_write(user);
        let result = sqlx::query("SELECT rmail.admin_mailbox_upsert($1,$2,$3,$4,$5,$6,$7)")
            .bind(&user.address)
            .bind(plan.name)
            .bind(&user.password_hash)
            .bind(user.disabled)
            .bind(plan.redirect_to)
            .bind(user.redirect_only)
            .bind(user.domain_admin)
            .execute(&app)
            .await;
        match result {
            Ok(_) if user.redirect_only => summary.aliases += 1,
            Ok(_) => summary.mailboxes += 1,
            Err(e) => {
                summary.failed.push(format!("{}: {e}", user.address));
                continue;
            }
        }
        let [
            strict_from_disabled,
            discard,
            internal_only,
            copy_to_sent,
            super_admin,
        ] = plan.flags;
        let updated = sqlx::query(
            "UPDATE rmail.identity_users u SET strict_from_disabled=$2, discard=$3, \
             internal_only=$4, copy_to_sent=$5, super_admin=$6 \
             FROM rmail.identity_activation a \
             WHERE a.singleton AND u.generation_id=a.generation_id AND u.address=$1",
        )
        .bind(&user.address)
        .bind(strict_from_disabled)
        .bind(discard)
        .bind(internal_only)
        .bind(copy_to_sent)
        .bind(super_admin)
        .execute(&owner)
        .await;
        match updated {
            Ok(done) if done.rows_affected() == 1 => summary.flags_set += 1,
            Ok(_) => summary
                .failed
                .push(format!("{}: flags not stored", user.address)),
            Err(e) => summary.failed.push(format!("{} flags: {e}", user.address)),
        }
    }
    for (pattern, block) in &accounts.guard {
        match sqlx::query(
            "INSERT INTO rmail.sender_lists (owner, kind, pattern) VALUES ('', $1, $2) \
             ON CONFLICT (owner, kind, pattern) DO NOTHING",
        )
        .bind(if *block { "block" } else { "allow" })
        .bind(pattern)
        .execute(&app)
        .await
        {
            Ok(_) => summary.list_entries += 1,
            Err(e) => summary.failed.push(format!("guard {pattern}: {e}")),
        }
    }
    Ok(summary)
}

/// `rmail-import import-legacy-users <users.db-copy>` (DATABASE_URL + MIGRATION_DATABASE_URL).
pub async fn run_users_cli(args: &[std::ffi::OsString]) -> Result<(), String> {
    let [_, path] = args else {
        return Err("usage: rmail-import import-legacy-users <copy-of-users.db>".into());
    };
    let app = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let owner = std::env::var("MIGRATION_DATABASE_URL")
        .map_err(|_| "MIGRATION_DATABASE_URL is required")?;
    let accounts = read_accounts(Path::new(path))?;
    let quota = accounts.users.iter().filter(|u| u.quota.is_some()).count();
    let summary = import_accounts(&accounts, &app, &owner).await?;
    println!(
        "domains {}, mailboxes {}, aliases {}, flags {}, IP list entries {}, failed {}",
        summary.domains,
        summary.mailboxes,
        summary.aliases,
        summary.flags_set,
        summary.list_entries,
        summary.failed.len()
    );
    for failure in &summary.failed {
        println!("  failed: {failure}");
    }
    if quota > 0 {
        println!("  note: {quota} quotas not imported (set them in the admin center)");
    }
    for (table, count) in &accounts.not_imported {
        println!("  note: {count} rows in {table} not imported");
    }
    if summary.failed.is_empty() {
        Ok(())
    } else {
        Err("some accounts were not imported".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dav_items_are_exact_only_when_the_folder_matches_the_legacy_rows() {
        let dir = tempfile::tempdir().unwrap();
        let row = |uri: &str, data: &str| {
            Ok((
                uri.to_owned(),
                data.as_bytes().to_vec(),
                Some("\"e\"".to_owned()),
            ))
        };
        let (mut imported, mut skipped, mut over) = (0, 0, 0);
        let (items, exact) = import_items(
            [row("a.ics", "A")].into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert!(exact && items.contains_key("a.ics") && imported == 1);
        // The same rows again (a repeated import) stay exact.
        let (_, exact) = import_items(
            [row("a.ics", "A")].into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert!(exact);
        // Changed on the old server since: the folder keeps the old content.
        let (_, exact) = import_items(
            [row("a.ics", "A2")].into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert!(!exact);
        // An unsafe name or an unreadable row is missing from the folder.
        let (_, exact) = import_items(
            [row("../x.ics", "X")].into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert!(!exact);
        let unreadable = Err(rusqlite::Error::InvalidQuery);
        let (_, exact) = import_items(
            [unreadable].into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert!(!exact && skipped == 4);
    }

    #[test]
    fn reads_legacy_accounts_strips_hash_scheme_and_counts_skipped_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE domains (name CLOB, disabled BOOLEAN);
             CREATE TABLE users (address CLOB, name CLOB, password CLOB, disabled BOOLEAN, domainAdmin BOOLEAN,
               superAdmin BOOLEAN, strictFromDisabled BOOLEAN, redirectOnly BOOLEAN, redirectTo CLOB, discard BOOLEAN,
               internalOnly BOOLEAN, copyToSent BOOLEAN, quota INTEGER);
             CREATE TABLE guard (identifier CLOB, block BOOLEAN);
             CREATE TABLE limits_box (identifier CLOB);
             CREATE TABLE limits_domain (identifier CLOB);
             CREATE TABLE limits_ip_relay (identifier CLOB);
             CREATE TABLE webauthn (id INTEGER);
             INSERT INTO domains VALUES ('Example.com', 0);
             INSERT INTO users VALUES ('Ann@example.com','Ann','{SHA512-CRYPT}$6$salt$hash',0,0,1,1,0,NULL,0,0,0,NULL);
             INSERT INTO users VALUES ('info@example.com',NULL,'',0,0,0,0,1,'ann@example.com,bob@example.org',0,0,0,NULL);
             INSERT INTO guard VALUES ('192.0.2.0/24', 0);
             INSERT INTO limits_box VALUES ('ann@example.com');",
        )
        .unwrap();
        let accounts = read_accounts(&path).unwrap();
        assert_eq!(accounts.domains, vec![("example.com".to_owned(), false)]);
        let ann = &accounts.users[0];
        assert_eq!(ann.address, "ann@example.com");
        assert_eq!(ann.password_hash.as_deref(), Some("$6$salt$hash"));
        assert!(ann.strict_from_disabled && ann.super_admin && !ann.redirect_only);
        let alias = &accounts.users[1];
        assert!(alias.redirect_only && alias.password_hash.is_none());
        assert_eq!(
            alias.redirect_to.as_deref(),
            Some("ann@example.com,bob@example.org")
        );
        assert_eq!(accounts.guard, vec![("192.0.2.0/24".to_owned(), false)]);
        assert_eq!(accounts.not_imported, vec![("limits_box".to_owned(), 1)]);
    }

    #[test]
    fn re_import_plan_clears_removed_name_redirect_and_flags() {
        let mut user = LegacyUser {
            address: "ann@example.com".into(),
            name: Some("Ann".into()),
            password_hash: None,
            disabled: false,
            domain_admin: false,
            super_admin: true,
            strict_from_disabled: false,
            redirect_only: false,
            redirect_to: Some("bob@example.org".into()),
            discard: false,
            internal_only: true,
            copy_to_sent: false,
            quota: None,
        };
        assert_eq!(
            user_write(&user),
            UserWrite {
                name: "Ann",
                redirect_to: "bob@example.org",
                flags: [false, false, true, false, true],
            }
        );
        // Removed in the legacy server since the last import: '' (not NULL) clears the
        // stored values, and all-false flags are still written.
        user.name = None;
        user.redirect_to = None;
        user.super_admin = false;
        user.internal_only = false;
        assert_eq!(
            user_write(&user),
            UserWrite {
                name: "",
                redirect_to: "",
                flags: [false; 5],
            }
        );
    }

    #[test]
    fn legacy_etags_are_bounded_tokens() {
        assert_eq!(legacy_etag("abc123").as_deref(), Some("\"abc123\""));
        assert_eq!(legacy_etag("\"abc\"").as_deref(), Some("\"abc\""));
        assert_eq!(legacy_etag(""), None);
        assert_eq!(legacy_etag("a\"b"), None);
        assert_eq!(legacy_etag("a\r\nX: y"), None);
        assert_eq!(legacy_etag(&"a".repeat(129)), None);
    }

    #[test]
    fn imports_dav_shares_contacts_and_sieve_from_a_legacy_copy() {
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
        let home = legacy.path().join("domains/example.com/ann");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join(".dovecot.sieve"),
            "require [\"fileinto\"];\nfileinto \"Junk\";\n",
        )
        .unwrap();

        let dav_root = rmail.path().join("dav");
        let sieve = rmail.path().join("sieve");
        let summary = import(
            legacy.path(),
            &dav_root,
            &sieve,
            &rmail.path().join("quarantine"),
        )
        .unwrap();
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
                summary.webmail_contacts,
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
        // Bob's old URL of the share maps to Ann's collection.
        let urls: LegacyShares = serde_json::from_slice(
            &std::fs::read(dav_root.join("bob@example.com/calendars/.legacy-shares.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            urls.get("ann-work"),
            Some(&("ann@example.com".to_owned(), "work".to_owned()))
        );
        let carol = std::fs::read_to_string(
            dav_root.join("ann@example.com/addressbooks/default/contact-5.vcf"),
        )
        .unwrap();
        assert!(carol.contains("FN:Carol") && carol.contains("carol@example.org"));
        assert!(sieve.join("ann@example.com.sieve").is_file());
        // A second run keeps what exists and imports nothing twice.
        let again = import(
            legacy.path(),
            &dav_root,
            &sieve,
            &rmail.path().join("quarantine"),
        )
        .unwrap();
        assert_eq!(
            (
                again.cards,
                again.events,
                again.webmail_contacts,
                again.sieve_scripts
            ),
            (0, 0, 0, 0)
        );
    }

    #[test]
    fn shares_that_cannot_be_written_are_not_counted() {
        let legacy = tempfile::tempdir().unwrap();
        let rmail = tempfile::tempdir().unwrap();
        let dav = Connection::open(legacy.path().join("dav.db")).unwrap();
        dav.execute_batch(
            "CREATE TABLE addressbooks (id INTEGER PRIMARY KEY, principaluri TEXT, uri TEXT);
             CREATE TABLE cards (id INTEGER PRIMARY KEY, addressbookid INTEGER, carddata BLOB, uri TEXT);
             CREATE TABLE calendarinstances (id INTEGER PRIMARY KEY, calendarid INTEGER, principaluri TEXT, access INTEGER, uri TEXT);
             CREATE TABLE calendarobjects (id INTEGER PRIMARY KEY, calendardata BLOB, uri TEXT, calendarid INTEGER);
             INSERT INTO calendarinstances VALUES (1, 7, 'principals/ann@example.com', 1, 'work');
             INSERT INTO calendarinstances VALUES (2, 7, 'principals/bob@example.com', 2, 'ann-work');",
        )
        .unwrap();
        let dav_root = rmail.path().join("dav");
        // A directory where the share list goes: the write fails.
        std::fs::create_dir_all(dav_root.join("ann@example.com/calendars/work/.shares.json"))
            .unwrap();
        let summary = import(
            legacy.path(),
            &dav_root,
            &rmail.path().join("sieve"),
            &rmail.path().join("quarantine"),
        )
        .unwrap();
        assert_eq!(
            (summary.calendars, summary.shares, summary.skipped),
            (1, 0, 1)
        );
    }

    #[test]
    fn imported_calendar_keeps_legacy_etags_and_sync_log() {
        let legacy = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let db = Connection::open(legacy.path().join("dav.db")).unwrap();
        db.execute_batch(
            "CREATE TABLE addressbooks (id INTEGER PRIMARY KEY, principaluri TEXT, uri TEXT, synctoken INTEGER);
             CREATE TABLE cards (id INTEGER PRIMARY KEY, addressbookid INTEGER, carddata BLOB, uri TEXT, etag TEXT);
             CREATE TABLE calendars (id INTEGER PRIMARY KEY, synctoken INTEGER);
             CREATE TABLE calendarinstances (id INTEGER PRIMARY KEY, calendarid INTEGER, principaluri TEXT, access INTEGER, uri TEXT);
             CREATE TABLE calendarobjects (id INTEGER PRIMARY KEY, calendardata BLOB, uri TEXT, calendarid INTEGER, etag TEXT);
             CREATE TABLE calendarchanges (id INTEGER PRIMARY KEY, uri TEXT, synctoken INTEGER, calendarid INTEGER, operation INTEGER);
             INSERT INTO calendars VALUES (7, 5);
             INSERT INTO calendarinstances VALUES (1, 7, 'principals/ann@x.test', 1, 'work');
             INSERT INTO calendarobjects VALUES (1, CAST('BEGIN:VCALENDAR\r\nUID:1\r\nEND:VCALENDAR\r\n' AS BLOB), 'e1.ics', 7, 'abc123');
             INSERT INTO calendarobjects VALUES (2, CAST('BEGIN:VCALENDAR\r\nUID:2\r\nEND:VCALENDAR\r\n' AS BLOB), 'e2.ics', 7, 'def456');
             INSERT INTO calendarchanges VALUES (1, 'e1.ics', 3, 7, 2);
             INSERT INTO calendarchanges VALUES (2, 'gone.ics', 4, 7, 3);",
        )
        .unwrap();
        drop(db);
        import(
            legacy.path(),
            root.path(),
            &root.path().join("sieve"),
            &root.path().join("quarantine"),
        )
        .unwrap();
        let dir = root.path().join("ann@x.test/calendars/work");
        let e1 = b"BEGIN:VCALENDAR\r\nUID:1\r\nEND:VCALENDAR\r\n";
        let e2 = b"BEGIN:VCALENDAR\r\nUID:2\r\nEND:VCALENDAR\r\n";
        assert_eq!(std::fs::read(dir.join("e1.ics")).unwrap(), e1);
        assert_eq!(std::fs::read(dir.join("e2.ics")).unwrap(), e2);
        let state: LegacyState =
            serde_json::from_slice(&std::fs::read(dir.join(".legacy.json")).unwrap()).unwrap();
        let item = |data: &[u8], etag: &str| LegacyItem {
            hash: rmail::dav_server::content_etag(data),
            etag: etag.to_owned(),
        };
        assert_eq!(
            state,
            LegacyState {
                sync_token: 5,
                floor: 0,
                items: [
                    ("e1.ics".to_owned(), item(e1, "\"abc123\"")),
                    ("e2.ics".to_owned(), item(e2, "\"def456\"")),
                ]
                .into_iter()
                .collect(),
                changes: vec![(4, "gone.ics".to_owned()), (3, "e1.ics".to_owned())],
            }
        );
    }

    #[test]
    fn import_leaves_items_rmail_could_not_list_in_the_legacy_copy() {
        let dir = tempfile::tempdir().unwrap();
        let big = vec![b'x'; rmail::dav_server::MAX_ITEM_BYTES + 1];
        let rows = [
            Ok(("a.ics".to_owned(), b"BEGIN:VCALENDAR".to_vec(), None)),
            Ok(("big.ics".to_owned(), big, None)),
        ];
        let (mut imported, mut skipped, mut over) = (0, 0, 0);
        let (_, exact) = import_items(
            rows.into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert_eq!((imported, skipped, over, exact), (1, 0, 1, false));
        assert!(!dir.path().join("big.ics").exists());

        // Names every rmail reader lists; the rename disables legacy tokens.
        assert_eq!(item_name("ok.ics", ".ics"), Some(("ok.ics".into(), false)));
        assert_eq!(
            item_name("my event!.ics", ".ics"),
            Some(("my-event-.ics".into(), true))
        );
        assert_eq!(item_name("abc", ".vcf"), Some(("abc.vcf".into(), true)));
        assert_eq!(
            item_name("100%.ics", ".ics"),
            Some(("100-.ics".into(), true))
        );
        let rows = [Ok((
            "a b.ics".to_owned(),
            b"BEGIN:VCALENDAR".to_vec(),
            None,
        ))];
        let (_, exact) = import_items(
            rows.into_iter(),
            dir.path(),
            ".ics",
            &mut imported,
            &mut skipped,
            &mut over,
        );
        assert!(!exact);
        assert!(dir.path().join("a-b.ics").exists());
    }

    #[test]
    fn php_unserialize_reads_preferences_and_refuses_malformed_input() {
        let prefs =
            br#"a:3:{s:8:"timezone";s:4:"auto";s:5:"flags";a:2:{i:0;b:1;i:1;d:0.5;}s:1:"n";N;}"#;
        let value = php_unserialize(prefs).unwrap();
        assert_eq!(value.get("timezone").and_then(Php::str), Some("auto"));
        assert_eq!(
            value.get("flags"),
            Some(&Php::Array(vec![
                (Php::Int(0), Php::Bool(true)),
                (Php::Int(1), Php::Float)
            ]))
        );
        // Byte lengths, not characters.
        assert_eq!(
            php_unserialize("s:2:\"é\";".as_bytes()),
            Some(Php::Str("é".into()))
        );
        for bad in [
            &b"s:99:\"short\";"[..],
            b"a:1000000000:{i:0;i:1;}",
            b"O:8:\"stdClass\":0:{}",
            b"a:1:{i:0;",
            b"i:x;",
            b"s:-1:\"\";",
            b"",
        ] {
            assert_eq!(
                php_unserialize(bad),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let deep = "a:1:{i:0;".repeat(40) + "N;" + &"}".repeat(40);
        assert_eq!(php_unserialize(deep.as_bytes()), None);
    }

    #[test]
    fn html_signatures_become_text() {
        assert_eq!(
            html_to_text("<p>Ann &amp; Co<br/>Tel. &lt;1&gt;</p><div>x&nbsp;y</div>"),
            "Ann & Co\nTel. <1>\n\nx y"
        );
        assert_eq!(html_to_text("a <b>bold</b> <unclosed"), "a bold");
    }

    fn roundcube_fixture(dir: &Path) -> Connection {
        let db = Connection::open(dir.join("roundcube.db")).unwrap();
        db.execute_batch(
            r#"CREATE TABLE users (user_id INTEGER PRIMARY KEY, username TEXT, preferences TEXT);
             CREATE TABLE identities (identity_id INTEGER PRIMARY KEY, user_id INTEGER, del INTEGER,
               standard INTEGER, name TEXT, organization TEXT, email TEXT, "reply-to" TEXT, bcc TEXT,
               signature TEXT, html_signature INTEGER);
             CREATE TABLE responses (response_id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT,
               data TEXT, is_html INTEGER, del INTEGER);
             INSERT INTO users VALUES (1, 'Ann@Example.com', 'a:1:{s:8:"timezone";s:4:"auto";}');
             INSERT INTO users VALUES (2, 'bob@example.com',
               'a:2:{s:10:"htmleditor";i:1;s:17:"compose_responses";a:2:{i:0;a:3:{s:4:"name";s:6:"Thanks";s:4:"text";s:10:"Thank you!";s:3:"key";s:8:"abcd1234";}i:1;a:1:{s:4:"name";s:4:"Oops";}}}');
             INSERT INTO users VALUES (3, 'carol@example.com', 'not serialized');
             INSERT INTO identities VALUES (1, 1, 0, 0, 'Ann Alias', '', 'info@example.com', '', '', 'alias sig', 0);
             INSERT INTO identities VALUES (2, 1, 0, 1, 'Ann Example', 'Example Ltd', 'ann@example.com',
               'office@example.com', '', '<p>Ann</p><p>Example Ltd</p>', 1);
             INSERT INTO identities VALUES (3, 1, 1, 1, 'Deleted', '', 'ann@example.com', '', '', '', 0);
             INSERT INTO identities VALUES (4, 3, 0, 0, 'Carol "C"', '', 'carol@example.com', '', '', 'Carol', 0);
             INSERT INTO responses VALUES (1, 1, 'Meeting', 'See you at <b>10</b>', 1, 0);
             INSERT INTO responses VALUES (2, 1, 'Gone', 'x', 0, 1);
             INSERT INTO responses VALUES (3, 1, '', 'nameless', 0, 0);"#,
        )
        .unwrap();
        db
    }

    #[test]
    fn reads_default_identity_responses_and_old_compose_responses() {
        let dir = tempfile::tempdir().unwrap();
        let (users, dropped) = read_webmail_settings(&roundcube_fixture(dir.path())).unwrap();
        assert_eq!(
            users.get("ann@example.com"),
            Some(&WebmailSettings {
                display_name: "Ann Example".into(),
                signature: "Ann\n\nExample Ltd".into(),
                canned: vec![("Meeting".into(), "See you at 10".into())],
            })
        );
        assert_eq!(
            users.get("bob@example.com"),
            Some(&WebmailSettings {
                canned: vec![("Thanks".into(), "Thank you!".into())],
                ..Default::default()
            })
        );
        // A name with quotes is refused by rmail; the signature still comes along.
        assert_eq!(
            users.get("carol@example.com"),
            Some(&WebmailSettings {
                signature: "Carol".into(),
                ..Default::default()
            })
        );
        assert_eq!(
            dropped,
            WebmailDropped {
                identities: 1,
                identity_fields: 3,
                responses: 2,
                unreadable_prefs: 1,
                prefs: ["htmleditor", "timezone"].map(String::from).into(),
            }
        );
    }

    #[test]
    fn merging_webmail_settings_keeps_rmail_values_and_is_idempotent() {
        let legacy = WebmailSettings {
            display_name: "Ann Example".into(),
            signature: "Ann".into(),
            canned: vec![
                ("Thanks".into(), "Thank you!".into()),
                ("Meeting".into(), "10".into()),
            ],
        };
        let mut prefs = serde_json::json!({
            "display_name": "Ann (rmail)",
            "signature": "",
            "pgp_public_key": "KEY",
            "canned": [{ "name": "Thanks", "text": "rmail text" }],
        });
        assert!(merge_webmail_settings(&mut prefs, &legacy));
        assert_eq!(
            prefs,
            serde_json::json!({
                "display_name": "Ann (rmail)",
                "signature": "Ann",
                "pgp_public_key": "KEY",
                "canned": [
                    { "name": "Thanks", "text": "rmail text" },
                    { "name": "Meeting", "text": "10" },
                ],
            })
        );
        assert!(!merge_webmail_settings(&mut prefs, &legacy));
        let mut empty = serde_json::Value::Null;
        assert!(merge_webmail_settings(&mut empty, &legacy));
        assert_eq!(empty["display_name"], "Ann Example");
        assert_eq!(empty["canned"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_copy_with_changes_left_in_its_wal_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        // immutable=1 does not read the -wal file: the row is not visible.
        let rows: i64 = open_immutable(&path)
            .unwrap()
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        assert!(open(&path).unwrap_err().contains("-wal"));
        drop(writer); // checkpoints and removes the -wal file
        assert!(open(&path).unwrap().is_some());
        // A hot rollback journal (copy taken mid transaction) is refused too;
        // an empty one is left over from a finished transaction.
        let mut journal = path.as_os_str().to_owned();
        journal.push("-journal");
        std::fs::write(&journal, b"").unwrap();
        assert!(open(&path).unwrap().is_some());
        std::fs::write(&journal, b"x").unwrap();
        let refused = open(&path).unwrap_err();
        assert!(
            refused.contains("-journal") && refused.contains("host"),
            "{refused}"
        );
    }
}
