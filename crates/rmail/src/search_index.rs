//! Per-account full-text index for webmail search (SQLite FTS5).
//!
//! One file per account, [`INDEX_FILE`] in that account's own Maildir, mode
//! 0600: it holds the account's own mail only (never a shared mailbox) and
//! goes wherever the Maildir goes. Contentless (`content=''`): the mail
//! text is not stored again, only the word index. It is a cache: it is
//! grown by searches and left out of backups and quota. If SQLite cannot
//! use it, mail is scanned instead; a maintenance procedure may rebuild
//! the cache after all instances that use the Maildir have stopped.
//! It yields `(folder, UID)` only; every hit is re-read from the mailbox.
//!
//! Text goes in folded (webmail `fold`) and the tokenizer does not fold
//! again, so index and scan agree on case and accents; a term matches the
//! start of a word (token prefix), as the scan's `has_word` does.

use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// The index file in the account's Maildir (with `-journal` while writing).
pub const INDEX_FILE: &str = "rmail-search.db";
/// Past this size the index takes no more mail (the rest is scanned).
const INDEX_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Bump when the schema or the folding changes. An incompatible file is
/// left intact while other instances may still use it.
const SCHEMA: i64 = 1;

/// Whether a file name is the index or its journal (backup and quota skip it).
pub fn is_index_file(name: &str) -> bool {
    name.strip_prefix(INDEX_FILE)
        .is_some_and(|rest| rest.is_empty() || rest == "-journal")
}

/// One message's searchable fields, folded.
#[derive(Debug, Default)]
pub struct Doc {
    pub from: String,
    /// To and Cc.
    pub to: String,
    pub subject: String,
    pub text: String,
    /// Text attachments and forwarded messages.
    pub attached: String,
    /// The reading pane would list an attachment (`has:attachment`).
    pub attachment: bool,
}

pub struct SearchIndex {
    conn: Connection,
    path: PathBuf,
    /// At [`INDEX_MAX_BYTES`]: no more additions.
    full: bool,
    /// Set by [`Self::fail`] so `Drop` leaves uncommitted work rolled back.
    failed: bool,
}

impl SearchIndex {
    /// Open or create the index. On failure, return `None` so search scans
    /// the mailbox. Never unlink the database or journal while serving:
    /// another process may still have the same database open.
    pub fn open(maildir: &Path) -> Option<Self> {
        let path = maildir.join(INDEX_FILE);
        match Self::try_open(&path) {
            Ok(index) => Some(index),
            Err(error) if is_busy(&error) => None,
            Err(error) => {
                eprintln!(
                    "search index {}: {error}; using uncached search",
                    path.display()
                );
                None
            }
        }
    }

    fn try_open(path: &Path) -> rusqlite::Result<Self> {
        if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        create_private(path);
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(2))?;
        // No WAL: instances may share /data over a network file system.
        conn.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
        conn.execute_batch("PRAGMA synchronous = NORMAL")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA {
            if version != 0 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 CREATE TABLE IF NOT EXISTS folders (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                     validity INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS msgs (id INTEGER PRIMARY KEY, folder INTEGER NOT NULL,
                     uid INTEGER NOT NULL, attachment INTEGER NOT NULL, UNIQUE (folder, uid));
                 CREATE VIRTUAL TABLE IF NOT EXISTS text USING fts5 (sender, recipients, subject, body,
                     attached, content = '', contentless_delete = 1,
                     tokenize = 'unicode61 remove_diacritics 0');
                 PRAGMA user_version = {SCHEMA};
                 COMMIT;"
            ))?;
        }
        // Integrity of the tables this module wrote: a mangled file fails here.
        conn.query_row("SELECT count(*) FROM msgs", [], |row| row.get::<_, i64>(0))?;
        let full = std::fs::metadata(path).is_ok_and(|m| m.len() >= INDEX_MAX_BYTES);
        conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Self {
            conn,
            path: path.to_owned(),
            full,
            failed: false,
        })
    }

    /// Bring `folder` in step with the mailbox (`uids`, `validity`) and
    /// return the UIDs it covers, each with whether it has an attachment.
    /// A changed UIDVALIDITY empties it; expunged messages leave it.
    pub fn sync_folder(
        &mut self,
        folder: &str,
        validity: u32,
        uids: &HashSet<u32>,
    ) -> rusqlite::Result<HashMap<u32, bool>> {
        let known: Option<(i64, u32)> = self
            .conn
            .query_row(
                "SELECT id, validity FROM folders WHERE name = ?1",
                [folder],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                error => Err(error),
            })?;
        let id = match known {
            Some((id, known)) if known == validity => id,
            Some((id, _)) => {
                self.drop_folder(id)?;
                self.new_folder(folder, validity)?
            }
            None => self.new_folder(folder, validity)?,
        };
        let mut covered = HashMap::new();
        let mut gone = Vec::new();
        {
            let mut rows = self
                .conn
                .prepare_cached("SELECT id, uid, attachment FROM msgs WHERE folder = ?1")?;
            let mut rows = rows.query([id])?;
            while let Some(row) = rows.next()? {
                let uid: u32 = row.get(1)?;
                if uids.contains(&uid) {
                    covered.insert(uid, row.get::<_, bool>(2)?);
                } else {
                    gone.push(row.get::<_, i64>(0)?);
                }
            }
        }
        for row in gone {
            self.conn
                .execute("DELETE FROM text WHERE rowid = ?1", [row])?;
            self.conn.execute("DELETE FROM msgs WHERE id = ?1", [row])?;
        }
        Ok(covered)
    }

    /// Forget folders the account no longer has (renamed, deleted).
    pub fn keep_folders(&mut self, names: &HashSet<String>) -> rusqlite::Result<()> {
        let mut stale = Vec::new();
        {
            let mut rows = self.conn.prepare("SELECT id, name FROM folders")?;
            let mut rows = rows.query([])?;
            while let Some(row) = rows.next()? {
                if !names.contains(&row.get::<_, String>(1)?) {
                    stale.push(row.get::<_, i64>(0)?);
                }
            }
        }
        for id in stale {
            self.drop_folder(id)?;
        }
        Ok(())
    }

    /// Whether more mail may go in.
    pub fn has_room(&self) -> bool {
        !self.full
    }

    /// Add one message (folder already [`Self::sync_folder`]ed).
    pub fn add(&mut self, folder: &str, uid: u32, doc: &Doc) -> rusqlite::Result<()> {
        let id: i64 =
            self.conn
                .query_row("SELECT id FROM folders WHERE name = ?1", [folder], |row| {
                    row.get(0)
                })?;
        self.conn.execute(
            "INSERT OR REPLACE INTO msgs (folder, uid, attachment) VALUES (?1, ?2, ?3)",
            params![id, uid, doc.attachment],
        )?;
        let row = self.conn.last_insert_rowid();
        self.conn.execute(
            "INSERT OR REPLACE INTO text (rowid, sender, recipients, subject, body, attached)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![row, doc.from, doc.to, doc.subject, doc.text, doc.attached],
        )?;
        Ok(())
    }

    /// `(folder, UID)` of every covered message matching an FTS5 query
    /// built by [`query`].
    pub fn matching(&self, query: &str) -> rusqlite::Result<HashSet<(String, u32)>> {
        let mut statement = self.conn.prepare(
            "SELECT folders.name, msgs.uid FROM text
             JOIN msgs ON msgs.id = text.rowid JOIN folders ON folders.id = msgs.folder
             WHERE text MATCH ?1",
        )?;
        let rows = statement.query_map([query], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    }

    /// Drop this connection after an error, rolling back uncommitted writes
    /// so partial rows never poison the cache. The caller falls back to scanning.
    pub fn fail(mut self, error: &rusqlite::Error) {
        self.failed = true;
        let _ = self.conn.execute_batch("ROLLBACK");
        if !is_busy(error) {
            eprintln!(
                "search index {}: {error}; using uncached search",
                self.path.display()
            );
        }
    }

    fn new_folder(&self, name: &str, validity: u32) -> rusqlite::Result<i64> {
        self.conn.execute(
            "INSERT INTO folders (name, validity) VALUES (?1, ?2)",
            params![name, validity],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn drop_folder(&self, id: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM text WHERE rowid IN (SELECT id FROM msgs WHERE folder = ?1)",
            [id],
        )?;
        self.conn
            .execute("DELETE FROM msgs WHERE folder = ?1", [id])?;
        self.conn
            .execute("DELETE FROM folders WHERE id = ?1", [id])?;
        Ok(())
    }
}

impl Drop for SearchIndex {
    /// What this search added is kept, even when it stopped early, unless `fail()` rolled it back.
    fn drop(&mut self) {
        if !self.failed {
            let _ = self.conn.execute_batch("COMMIT");
        }
    }
}

/// What the index can make of a query's text terms.
#[derive(Debug, PartialEq, Eq)]
pub enum Query {
    /// A term it cannot answer as the scan would (no word in it, or a
    /// script written without spaces, which the scan matches inside words).
    Unusable,
    /// No text terms: all covered mail passes.
    NoText,
    /// FTS5 queries: every term anywhere, and every term outside text
    /// attachments (a hit only in the first is marked `in_attachment`).
    Text { all: String, outside: String },
}

/// The [`Query`] for these terms. Terms go in quoted (`"` doubled), so no
/// user text is FTS5 syntax.
pub fn query(
    from: &[String],
    to: &[String],
    subject: &[String],
    body: &[String],
    words: &[String],
) -> Query {
    let mut anywhere = Vec::new();
    let mut outside = Vec::new();
    let groups: [(&[String], &str, &str); 5] = [
        (from, "sender", "sender"),
        (to, "recipients", "recipients"),
        (subject, "subject", "subject"),
        (body, "{body attached}", "body"),
        (
            words,
            "{sender recipients subject body attached}",
            "{sender recipients subject body}",
        ),
    ];
    for (terms, all_columns, plain_columns) in groups {
        for term in terms {
            if !term.chars().any(char::is_alphanumeric)
                || term.chars().any(crate::webmail::unspaced)
            {
                return Query::Unusable;
            }
            let phrase = format!("\"{}\" *", term.replace('"', "\"\""));
            anywhere.push(format!("{all_columns} : {phrase}"));
            outside.push(format!("{plain_columns} : {phrase}"));
        }
    }
    if anywhere.is_empty() {
        return Query::NoText;
    }
    Query::Text {
        all: anywhere.join(" AND "),
        outside: outside.join(" AND "),
    }
}

fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// Create the file readable by its owner only, before SQLite opens it.
fn create_private(path: &Path) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let _ = options.open(path);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(subject: &str, text: &str) -> Doc {
        Doc {
            from: "bob <bob@example.org>".into(),
            subject: subject.into(),
            text: text.into(),
            ..Doc::default()
        }
    }

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn adds_matches_and_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = SearchIndex::open(dir.path()).unwrap();
        let uids: HashSet<u32> = [1, 2].into();
        assert!(index.sync_folder("INBOX", 7, &uids).unwrap().is_empty());
        index
            .add("INBOX", 1, &doc("weekly report", "the walrus"))
            .unwrap();
        index
            .add("INBOX", 2, &doc("invoice", "see attached"))
            .unwrap();
        let find = |index: &SearchIndex, w: &[&str]| {
            let Query::Text { all, .. } = query(&[], &[], &[], &[], &words(w)) else {
                panic!("{w:?}")
            };
            let mut uids: Vec<u32> = index
                .matching(&all)
                .unwrap()
                .into_iter()
                .map(|h| h.1)
                .collect();
            uids.sort_unstable();
            uids
        };
        assert_eq!(find(&index, &["repo"]), [1], "word prefix");
        assert_eq!(
            find(&index, &["port"]),
            Vec::<u32>::new(),
            "not inside a word"
        );
        assert_eq!(find(&index, &["weekly report"]), [1], "phrase");
        assert_eq!(find(&index, &["report weekly"]), Vec::<u32>::new());
        assert_eq!(find(&index, &["bob@example.org"]), [1, 2]);
        // User text is never FTS5 syntax.
        for odd in [
            "a\"b",
            "x*",
            "NEAR",
            "sender:x",
            "-walrus",
            "walrus OR invoice",
        ] {
            let Query::Text { all, outside } = query(&[], &[], &[], &[], &words(&[odd])) else {
                panic!("{odd}")
            };
            index.matching(&all).unwrap();
            index.matching(&outside).unwrap();
        }
        assert_eq!(query(&[], &[], &[], &[], &words(&["@"])), Query::Unusable);
        assert_eq!(
            query(&[], &[], &[], &[], &words(&["会议"])),
            Query::Unusable
        );
        assert_eq!(query(&[], &[], &[], &[], &[]), Query::NoText);
        // Expunged messages leave; a new UIDVALIDITY empties the folder.
        let covered = index.sync_folder("INBOX", 7, &[2].into()).unwrap();
        assert_eq!(covered, HashMap::from([(2, false)]));
        assert_eq!(find(&index, &["walrus"]), Vec::<u32>::new());
        assert!(
            index
                .sync_folder("INBOX", 8, &[2].into())
                .unwrap()
                .is_empty()
        );
        index.keep_folders(&HashSet::new()).unwrap();
        drop(index);
        // Kept across opens; the file is the owner's only.
        let mut index = SearchIndex::open(dir.path()).unwrap();
        assert!(
            index
                .sync_folder("Archive", 1, &[1].into())
                .unwrap()
                .is_empty()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(INDEX_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(is_index_file("rmail-search.db") && is_index_file("rmail-search.db-journal"));
        assert!(!is_index_file("rmail-search.dbx"));
    }

    #[test]
    fn unavailable_index_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(INDEX_FILE);
        let invalid = b"not a database at all";
        std::fs::write(&path, invalid).unwrap();
        assert!(SearchIndex::open(dir.path()).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), invalid);
    }

    #[test]
    fn fail_rolls_back_uncommitted_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = SearchIndex::open(dir.path()).unwrap();
        let uids: HashSet<u32> = [1].into();
        index.sync_folder("INBOX", 7, &uids).unwrap();
        index
            .add("INBOX", 1, &doc("partial", "should roll back"))
            .unwrap();
        index.fail(&rusqlite::Error::InvalidQuery);
        let mut reopened = SearchIndex::open(dir.path()).unwrap();
        assert!(reopened.sync_folder("INBOX", 7, &uids).unwrap().is_empty());
    }

    #[test]
    fn index_generation_used_by_another_connection_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let index = SearchIndex::open(dir.path()).unwrap();
        let path = dir.path().join(INDEX_FILE);
        let peer = Connection::open(&path).unwrap();
        index.fail(&rusqlite::Error::InvalidQuery);
        assert!(path.exists());
        peer.pragma_update(None, "user_version", SCHEMA + 1)
            .unwrap();
        assert!(SearchIndex::open(dir.path()).is_none());
        let current = Connection::open(&path).unwrap();
        let version: i64 = current
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA + 1);
    }
}
