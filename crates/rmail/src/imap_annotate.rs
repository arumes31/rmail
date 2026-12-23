//! IMAP ANNOTATE-EXPERIMENT-1 (RFC 5257) per-message annotations.
//!
//! Values live in PostgreSQL (`rmail.imap_annotations`), keyed by the
//! Maildir owner, the stored mailbox name, its UIDVALIDITY and the UID, so a
//! recreated folder (new UIDVALIDITY) never inherits old values. `.priv`
//! values belong to one user (`viewer`), `.shared` ones have viewer `''`.
//! Expunges, folder DELETE/RENAME, COPY and MOVE through
//! [`crate::user_mailbox::UserMailbox`] (IMAP, webmail, JMAP, ActiveSync)
//! keep the rows in step; values of messages cleanup removed are
//! dropped when an IMAP session next lists that folder. A write gives its
//! messages a fresh MODSEQ ([`crate::modseq::touch`]). Shared mailboxes keep
//! their values under the owner's address, `.priv` ones under each reader.
//!
//! Every write takes a fresh `changed` value from one sequence, so a poll
//! comparing [`Versions`] sees each change (NOTIFY AnnotationChange).
//! [`AnnotationStore::Memory`] is the same contract for the in-memory test
//! backend.

use std::collections::BTreeMap;

use crate::imap::MailboxError;

/// Largest value (advertised as `[ANNOTATIONS 65536]`).
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Values (entry and `.priv`/`.shared`) one message may hold.
pub const MAX_PER_MESSAGE: usize = 64;
/// Value bytes and values one owner's mailboxes may hold in all, so a STORE
/// over many messages cannot fill the database.
pub const MAX_OWNER_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OWNER_VALUES: usize = 100_000;
/// Longest entry name.
pub const MAX_ENTRY_BYTES: usize = 256;
/// Rows one read returns at most.
const MAX_ROWS: i64 = 200_000;

/// One value the user can read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    pub uid: u32,
    pub entry: String,
    /// `.shared` (else `.priv` of the signed-in user).
    pub shared: bool,
    pub value: Vec<u8>,
}

/// One STORE/APPEND change; `value` `None` (NIL) removes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationWrite {
    pub entry: String,
    pub shared: bool,
    pub value: Option<Vec<u8>>,
}

/// `(mailbox, UIDVALIDITY, UID, entry, shared)` -> change counter.
pub type Versions = BTreeMap<(String, u32, u32, String, bool), i64>;

/// RFC 5257 3.2 entry name: `/` then printable ASCII, no wildcard, empty
/// component or trailing `/`; `/flags` is reserved (3.5).
pub fn valid_entry(name: &str) -> bool {
    name.len() > 1
        && name.len() <= MAX_ENTRY_BYTES
        && name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("//")
        && name != "/flags"
        && !name.starts_with("/flags/")
        && name
            .bytes()
            .all(|b| atom_byte(b) && !matches!(b, b'*' | b'%'))
}

/// A byte an entry name may hold: responses send names as atoms.
pub fn atom_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'(' | b')' | b'{')
}

/// `(owner, mailbox, UIDVALIDITY, UID, entry, viewer)`.
type MemoryKey = (String, String, u32, u32, String, String);

#[derive(Debug, Clone)]
pub enum AnnotationStore {
    Memory {
        rows: BTreeMap<MemoryKey, (Vec<u8>, i64)>,
        clock: i64,
    },
    Postgres {
        pool: sqlx::PgPool,
        /// Sessions run on blocking threads; queries run on this runtime.
        runtime: Bridge,
    },
}

/// Runs store queries from synchronous mailbox code: IMAP and ActiveSync
/// call on blocking threads, webmail and JMAP from async handlers.
#[derive(Debug, Clone)]
pub struct Bridge(tokio::runtime::Handle);

impl Bridge {
    fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        use tokio::runtime::{Handle, RuntimeFlavor};
        match Handle::try_current() {
            // Hands an async worker's other tasks off first; on a blocking
            // thread it just runs the closure.
            Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.0.block_on(future))
            }
            _ => self.0.block_on(future),
        }
    }
}

fn unavailable<E: std::fmt::Display>(error: E) -> MailboxError {
    eprintln!("imap: annotation store: {error}");
    MailboxError::Unavailable
}

fn uids64(uids: &[u32]) -> Vec<i64> {
    uids.iter().map(|&uid| i64::from(uid)).collect()
}

fn viewer_of(viewer: &str, shared: bool) -> &str {
    if shared { "" } else { viewer }
}

impl AnnotationStore {
    pub fn memory() -> Self {
        Self::Memory {
            rows: BTreeMap::new(),
            clock: 0,
        }
    }

    pub fn postgres(pool: sqlx::PgPool, runtime: tokio::runtime::Handle) -> Self {
        Self::Postgres {
            pool,
            runtime: Bridge(runtime),
        }
    }

    /// The values of `uids` (`None`: all) `viewer` may read.
    pub fn get(
        &self,
        owner: &str,
        viewer: &str,
        mailbox: &str,
        validity: u32,
        uids: Option<&[u32]>,
    ) -> Result<Vec<Annotation>, MailboxError> {
        match self {
            Self::Memory { rows, .. } => Ok(rows
                .iter()
                .filter(|((o, m, v, uid, _, who), _)| {
                    o == owner
                        && m == mailbox
                        && *v == validity
                        && (who.is_empty() || who == viewer)
                        && uids.is_none_or(|uids| uids.contains(uid))
                })
                .map(|((_, _, _, uid, entry, who), (value, _))| Annotation {
                    uid: *uid,
                    entry: entry.clone(),
                    shared: who.is_empty(),
                    value: value.clone(),
                })
                .collect()),
            Self::Postgres { pool, runtime } => {
                let rows: Vec<(i64, String, bool, Vec<u8>)> = runtime
                    .block_on(
                        sqlx::query_as(
                            "SELECT uid, entry, viewer = '', value FROM rmail.imap_annotations
                             WHERE owner = $1 AND mailbox = $2 AND uidvalidity = $3
                               AND (viewer = '' OR viewer = $4)
                               AND ($5::bigint[] IS NULL OR uid = ANY($5))
                             ORDER BY uid, entry, viewer LIMIT $6",
                        )
                        .bind(owner)
                        .bind(mailbox)
                        .bind(i64::from(validity))
                        .bind(viewer)
                        .bind(uids.map(uids64))
                        .bind(MAX_ROWS)
                        .fetch_all(pool),
                    )
                    .map_err(unavailable)?;
                Ok(rows
                    .into_iter()
                    .filter_map(|(uid, entry, shared, value)| {
                        Some(Annotation {
                            uid: u32::try_from(uid).ok()?,
                            entry,
                            shared,
                            value,
                        })
                    })
                    .collect())
            }
        }
    }

    /// Apply `writes` to every message of `uids`, all or nothing; `Limit`
    /// (ANNOTATE TOOMANY) when a message would hold more than
    /// [`MAX_PER_MESSAGE`] values.
    #[allow(clippy::too_many_arguments)]
    pub fn set(
        &mut self,
        owner: &str,
        viewer: &str,
        mailbox: &str,
        validity: u32,
        uids: &[u32],
        writes: &[AnnotationWrite],
    ) -> Result<(), MailboxError> {
        let mut uids = uids.to_vec();
        uids.sort_unstable();
        uids.dedup();
        let uids = &uids[..];
        // Refused before anything is written when the request alone is too big.
        let adds = writes.iter().filter_map(|w| w.value.as_ref());
        let (values, bytes) = adds.fold((0usize, 0usize), |(n, b), v| (n + 1, b + v.len()));
        if values.saturating_mul(uids.len()) > MAX_OWNER_VALUES
            || bytes.saturating_mul(uids.len()) > MAX_OWNER_BYTES
        {
            return Err(MailboxError::Limit);
        }
        match self {
            Self::Memory { rows, clock } => {
                let mut next = rows.clone();
                for &uid in uids {
                    for write in writes {
                        let key = (
                            owner.to_owned(),
                            mailbox.to_owned(),
                            validity,
                            uid,
                            write.entry.clone(),
                            viewer_of(viewer, write.shared).to_owned(),
                        );
                        match &write.value {
                            Some(value) => {
                                *clock += 1;
                                next.insert(key, (value.clone(), *clock));
                            }
                            None => {
                                next.remove(&key);
                            }
                        }
                    }
                    let held = next
                        .keys()
                        .filter(|(o, m, v, u, _, _)| {
                            o == owner && m == mailbox && *v == validity && *u == uid
                        })
                        .count();
                    if held > MAX_PER_MESSAGE {
                        return Err(MailboxError::Limit);
                    }
                }
                if values > 0 {
                    let owned = next.iter().filter(|((o, ..), _)| o == owner);
                    let (count, size) =
                        owned.fold((0usize, 0usize), |(n, b), (_, (v, _))| (n + 1, b + v.len()));
                    if count > MAX_OWNER_VALUES || size > MAX_OWNER_BYTES {
                        return Err(MailboxError::Limit);
                    }
                }
                *rows = next;
                Ok(())
            }
            Self::Postgres { pool, runtime } => runtime.block_on(async {
                let ids = uids64(uids);
                let mut tx = pool.begin().await.map_err(unavailable)?;
                // Lock before writes so concurrent STOREs on one owner cannot deadlock.
                sqlx::query(
                    "SELECT pg_catalog.pg_advisory_xact_lock(1919770979, pg_catalog.hashtext($1))",
                )
                .bind(owner)
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                for write in writes {
                    let who = viewer_of(viewer, write.shared);
                    let query = match &write.value {
                        Some(value) => sqlx::query(
                            "INSERT INTO rmail.imap_annotations
                                (owner, mailbox, uidvalidity, uid, entry, viewer, value)
                             SELECT $1, $2, $3, u, $5, $6, $7 FROM unnest($4::bigint[]) u
                             ON CONFLICT (owner, mailbox, uidvalidity, uid, entry, viewer)
                             DO UPDATE SET value = EXCLUDED.value,
                                changed = nextval('rmail.imap_annotation_change_seq')",
                        )
                        .bind(owner)
                        .bind(mailbox)
                        .bind(i64::from(validity))
                        .bind(&ids)
                        .bind(&write.entry)
                        .bind(who)
                        .bind(value),
                        None => sqlx::query(
                            "DELETE FROM rmail.imap_annotations
                             WHERE owner = $1 AND mailbox = $2 AND uidvalidity = $3
                               AND uid = ANY($4) AND entry = $5 AND viewer = $6",
                        )
                        .bind(owner)
                        .bind(mailbox)
                        .bind(i64::from(validity))
                        .bind(&ids)
                        .bind(&write.entry)
                        .bind(who),
                    };
                    query.execute(&mut *tx).await.map_err(unavailable)?;
                }
                let over: Option<i64> = sqlx::query_scalar(
                    "SELECT uid FROM rmail.imap_annotations
                     WHERE owner = $1 AND mailbox = $2 AND uidvalidity = $3 AND uid = ANY($4)
                     GROUP BY uid HAVING count(*) > $5 LIMIT 1",
                )
                .bind(owner)
                .bind(mailbox)
                .bind(i64::from(validity))
                .bind(&ids)
                .bind(MAX_PER_MESSAGE as i64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(unavailable)?;
                if over.is_some() {
                    return Err(MailboxError::Limit);
                }
                if values > 0 {
                    let (count, size): (i64, i64) = sqlx::query_as(
                        "SELECT count(*), coalesce(sum(octet_length(value)), 0)::bigint
                         FROM rmail.imap_annotations WHERE owner = $1",
                    )
                    .bind(owner)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(unavailable)?;
                    if count > MAX_OWNER_VALUES as i64 || size > MAX_OWNER_BYTES as i64 {
                        return Err(MailboxError::Limit);
                    }
                }
                tx.commit().await.map_err(unavailable)
            }),
        }
    }

    /// Forget the values of expunged messages.
    pub fn expunge(
        &mut self,
        owner: &str,
        mailbox: &str,
        validity: u32,
        uids: &[u32],
    ) -> Result<(), MailboxError> {
        match self {
            Self::Memory { rows, .. } => {
                rows.retain(|(o, m, v, uid, _, _), _| {
                    !(o == owner && m == mailbox && *v == validity && uids.contains(uid))
                });
                Ok(())
            }
            Self::Postgres { pool, runtime } => runtime
                .block_on(
                    sqlx::query(
                        "DELETE FROM rmail.imap_annotations
                         WHERE owner = $1 AND mailbox = $2 AND uidvalidity = $3 AND uid = ANY($4)",
                    )
                    .bind(owner)
                    .bind(mailbox)
                    .bind(i64::from(validity))
                    .bind(uids64(uids))
                    .execute(&*pool),
                )
                .map(drop)
                .map_err(unavailable),
        }
    }

    /// Forget every value of a deleted mailbox (its children stay).
    pub fn delete_mailbox(&mut self, owner: &str, mailbox: &str) -> Result<(), MailboxError> {
        match self {
            Self::Memory { rows, .. } => {
                rows.retain(|(o, m, ..), _| !(o == owner && m == mailbox));
                Ok(())
            }
            Self::Postgres { pool, runtime } => runtime
                .block_on(
                    sqlx::query(
                        "DELETE FROM rmail.imap_annotations WHERE owner = $1 AND mailbox = $2",
                    )
                    .bind(owner)
                    .bind(mailbox)
                    .execute(&*pool),
                )
                .map(drop)
                .map_err(unavailable),
        }
    }

    /// Follow a RENAME of `from` (and its children below `delimiter`).
    pub fn rename(
        &mut self,
        owner: &str,
        from: &str,
        to: &str,
        delimiter: char,
    ) -> Result<(), MailboxError> {
        let moved = |name: &str| -> Option<String> {
            if name == from {
                return Some(to.to_owned());
            }
            let rest = name.strip_prefix(from)?.strip_prefix(delimiter)?;
            Some(format!("{to}{delimiter}{rest}"))
        };
        match self {
            Self::Memory { rows, .. } => {
                let old = std::mem::take(rows);
                for ((o, m, v, uid, entry, who), value) in old {
                    let m = if o == owner {
                        moved(&m).unwrap_or(m)
                    } else {
                        m
                    };
                    rows.insert((o, m, v, uid, entry, who), value);
                }
                Ok(())
            }
            Self::Postgres { pool, runtime } => runtime.block_on(async {
                let below = |name: &str| format!("{name}{delimiter}");
                let mut tx = pool.begin().await.map_err(unavailable)?;
                sqlx::query(
                    "SELECT pg_catalog.pg_advisory_xact_lock(1919770979, pg_catalog.hashtext($1))",
                )
                .bind(owner)
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                // Rows left by a deleted folder of the new name go first,
                // excluding the subtree being moved (e.g. RENAME A.B A).
                sqlx::query(
                    "DELETE FROM rmail.imap_annotations
                     WHERE owner = $1 AND (mailbox = $2 OR starts_with(mailbox, $3))
                       AND NOT (mailbox = $4 OR starts_with(mailbox, $5))",
                )
                .bind(owner)
                .bind(to)
                .bind(below(to))
                .bind(from)
                .bind(below(from))
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                sqlx::query(
                    "UPDATE rmail.imap_annotations
                     SET mailbox = $3 || substr(mailbox, char_length($2) + 1)
                     WHERE owner = $1 AND (mailbox = $2 OR starts_with(mailbox, $4))",
                )
                .bind(owner)
                .bind(from)
                .bind(to)
                .bind(below(from))
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                tx.commit().await.map_err(unavailable)
            }),
        }
    }

    /// COPY/MOVE the values of each `(source UID, target UID)` from
    /// `(owner, mailbox, UIDVALIDITY)` to another: the shared ones and
    /// `viewer`'s private ones (RFC 5257 4.6), or every viewer's (`None`, a
    /// MOVE inside one owner's mailboxes, so share members keep theirs).
    pub fn copy(
        &mut self,
        viewer: Option<&str>,
        from: (&str, &str, u32),
        to: (&str, &str, u32),
        pairs: &[(u32, u32)],
    ) -> Result<(), MailboxError> {
        match self {
            Self::Memory { rows, clock } => {
                let mut copies = Vec::new();
                for ((o, m, v, uid, entry, who), (value, _)) in rows.iter() {
                    if o != from.0
                        || m != from.1
                        || *v != from.2
                        || !(who.is_empty() || viewer.is_none_or(|viewer| who == viewer))
                    {
                        continue;
                    }
                    for &(source, target) in pairs {
                        if source == *uid {
                            let key = (
                                to.0.to_owned(),
                                to.1.to_owned(),
                                to.2,
                                target,
                                entry.clone(),
                                who.clone(),
                            );
                            copies.push((key, value.clone()));
                        }
                    }
                }
                let mut next = rows.clone();
                let mut next_clock = *clock;
                for (key, value) in copies {
                    next_clock += 1;
                    next.insert(key, (value, next_clock));
                }
                let (count, size) = next
                    .iter()
                    .filter(|((o, ..), _)| o == to.0)
                    .fold((0usize, 0usize), |(n, b), (_, (v, _))| (n + 1, b + v.len()));
                if count > MAX_OWNER_VALUES || size > MAX_OWNER_BYTES {
                    return Err(MailboxError::Limit);
                }
                *clock = next_clock;
                *rows = next;
                Ok(())
            }
            Self::Postgres { pool, runtime } => {
                let (sources, targets): (Vec<u32>, Vec<u32>) = pairs.iter().copied().unzip();
                runtime.block_on(async {
                    let mut tx = pool.begin().await.map_err(unavailable)?;
                    sqlx::query(
                        "SELECT pg_catalog.pg_advisory_xact_lock(1919770979, pg_catalog.hashtext($1))",
                    )
                    .bind(to.0)
                    .execute(&mut *tx)
                    .await
                    .map_err(unavailable)?;
                    sqlx::query(
                        "INSERT INTO rmail.imap_annotations
                            (owner, mailbox, uidvalidity, uid, entry, viewer, value)
                         SELECT $9, $5, $6, p.target, a.entry, a.viewer, a.value
                         FROM rmail.imap_annotations a
                         JOIN unnest($7::bigint[], $8::bigint[]) AS p(source, target)
                           ON a.uid = p.source
                         WHERE a.owner = $1 AND a.mailbox = $2 AND a.uidvalidity = $3
                           AND (a.viewer = '' OR $4::text IS NULL OR a.viewer = $4)
                         ON CONFLICT (owner, mailbox, uidvalidity, uid, entry, viewer)
                         DO UPDATE SET value = EXCLUDED.value,
                            changed = nextval('rmail.imap_annotation_change_seq')",
                    )
                    .bind(from.0)
                    .bind(from.1)
                    .bind(i64::from(from.2))
                    .bind(viewer)
                    .bind(to.1)
                    .bind(i64::from(to.2))
                    .bind(uids64(&sources))
                    .bind(uids64(&targets))
                    .bind(to.0)
                    .execute(&mut *tx)
                    .await
                    .map_err(unavailable)?;
                    let (count, size): (i64, i64) = sqlx::query_as(
                        "SELECT count(*), coalesce(sum(octet_length(value)), 0)::bigint
                         FROM rmail.imap_annotations WHERE owner = $1",
                    )
                    .bind(to.0)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(unavailable)?;
                    if count > MAX_OWNER_VALUES as i64 || size > MAX_OWNER_BYTES as i64 {
                        return Err(MailboxError::Limit);
                    }
                    tx.commit().await.map_err(unavailable)
                })
            }
        }
    }

    /// The UIDs of `uids` (`None`: all) holding any value, of any viewer.
    pub fn annotated(
        &self,
        owner: &str,
        mailbox: &str,
        validity: u32,
        uids: Option<&[u32]>,
    ) -> Result<Vec<u32>, MailboxError> {
        match self {
            Self::Memory { rows, .. } => {
                let mut found: Vec<u32> = rows
                    .keys()
                    .filter(|(o, m, v, uid, ..)| {
                        o == owner
                            && m == mailbox
                            && *v == validity
                            && uids.is_none_or(|uids| uids.contains(uid))
                    })
                    .map(|(_, _, _, uid, ..)| *uid)
                    .collect();
                found.dedup();
                Ok(found)
            }
            Self::Postgres { pool, runtime } => {
                let found: Vec<i64> = runtime
                    .block_on(
                        sqlx::query_scalar(
                            "SELECT DISTINCT uid FROM rmail.imap_annotations
                             WHERE owner = $1 AND mailbox = $2 AND uidvalidity = $3
                               AND ($4::bigint[] IS NULL OR uid = ANY($4))
                             ORDER BY uid LIMIT $5",
                        )
                        .bind(owner)
                        .bind(mailbox)
                        .bind(i64::from(validity))
                        .bind(uids.map(uids64))
                        .bind(MAX_ROWS)
                        .fetch_all(pool),
                    )
                    .map_err(unavailable)?;
                Ok(found
                    .into_iter()
                    .filter_map(|uid| u32::try_from(uid).ok())
                    .collect())
            }
        }
    }

    /// Cheap change watermark `(max_changed, count)` for NOTIFY polling.
    pub fn watermark(&self, owner: &str, viewer: &str) -> Result<(i64, i64), MailboxError> {
        match self {
            Self::Memory { rows, .. } => {
                let mut max_changed = 0i64;
                let mut count = 0i64;
                for ((o, _, _, _, _, who), (_, changed)) in rows {
                    if o == owner && (who.is_empty() || who == viewer) {
                        max_changed = max_changed.max(*changed);
                        count += 1;
                    }
                }
                Ok((max_changed, count))
            }
            Self::Postgres { pool, runtime } => runtime
                .block_on(
                    sqlx::query_as(
                        "SELECT coalesce(max(changed), 0)::bigint, count(*)::bigint
                         FROM rmail.imap_annotations
                         WHERE owner = $1 AND (viewer = '' OR viewer = $2)",
                    )
                    .bind(owner)
                    .bind(viewer)
                    .fetch_one(pool),
                )
                .map_err(unavailable),
        }
    }

    /// The change counter of every value `viewer` can read in `owner`'s
    /// mailboxes.
    pub fn versions(&self, owner: &str, viewer: &str) -> Result<Versions, MailboxError> {
        match self {
            Self::Memory { rows, .. } => Ok(rows
                .iter()
                .filter(|((o, .., who), _)| o == owner && (who.is_empty() || who == viewer))
                .map(|((_, m, v, uid, entry, who), (_, changed))| {
                    (
                        (m.clone(), *v, *uid, entry.clone(), who.is_empty()),
                        *changed,
                    )
                })
                .collect()),
            Self::Postgres { pool, runtime } => {
                let rows: Vec<(String, i64, i64, String, bool, i64)> = runtime
                    .block_on(
                        sqlx::query_as(
                            "SELECT mailbox, uidvalidity, uid, entry, viewer = '', changed
                             FROM rmail.imap_annotations
                             WHERE owner = $1 AND (viewer = '' OR viewer = $2)
                             ORDER BY mailbox, uidvalidity, uid, entry, viewer LIMIT $3",
                        )
                        .bind(owner)
                        .bind(viewer)
                        .bind(MAX_ROWS)
                        .fetch_all(pool),
                    )
                    .map_err(unavailable)?;
                Ok(rows
                    .into_iter()
                    .filter_map(|(mailbox, validity, uid, entry, shared, changed)| {
                        let key = (
                            mailbox,
                            u32::try_from(validity).ok()?,
                            u32::try_from(uid).ok()?,
                            entry,
                            shared,
                        );
                        Some((key, changed))
                    })
                    .collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(entry: &str, shared: bool, value: Option<&str>) -> AnnotationWrite {
        AnnotationWrite {
            entry: entry.into(),
            shared,
            value: value.map(|v| v.as_bytes().to_vec()),
        }
    }

    #[test]
    fn entries_follow_rfc_5257_names() {
        for (name, ok) in [
            ("/comment", true),
            ("/altsubject", true),
            ("/vendor/x/y", true),
            ("/1.2/comment", true),
            ("/Comment", true),
            ("/", false),
            ("comment", false),
            ("/a//b", false),
            ("/a/", false),
            ("/a*", false),
            ("/a%", false),
            ("/a b", false),
            ("/flags", false),
            ("/flags/x", false),
        ] {
            assert_eq!(valid_entry(name), ok, "{name}");
        }
    }

    #[test]
    fn one_owner_cannot_store_more_than_the_owner_cap() {
        let mut store = AnnotationStore::memory();
        let big = "x".repeat(MAX_VALUE_BYTES);
        let full: Vec<AnnotationWrite> = (0..MAX_PER_MESSAGE)
            .map(|i| write(&format!("/e{i}"), true, Some(&big)))
            .collect();
        // One request over the cap is refused before anything is written.
        let uids: Vec<u32> = (1..=5).collect();
        assert_eq!(
            store.set("o", "ann", "INBOX", 7, &uids, &full),
            Err(MailboxError::Limit)
        );
        // Requests under the cap each, until the owner's total reaches it.
        let per_message = MAX_PER_MESSAGE * MAX_VALUE_BYTES;
        for uid in 1..=u32::try_from(MAX_OWNER_BYTES / per_message).unwrap() {
            store.set("o", "ann", "INBOX", 7, &[uid], &full).unwrap();
        }
        assert_eq!(
            store.set("o", "ann", "Work", 1, &[1], &[write("/c", true, Some("x"))]),
            Err(MailboxError::Limit)
        );
        // Another owner is not affected, and COPY into the full owner fails.
        store
            .set(
                "p",
                "ann",
                "INBOX",
                7,
                &[1],
                &[write("/c", true, Some("x"))],
            )
            .unwrap();
        assert_eq!(
            store.copy(Some("ann"), ("p", "INBOX", 7), ("o", "Work", 1), &[(1, 2)]),
            Err(MailboxError::Limit)
        );
        // Removing still works at the cap.
        store
            .set("o", "ann", "INBOX", 7, &[1], &[write("/e0", true, None)])
            .unwrap();
    }

    #[test]
    fn memory_store_keeps_private_values_per_viewer_and_bounds_messages() {
        let mut store = AnnotationStore::memory();
        store
            .set(
                "o",
                "ann",
                "INBOX",
                7,
                &[1, 2],
                &[write("/comment", false, Some("mine"))],
            )
            .unwrap();
        store
            .set(
                "o",
                "bob",
                "INBOX",
                7,
                &[1],
                &[write("/comment", true, Some("all"))],
            )
            .unwrap();
        let seen = store.get("o", "ann", "INBOX", 7, Some(&[1])).unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(store.get("o", "bob", "INBOX", 7, None).unwrap().len(), 1);
        // A stale UIDVALIDITY reads nothing.
        assert!(store.get("o", "ann", "INBOX", 8, None).unwrap().is_empty());
        let many: Vec<AnnotationWrite> = (0..MAX_PER_MESSAGE)
            .map(|i| write(&format!("/e{i}"), true, Some("v")))
            .collect();
        assert_eq!(
            store.set("o", "ann", "INBOX", 7, &[2], &many),
            Err(MailboxError::Limit)
        );
        // All or nothing.
        assert_eq!(
            store.get("o", "ann", "INBOX", 7, Some(&[2])).unwrap().len(),
            1
        );
        let before = store.versions("o", "ann").unwrap();
        store
            .copy(Some("ann"), ("o", "INBOX", 7), ("o", "Work", 9), &[(1, 5)])
            .unwrap();
        assert_eq!(store.get("o", "ann", "Work", 9, None).unwrap().len(), 2);
        // bob's private values never travel with ann's copy.
        store.rename("o", "Work", "Old", '.').unwrap();
        assert_eq!(store.get("o", "ann", "Old", 9, None).unwrap().len(), 2);
        store.expunge("o", "INBOX", 7, &[1]).unwrap();
        assert_eq!(store.get("o", "ann", "INBOX", 7, None).unwrap().len(), 1);
        store.delete_mailbox("o", "Old").unwrap();
        let after = store.versions("o", "ann").unwrap();
        assert_ne!(before, after);
        assert_eq!(after.len(), 1);
        store
            .set(
                "o",
                "ann",
                "INBOX",
                7,
                &[2],
                &[write("/comment", false, None)],
            )
            .unwrap();
        assert!(store.versions("o", "ann").unwrap().is_empty());
    }
}
