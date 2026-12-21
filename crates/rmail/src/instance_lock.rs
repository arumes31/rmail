//! One instance at a time for background loops over the shared `/data`
//! spools (queue worker, antispam scan hold): the process-local locks there
//! do not reach other instances.

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use std::time::Duration;

/// Advisory lock keys ("rmailQWK", "rmailSHK"); distinct from the authority
/// and migration keys.
pub const QUEUE_WORKER: i64 = 0x726d_6169_6c51_574b;
pub const SCAN_RETRY: i64 = 0x726d_6169_6c53_484b;

const TIMEOUT: Duration = Duration::from_secs(10);

/// `key` for the spools under `data_root`: mixed with an id kept there, so
/// only instances sharing that volume take turns. Instances on one database
/// with volumes of their own each run their own spool.
pub fn spool_key(key: i64, data_root: &std::path::Path) -> i64 {
    let path = data_root.join("instance-lock-id");
    let read = || {
        let text = std::fs::read_to_string(&path).ok()?;
        u64::from_str_radix(text.trim(), 16).ok()
    };
    let id = read().or_else(|| {
        let fresh = crate::util::random_hex(8)?;
        let temp = data_root.join(format!(".instance-lock-id.{fresh}.tmp"));
        // Stage and hard-link atomically so concurrent startups never read an empty file.
        let staged = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .and_then(|mut file| {
                std::io::Write::write_all(&mut file, fresh.as_bytes())?;
                file.sync_all()
            });
        if staged.is_ok() {
            let _ = std::fs::hard_link(&temp, &path);
        }
        let _ = std::fs::remove_file(&temp);
        read()
    });
    match id {
        Some(id) => key ^ id as i64,
        None => {
            eprintln!(
                "rmail: {} unusable: the instance lock is shared by every instance",
                path.display()
            );
            key
        }
    }
}

/// A PostgreSQL session advisory lock on a dedicated (never pooled)
/// connection kept open across cycles: the instance that took it keeps it
/// until it stops or loses the connection, which releases it.
pub struct InstanceLock {
    options: PgConnectOptions,
    key: i64,
    connection: Option<PgConnection>,
}

impl InstanceLock {
    pub fn new(options: PgConnectOptions, key: i64) -> Self {
        Self {
            options,
            key,
            connection: None,
        }
    }

    /// Whether this instance may run its next cycle: `false` while another
    /// instance holds the lock or the database is unreachable (logged).
    pub async fn acquire(&mut self) -> bool {
        if self.connection.is_none() {
            match tokio::time::timeout(TIMEOUT, PgConnection::connect_with(&self.options)).await {
                Ok(Ok(connection)) => self.connection = Some(connection),
                _ => {
                    eprintln!("rmail: instance lock {:#x}: database unreachable", self.key);
                    return false;
                }
            }
        }
        let Some(connection) = self.connection.as_mut() else {
            return false;
        };
        // Re-entrant: the holder asks again every cycle, which also proves
        // the session (and so the lock) is still alive.
        let query = sqlx::query_scalar::<_, bool>("SELECT pg_catalog.pg_try_advisory_lock($1)")
            .bind(self.key)
            .fetch_one(connection);
        match tokio::time::timeout(TIMEOUT, query).await {
            Ok(Ok(held)) => held,
            _ => {
                eprintln!("rmail: instance lock {:#x}: database unreachable", self.key);
                self.connection = None;
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_key_is_stable_per_volume_and_differs_between_volumes() {
        let one = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let key = spool_key(QUEUE_WORKER, one.path());
        assert_eq!(spool_key(QUEUE_WORKER, one.path()), key);
        assert_ne!(spool_key(QUEUE_WORKER, other.path()), key);
        assert_ne!(spool_key(SCAN_RETRY, one.path()), key);
    }
}
