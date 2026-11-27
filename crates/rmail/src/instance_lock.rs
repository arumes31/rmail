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
