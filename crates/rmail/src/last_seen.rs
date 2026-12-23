//! Last activity per mailbox (`rmail.mailbox_last_seen`, migration 49).
//!
//! Sign-in and use sites (IMAP/Sieve logins, webmail requests, SMTP
//! submission, ActiveSync) call [`touch`], which only updates an in-memory
//! map. [`flush_loop`] writes the collected entries once a minute, so each
//! mailbox costs at most one database write per minute however busy it is.
//! The admin center reads the table plus the not yet written entries.

use std::collections::HashMap;
use std::sync::Mutex;

/// Entries waiting for the next flush; more are dropped until then.
const MAX_PENDING: usize = 50_000;
const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// address -> (unix seconds, via)
static PENDING: Mutex<Option<HashMap<String, (u64, &'static str)>>> = Mutex::new(None);

/// Record that `address` (`local@domain`) was used through `via` just now.
pub fn touch(address: &str, via: &'static str) {
    touch_at(&PENDING, address, via, crate::util::unix_now());
}

fn touch_at(
    pending: &Mutex<Option<HashMap<String, (u64, &'static str)>>>,
    address: &str,
    via: &'static str,
    now: u64,
) {
    let address = address.trim().to_ascii_lowercase();
    if !(3..=320).contains(&address.len()) || !address.contains('@') {
        return;
    }
    let mut pending = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = pending.get_or_insert_with(HashMap::new);
    if map.len() >= MAX_PENDING && !map.contains_key(&address) {
        return;
    }
    map.insert(address, (now, via));
}

/// Not yet written entries (for the admin list).
pub fn pending() -> HashMap<String, (u64, &'static str)> {
    PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

fn take() -> HashMap<String, (u64, &'static str)> {
    PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .unwrap_or_default()
}

/// Write the collected entries in one statement; on failure they are kept
/// for the next attempt (newer touches win).
pub async fn flush(pool: &sqlx::PgPool) {
    let entries = take();
    if entries.is_empty() {
        return;
    }
    let mut addresses = Vec::with_capacity(entries.len());
    let mut times = Vec::with_capacity(entries.len());
    let mut vias = Vec::with_capacity(entries.len());
    for (address, (at, via)) in &entries {
        addresses.push(address.clone());
        times.push(i64::try_from(*at).unwrap_or(i64::MAX));
        vias.push((*via).to_owned());
    }
    let written = sqlx::query(
        "INSERT INTO rmail.mailbox_last_seen(address, at, via)
         SELECT a, to_timestamp(t), v FROM unnest($1::text[], $2::bigint[], $3::text[]) AS x(a, t, v)
         ON CONFLICT (address) DO UPDATE SET at = EXCLUDED.at, via = EXCLUDED.via
            WHERE rmail.mailbox_last_seen.at < EXCLUDED.at",
    )
    .bind(addresses)
    .bind(times)
    .bind(vias)
    .execute(pool)
    .await;
    if written.is_err() {
        eprintln!("rmail: last activity could not be saved; retrying");
        let mut pending = PENDING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let map = pending.get_or_insert_with(HashMap::new);
        for (address, entry) in entries {
            map.entry(address).or_insert(entry);
        }
    }
}

/// Flush every minute until `stop`, and once more on the way out.
pub async fn flush_loop(
    pool: sqlx::PgPool,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    flush(&pool).await;
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(FLUSH_EVERY) => flush(&pool).await,
        }
    }
}

/// Stored and pending last activity for `addresses` (lowercased).
pub async fn for_addresses(
    pool: &sqlx::PgPool,
    addresses: &[String],
) -> Result<HashMap<String, (u64, String)>, sqlx::Error> {
    if addresses.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT address, extract(epoch FROM at)::bigint, via FROM rmail.mailbox_last_seen \
         WHERE address = ANY($1)",
    )
    .bind(addresses)
    .fetch_all(pool)
    .await?;
    let mut seen: HashMap<String, (u64, String)> = rows
        .into_iter()
        .map(|(address, at, via)| (address, (u64::try_from(at).unwrap_or(0), via)))
        .collect();
    let pending = pending();
    for address in addresses {
        if let Some((at, via)) = pending.get(address) {
            let entry = seen.entry(address.clone()).or_insert((0, String::new()));
            if *at > entry.0 {
                *entry = (*at, (*via).to_owned());
            }
        }
    }
    Ok(seen)
}

/// Stored and pending last activity of one mailbox (lowercased).
pub async fn one(pool: &sqlx::PgPool, address: &str) -> Option<(u64, String)> {
    for_addresses(pool, &[address.to_owned()])
        .await
        .ok()?
        .remove(address)
}

/// Stored and pending last activity of every mailbox: address -> (unix, via).
pub async fn all(pool: &sqlx::PgPool) -> Result<HashMap<String, (u64, String)>, sqlx::Error> {
    let rows: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT address, extract(epoch FROM at)::bigint, via FROM rmail.mailbox_last_seen",
    )
    .fetch_all(pool)
    .await?;
    let mut seen: HashMap<String, (u64, String)> = rows
        .into_iter()
        .map(|(address, at, via)| (address, (u64::try_from(at).unwrap_or(0), via)))
        .collect();
    for (address, (at, via)) in pending() {
        let entry = seen.entry(address).or_insert((0, String::new()));
        if at > entry.0 {
            *entry = (at, via.to_owned());
        }
    }
    Ok(seen)
}

/// Drop the not yet written entry of `address` (mailbox deleted; its stored
/// row goes in the delete's transaction).
pub fn forget_pending(address: &str) {
    if let Some(map) = PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_mut()
    {
        map.remove(address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_keeps_the_latest_use_per_lowercased_address_and_skips_junk() {
        let pending = Mutex::new(None);
        touch_at(&pending, "Ann@Example.TEST", "imap", 10);
        touch_at(&pending, "ann@example.test", "webmail", 20);
        touch_at(&pending, "no-domain", "imap", 30);
        touch_at(&pending, "", "imap", 30);
        let map = pending.lock().unwrap().clone().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["ann@example.test"], (20, "webmail"));
    }
}
