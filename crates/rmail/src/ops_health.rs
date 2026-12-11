//! Degraded health and who gets the notices that never depend on the
//! alerting settings (certificate expiry, critical alerts).
//!
//! Degraded means rmail serves mail but needs an operator: an expired or
//! soon expiring certificate, an rspamd / ClamAV sidecar that does not
//! answer, an overdue file backup, secrets stored without a secret key, a
//! deleted mailbox whose stored data cannot be removed.
//! `/readyz` stays 200 and the container
//! stays healthy; the reasons are fixed codes (no paths or hosts), since
//! `/readyz` is reachable on the public listener too.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Certificate notices start this many days before `notAfter`.
pub const CERT_NOTICE_DAYS: i64 = 7;
/// A backup is overdue this long after its interval (as the old compose check).
const BACKUP_GRACE: Duration = Duration::from_secs(2 * 3600);
/// Touched by every good file backup ([`crate::backup_web`]).
const BACKUP_STAMP: &str = ".last-ok";

#[derive(Clone, Debug)]
pub struct Backup {
    pub dir: PathBuf,
    pub interval: Duration,
}

impl Backup {
    /// `BACKUP_DIR` with `BACKUP_INTERVAL_HOURS` (1 to 720); startup refuses
    /// other values, so anything else is simply no schedule here.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let dir = lookup("BACKUP_DIR").filter(|d| !d.trim().is_empty())?;
        let hours = lookup("BACKUP_INTERVAL_HOURS")?
            .trim()
            .parse::<u64>()
            .ok()?;
        (1..=720).contains(&hours).then(|| Self {
            dir: PathBuf::from(dir),
            interval: Duration::from_secs(hours * 3600),
        })
    }

    /// Age of the last good backup's stamp; `None` while there is none.
    fn stamp_age(&self) -> Option<Duration> {
        let modified = std::fs::metadata(self.dir.join(BACKUP_STAMP))
            .ok()?
            .modified()
            .ok()?;
        Some(modified.elapsed().unwrap_or_default())
    }
}

struct Inner {
    certificate_file: Option<PathBuf>,
    backup: Option<Backup>,
    /// Sidecars the alert loop found not answering on its last pass.
    sidecars_down: Mutex<Vec<&'static str>>,
    /// Whether the last sidecar probe answered; `None` before the first one.
    sidecars_probed: Mutex<Option<bool>>,
    /// Expiry of the certificate in service (set when a TLS configuration
    /// is activated; a rejected reload keeps the previous one).
    active_not_after: Mutex<Option<SystemTime>>,
    /// A backup that never succeeded is overdue counted from here.
    started: Instant,
    /// Started without `RMAIL_SECRET_KEY_FILE`: stored secrets are plaintext.
    plaintext_secrets: std::sync::atomic::AtomicBool,
    /// A deleted mailbox's stored data could not be removed on the last retry.
    mailbox_cleanup_pending: std::sync::atomic::AtomicBool,
}

/// Shared by the HTTP health routes and the alert loop (which probes the
/// sidecars, so a hung scanner never slows `/readyz`).
#[derive(Clone)]
pub struct Health(Arc<Inner>);

impl Default for Health {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl Health {
    pub fn new(certificate_file: Option<PathBuf>, backup: Option<Backup>) -> Self {
        Self(Arc::new(Inner {
            certificate_file,
            backup,
            sidecars_down: Mutex::new(Vec::new()),
            sidecars_probed: Mutex::new(None),
            active_not_after: Mutex::new(None),
            started: Instant::now(),
            plaintext_secrets: std::sync::atomic::AtomicBool::new(false),
            mailbox_cleanup_pending: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// Whether the last retry pass left cleanups of deleted mailboxes
    /// pending (their addresses stay reserved): reason `mailbox_cleanup_pending`.
    pub fn set_mailbox_cleanup_pending(&self, pending: bool) {
        self.0
            .mailbox_cleanup_pending
            .store(pending, std::sync::atomic::Ordering::Relaxed);
    }

    /// The service runs without a secret key (`RMAIL_ALLOW_PLAINTEXT_SECRETS`):
    /// degraded, reason `secrets_plaintext`, until it is started with one.
    pub fn set_plaintext_secrets(&self) {
        self.0
            .plaintext_secrets
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// The TLS listener activated a certificate expiring at `not_after`.
    pub fn set_active_certificate(&self, not_after: SystemTime) {
        *self
            .0
            .active_not_after
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(not_after);
    }

    pub fn sidecars_down(&self) -> Vec<&'static str> {
        self.0
            .sidecars_down
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The result of a probe that answered.
    pub fn set_sidecars_down(&self, names: Vec<&'static str>) {
        *self
            .0
            .sidecars_down
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = names;
        self.set_sidecars_probed(true);
    }

    /// A probe timed out: the last result stays, but it is no longer current.
    pub fn sidecar_probe_timed_out(&self) {
        self.set_sidecars_probed(false);
    }

    fn set_sidecars_probed(&self, answered: bool) {
        *self
            .0
            .sidecars_probed
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(answered);
    }

    /// Whether the last sidecar probe answered; `None` before the first one.
    pub fn sidecars_probed(&self) -> Option<bool> {
        *self
            .0
            .sidecars_probed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Seconds until the served certificate expires (negative: expired):
    /// the activated one; the file only before the listener has started.
    pub fn certificate_seconds_left(&self) -> Option<i64> {
        let active = *self
            .0
            .active_not_after
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match active {
            Some(not_after) => Some(seconds_left(not_after)),
            None => certificate_seconds_left(self.0.certificate_file.as_deref()?),
        }
    }

    pub fn backup_configured(&self) -> bool {
        self.0.backup.is_some()
    }

    pub fn backup_overdue(&self) -> bool {
        self.0
            .backup
            .as_ref()
            .is_some_and(|b| backup_overdue(b.stamp_age(), self.0.started.elapsed(), b.interval))
    }

    /// The current reasons; blocking (reads the certificate, stats a file).
    pub fn reasons(&self) -> Vec<&'static str> {
        let mut reasons = reasons(
            self.certificate_seconds_left(),
            self.backup_overdue(),
            &self.sidecars_down(),
        );
        if self
            .0
            .plaintext_secrets
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            reasons.push("secrets_plaintext");
        }
        if self
            .0
            .mailbox_cleanup_pending
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            reasons.push("mailbox_cleanup_pending");
        }
        reasons
    }

    /// [`Self::reasons`] off the async workers.
    pub async fn reasons_async(&self) -> Vec<&'static str> {
        let health = self.clone();
        tokio::task::spawn_blocking(move || health.reasons())
            .await
            .unwrap_or_default()
    }
}

pub fn certificate_seconds_left(file: &Path) -> Option<i64> {
    rmail_tls::certificate_not_after(file)
        .ok()
        .map(seconds_left)
}

fn seconds_left(not_after: SystemTime) -> i64 {
    match not_after.duration_since(SystemTime::now()) {
        Ok(left) => left.as_secs() as i64,
        Err(past) => -(past.duration().as_secs() as i64),
    }
}

/// Overdue once the last good backup (or, without any, this process's
/// start) is older than the interval plus the grace period.
pub fn backup_overdue(stamp_age: Option<Duration>, uptime: Duration, interval: Duration) -> bool {
    stamp_age.unwrap_or(uptime) > interval + BACKUP_GRACE
}

/// Degraded reason codes, in a fixed order.
pub fn reasons(
    certificate_left: Option<i64>,
    backup_overdue: bool,
    sidecars_down: &[&'static str],
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    match certificate_left {
        Some(left) if left < 0 => reasons.push("certificate_expired"),
        Some(left) if left <= CERT_NOTICE_DAYS * 86_400 => reasons.push("certificate_expiring"),
        _ => {}
    }
    for name in sidecars_down {
        reasons.push(match *name {
            "rspamd" => "rspamd_down",
            "clamav" => "clamav_down",
            _ => continue,
        });
    }
    if backup_overdue {
        reasons.push("backup_overdue");
    }
    reasons
}

/// Who gets certificate notices and critical alerts: every admin's notice
/// address; with none, `LIMIT_NOTICE_ADMIN`, then `OUTBOUND_POSTMASTER`,
/// then `postmaster@<hostname>`. Invalid addresses are skipped.
pub fn notice_recipients(
    admin_addresses: Vec<String>,
    lookup: impl Fn(&str) -> Option<String>,
    hostname: &str,
) -> Vec<String> {
    let mut admins: Vec<String> = admin_addresses
        .into_iter()
        .filter(|a| crate::alerting::valid_address(a))
        .collect();
    admins.sort();
    admins.dedup();
    if !admins.is_empty() {
        return admins;
    }
    // `LIMIT_NOTICE_ADMIN=off` turns off limit notice copies, not these.
    let fallback = ["LIMIT_NOTICE_ADMIN", "OUTBOUND_POSTMASTER"]
        .into_iter()
        .filter_map(&lookup)
        .map(|value| value.trim().to_owned())
        .find(|value| crate::alerting::valid_address(value))
        .unwrap_or_else(|| format!("postmaster@{hostname}"));
    vec![fallback]
}

/// The notice addresses of the enabled admin accounts.
pub async fn admin_notify_addresses(pool: &sqlx::PgPool) -> Result<Vec<String>, sqlx::Error> {
    tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query_scalar::<_, String>("SELECT rmail.admin_notify_addresses()").fetch_all(pool),
    )
    .await
    .map_err(|_| sqlx::Error::PoolTimedOut)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipients_fall_back_to_the_environment_then_postmaster() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let admins = vec!["b@x.test".to_owned(), "a@x.test".into(), "a@x.test".into()];
        assert_eq!(
            notice_recipients(
                admins,
                env(&[("LIMIT_NOTICE_ADMIN", "l@x.test")]),
                "mx.test"
            ),
            ["a@x.test", "b@x.test"]
        );
        assert_eq!(
            notice_recipients(
                vec![],
                env(&[("LIMIT_NOTICE_ADMIN", "l@x.test")]),
                "mx.test"
            ),
            ["l@x.test"]
        );
        let off = env(&[
            ("LIMIT_NOTICE_ADMIN", "off"),
            ("OUTBOUND_POSTMASTER", "pm@x.test"),
        ]);
        assert_eq!(notice_recipients(vec![], off, "mx.test"), ["pm@x.test"]);
        assert_eq!(
            notice_recipients(vec!["bad\r\n@x".into()], env(&[]), "mx.test"),
            ["postmaster@mx.test"]
        );
    }

    #[test]
    fn degraded_reasons_cover_certificate_sidecars_and_backups() {
        let day = 86_400;
        assert!(reasons(Some(30 * day), false, &[]).is_empty());
        assert!(reasons(None, false, &[]).is_empty());
        assert_eq!(reasons(Some(-1), false, &[]), ["certificate_expired"]);
        assert_eq!(
            reasons(Some(6 * day), true, &["clamav", "rspamd"]),
            [
                "certificate_expiring",
                "clamav_down",
                "rspamd_down",
                "backup_overdue"
            ]
        );
        let hour = Duration::from_secs(3600);
        assert!(
            !backup_overdue(None, hour, 24 * hour),
            "no stamp yet, just started"
        );
        assert!(
            backup_overdue(None, 27 * hour, 24 * hour),
            "never succeeded"
        );
        assert!(!backup_overdue(Some(25 * hour), 27 * hour, 24 * hour));
        assert!(backup_overdue(Some(27 * hour), hour, 24 * hour));
    }

    #[test]
    fn health_reads_the_backup_stamp_and_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let backup = Backup::from_lookup(|key| match key {
            "BACKUP_DIR" => Some(dir.path().display().to_string()),
            "BACKUP_INTERVAL_HOURS" => Some("1".into()),
            _ => None,
        })
        .unwrap();
        let stamp = dir.path().join(BACKUP_STAMP);
        std::fs::write(&stamp, "").unwrap();
        let health = Health::new(None, Some(backup));
        assert!(health.reasons().is_empty());
        std::fs::File::options()
            .write(true)
            .open(&stamp)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(4 * 3600))
            .unwrap();
        health.set_sidecars_down(vec!["rspamd"]);
        assert_eq!(health.reasons(), ["rspamd_down", "backup_overdue"]);
        assert!(Backup::from_lookup(|_| None).is_none());

        // The certificate in service counts, not a file that was not activated.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fullchain.pem");
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["x.test".into()]).unwrap();
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(60);
        std::fs::write(&file, params.self_signed(&key).unwrap().pem()).unwrap();
        let health = Health::new(Some(file), None);
        assert!(health.reasons().is_empty(), "before activation: the file");
        health.set_active_certificate(SystemTime::now() - Duration::from_secs(3600));
        assert_eq!(health.reasons(), ["certificate_expired"]);
        // Started without a secret key: degraded until restarted with one.
        health.set_plaintext_secrets();
        assert_eq!(
            health.reasons(),
            ["certificate_expired", "secrets_plaintext"]
        );
        // A retry pass left a deleted mailbox's data in place; the next cleared it.
        health.set_mailbox_cleanup_pending(true);
        assert_eq!(health.reasons().last(), Some(&"mailbox_cleanup_pending"));
        health.set_mailbox_cleanup_pending(false);
        assert_eq!(health.reasons().len(), 2);
    }
}
