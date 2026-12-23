//! Operator command line for the persisted quota store.
//!
//! ```text
//! rmail quota show
//! rmail quota set-user <address> <bytes>
//! rmail quota remove-user <address>
//! rmail quota set-domain <domain> <bytes>
//! rmail quota remove-domain <domain>
//! rmail quota set-warn <percent>
//! rmail quota refresh-state
//! ```
//!
//! `QUOTA_STORE_DIR` is required. `refresh-state` scans
//! `$RMAIL_DATA_DIR/mail` (or `$DATA_DIR/mail`, default `/data/mail`) and
//! persists the resulting [`QuotaReport`]. Editing commands validate by loading
//! and saving through [`QuotaStore`]; no service needs to be restarted for the
//! next LMTP startup, and a malformed edit leaves the previous file untouched.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::sync::watch;

use crate::quota_report::{QuotaConfig, QuotaReport, ReportLimits, report};
use crate::quota_store::{QuotaStore, QuotaStoreError};

pub const USAGE: &str = "usage: rmail quota show | set-user <address> <bytes> | remove-user <address> | set-domain <domain> <bytes> | remove-domain <domain> | set-warn <percent> | refresh-state";
pub const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
pub const MAX_REFRESH_INTERVAL: Duration = Duration::from_secs(86_400);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuotaCommand {
    Show,
    SetUser { address: String, limit: u64 },
    RemoveUser { address: String },
    SetDomain { domain: String, limit: u64 },
    RemoveDomain { domain: String },
    SetWarn { percent: u8 },
    RefreshState,
}

/// Parse the arguments after `quota` (including the literal `quota`).
pub fn parse(args: &[OsString]) -> Result<QuotaCommand, &'static str> {
    let words: Vec<&str> = args
        .iter()
        .map(|value| value.to_str().ok_or(USAGE))
        .collect::<Result<_, _>>()?;
    match words.as_slice() {
        ["quota", "show"] => Ok(QuotaCommand::Show),
        ["quota", "set-user", address, limit] => Ok(QuotaCommand::SetUser {
            address: (*address).to_owned(),
            limit: parse_limit(limit)?,
        }),
        ["quota", "remove-user", address] => Ok(QuotaCommand::RemoveUser {
            address: (*address).to_owned(),
        }),
        ["quota", "set-domain", domain, limit] => Ok(QuotaCommand::SetDomain {
            domain: (*domain).to_owned(),
            limit: parse_limit(limit)?,
        }),
        ["quota", "remove-domain", domain] => Ok(QuotaCommand::RemoveDomain {
            domain: (*domain).to_owned(),
        }),
        ["quota", "set-warn", percent] => Ok(QuotaCommand::SetWarn {
            percent: parse_warn(percent)?,
        }),
        ["quota", "refresh-state"] => Ok(QuotaCommand::RefreshState),
        _ => Err(USAGE),
    }
}

fn parse_limit(value: &str) -> Result<u64, &'static str> {
    let limit: u64 = value.parse().map_err(|_| USAGE)?;
    if limit == 0 {
        return Err(USAGE);
    }
    Ok(limit)
}

fn parse_warn(value: &str) -> Result<u8, &'static str> {
    let percent: u8 = value.parse().map_err(|_| USAGE)?;
    if !(1..=99).contains(&percent) {
        return Err(USAGE);
    }
    Ok(percent)
}

/// Execute one command against an already opened store.
pub fn execute(
    command: &QuotaCommand,
    store: &QuotaStore,
    mail_root: &Path,
    out: &mut impl Write,
) -> Result<(), String> {
    match command {
        QuotaCommand::Show => show(store, out),
        QuotaCommand::SetUser { address, limit } => {
            if !crate::quota_store::deliverable(address) {
                return Err("invalid quota configuration".into());
            }
            let mut config = load_or_default(store)?;
            let normalized = crate::maildir_sink::quota_address(address);
            config
                .users
                .retain(|(known, _)| crate::maildir_sink::quota_address(known) != normalized);
            config.users.push((normalized.clone(), *limit));
            config
                .validate()
                .map_err(|_| "invalid quota configuration")?;
            store
                .save_config(&config)
                .map_err(|error| error.to_string())?;
            writeln!(out, "user {normalized} {limit}").map_err(|_| "write failed")?;
            Ok(())
        }
        QuotaCommand::RemoveUser { address } => {
            let mut config = load_or_default(store)?;
            let before = config.users.len();
            let normalized = crate::maildir_sink::quota_address(address);
            config
                .users
                .retain(|(known, _)| crate::maildir_sink::quota_address(known) != normalized);
            if config.users.len() == before {
                return Err(format!("no user quota for {address}"));
            }
            store
                .save_config(&config)
                .map_err(|error| error.to_string())?;
            writeln!(out, "removed user {normalized}").map_err(|_| "write failed")?;
            Ok(())
        }
        QuotaCommand::SetDomain { domain, limit } => {
            let mut config = load_or_default(store)?;
            let normalized = crate::maildir_sink::quota_domain(domain);
            config
                .domains
                .retain(|(known, _)| crate::maildir_sink::quota_domain(known) != normalized);
            config.domains.push((normalized.clone(), *limit));
            config
                .validate()
                .map_err(|_| "invalid quota configuration")?;
            store
                .save_config(&config)
                .map_err(|error| error.to_string())?;
            writeln!(out, "domain {normalized} {limit}").map_err(|_| "write failed")?;
            Ok(())
        }
        QuotaCommand::RemoveDomain { domain } => {
            let mut config = load_or_default(store)?;
            let before = config.domains.len();
            let normalized = crate::maildir_sink::quota_domain(domain);
            config
                .domains
                .retain(|(known, _)| crate::maildir_sink::quota_domain(known) != normalized);
            if config.domains.len() == before {
                return Err(format!("no domain quota for {domain}"));
            }
            store
                .save_config(&config)
                .map_err(|error| error.to_string())?;
            writeln!(out, "removed domain {normalized}").map_err(|_| "write failed")?;
            Ok(())
        }
        QuotaCommand::SetWarn { percent } => {
            let mut config = load_or_default(store)?;
            config.warn_percent = *percent;
            config
                .validate()
                .map_err(|_| "invalid quota configuration")?;
            store
                .save_config(&config)
                .map_err(|error| error.to_string())?;
            writeln!(out, "warn {percent}").map_err(|_| "write failed")?;
            Ok(())
        }
        QuotaCommand::RefreshState => {
            let config = load_or_default(store)?;
            let report = report(mail_root, &config, ReportLimits::default())
                .map_err(|_| "quota scan failed; check the mail root")?;
            store
                .save_state(&report)
                .map_err(|error| error.to_string())?;
            writeln!(
                out,
                "state saved: users={} domains={} total={}",
                report.users.len(),
                report.domains.len(),
                report.total_bytes
            )
            .map_err(|_| "write failed")?;
            Ok(())
        }
    }
}

fn load_or_default(store: &QuotaStore) -> Result<QuotaConfig, String> {
    match store.load_config() {
        Ok(config) => Ok(config),
        Err(QuotaStoreError::Missing) => Ok(QuotaConfig::default()),
        Err(error) => Err(error.to_string()),
    }
}

fn show(store: &QuotaStore, out: &mut impl Write) -> Result<(), String> {
    let config = load_or_default(store)?;
    writeln!(out, "warn {}", config.warn_percent).map_err(|_| "write failed")?;
    for (address, limit) in &config.users {
        writeln!(out, "user {address} {limit}").map_err(|_| "write failed")?;
    }
    for (domain, limit) in &config.domains {
        writeln!(out, "domain {domain} {limit}").map_err(|_| "write failed")?;
    }
    match store.load_state() {
        Ok(state) => {
            writeln!(out, "state total {}", state.total_bytes).map_err(|_| "write failed")?;
            for user in state.users {
                writeln!(
                    out,
                    "state user {} {} {} {} {}",
                    user.address,
                    user.used_bytes,
                    user.limit_bytes
                        .map(|limit| limit.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                    user.state.as_str(),
                    if user.truncated { 1 } else { 0 }
                )
                .map_err(|_| "write failed")?;
            }
            for domain in state.domains {
                writeln!(
                    out,
                    "state domain {} {} {} {} {}",
                    domain.domain,
                    domain.used_bytes,
                    domain
                        .limit_bytes
                        .map(|limit| limit.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                    domain.state.as_str(),
                    domain.users
                )
                .map_err(|_| "write failed")?;
            }
        }
        Err(QuotaStoreError::Missing) => {
            writeln!(out, "state missing").map_err(|_| "write failed")?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

/// Resolve the environment and run the command.
pub async fn run(args: &[OsString]) -> Result<(), String> {
    let command = parse(args).map_err(str::to_owned)?;
    let store_dir = std::env::var_os("QUOTA_STORE_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| "QUOTA_STORE_DIR is required".to_owned())?;
    let data_root = std::env::var_os("RMAIL_DATA_DIR")
        .or_else(|| std::env::var_os("DATA_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data"));
    let mail_root = data_root.join("mail");
    let store = match &command {
        QuotaCommand::Show | QuotaCommand::RefreshState => {
            QuotaStore::open(&store_dir).map_err(|error| error.to_string())?
        }
        _ => QuotaStore::create(&store_dir).map_err(|error| error.to_string())?,
    };
    let mut out = std::io::stdout().lock();
    execute(&command, &store, &mail_root, &mut out)?;
    out.flush().map_err(|_| "write failed".to_owned())
}

/// Persisted report after a successful refresh (library helper for callers that
/// already have a store and mail root).
pub fn refresh_state(store: &QuotaStore, mail_root: &Path) -> Result<QuotaReport, QuotaStoreError> {
    // CLI edits (`rmail quota set-user`) go live with the next refresh; the
    // edit lock keeps it from installing over a concurrent API save.
    let config = {
        let _edit = crate::maildir_sink::quota_edit_lock(store.root());
        let config = match store.load_config() {
            Ok(config) => config,
            Err(QuotaStoreError::Missing) => QuotaConfig::default(),
            Err(error) => return Err(error),
        };
        crate::maildir_sink::install_store_quota(mail_root, std::sync::Arc::new(config.clone()));
        config
    };
    let report = report(mail_root, &config, ReportLimits::default())
        .map_err(|_| QuotaStoreError::InvalidRoot)?;
    store.save_state(&report)?;
    Ok(report)
}

/// Bounds for [`refresh_loop`] and `QUOTA_STATE_INTERVAL_SECS`.
pub fn validate_refresh_interval(interval: Duration) -> Result<(), &'static str> {
    if !(MIN_REFRESH_INTERVAL..=MAX_REFRESH_INTERVAL).contains(&interval) {
        return Err("invalid quota state refresh interval");
    }
    Ok(())
}

/// Refresh the persisted usage state on a bounded interval until `stop` fires.
///
/// The first scan runs immediately. Configuration is reloaded on every cycle,
/// so operator edits are picked up without restarting the service. Scan errors
/// are logged and retried on the next interval.
pub async fn refresh_loop(
    store_dir: PathBuf,
    mail_root: PathBuf,
    interval: Duration,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), String> {
    validate_refresh_interval(interval).map_err(str::to_owned)?;
    let store = QuotaStore::open(&store_dir).map_err(|error| error.to_string())?;
    loop {
        if *stop.borrow() {
            break;
        }
        if crate::instance_lock::try_acquire(&mut lock).await {
            let scanned = {
                let store = store.clone();
                let mail_root = mail_root.clone();
                tokio::task::spawn_blocking(move || refresh_state(&store, &mail_root)).await
            };
            match scanned {
                Ok(Ok(report)) => eprintln!(
                    "quota state refreshed: users={} domains={} total={}",
                    report.users.len(),
                    report.domains.len(),
                    report.total_bytes
                ),
                Ok(Err(error)) => eprintln!("quota state refresh failed: {error}"),
                Err(_) => eprintln!("quota state refresh failed: task panicked"),
            }
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(interval) => {}
        }
    }
    Ok(())
}

/// `rmail.server_settings` key of the quota notice switch: `{"enabled":bool}`.
pub const NOTIFY_KEY: &str = "quota-notify";
/// `rmail.server_settings` key of the levels already mailed: `{address: 80|95}`.
const NOTIFIED_KEY: &str = "quota-notified";
const NOTICE_INTERVAL: Duration = Duration::from_secs(600);

/// Whether quota notice mails are on (off by default).
pub async fn notices_enabled(pool: &sqlx::PgPool) -> Result<bool, sqlx::Error> {
    let value: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
            .bind(NOTIFY_KEY)
            .fetch_optional(pool)
            .await?;
    Ok(value.is_some_and(|value| value["enabled"] == true))
}

/// One pass: compare the saved usage state with the levels already mailed
/// and, when notices are on, mail each user whose level rose (80 %, 95 %).
/// Levels are tracked while notices are off too, so turning them on does not
/// mail every mailbox that is already above a threshold.
pub async fn quota_notice_pass(
    store: &QuotaStore,
    pool: &sqlx::PgPool,
    queue: &(dyn crate::alias_forward::AliasForwarder + Send + Sync),
    hostname: &str,
) -> Result<usize, &'static str> {
    let store_read = store.clone();
    let state = match tokio::task::spawn_blocking(move || store_read.load_state())
        .await
        .map_err(|_| "quota state unreadable")?
    {
        Ok(state) => state,
        Err(QuotaStoreError::Missing) => return Ok(0),
        Err(_) => return Err("quota state unreadable"),
    };
    let current: Vec<(String, u8)> = state
        .users
        .iter()
        .map(|user| {
            (
                user.address.clone(),
                crate::quota_report::warning_level(user.used_bytes, user.limit_bytes),
            )
        })
        .collect();
    let stored: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
            .bind(NOTIFIED_KEY)
            .fetch_optional(pool)
            .await
            .map_err(|_| "settings unavailable")?;
    let notified: std::collections::BTreeMap<String, u8> = stored
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    let (mut keep, due) = crate::quota_report::quota_notices(&current, &notified);
    let enabled = notices_enabled(pool)
        .await
        .map_err(|_| "settings unavailable")?;
    let mut sent = 0;
    if enabled {
        let now = crate::util::unix_now();
        for (address, level) in &due {
            let message = crate::submit::notice_message(
                hostname,
                address,
                &format!("Your mailbox is {level} % full"),
                &format!(
                    "The mailbox {address} uses {level} % or more of its storage quota.\r\n\
                     When it is full, new mail cannot be delivered. Delete or archive\r\n\
                     old messages, or ask your administrator for more space.\r\n\
                     \r\n\
                     This notice is sent once each time the mailbox crosses 80 % or 95 %.\r\n"
                ),
                now,
            );
            // Null sender: a notice never bounces back into a loop.
            if queue
                .publish(None, std::slice::from_ref(address), &message)
                .is_ok()
            {
                sent += 1;
            } else {
                eprintln!("quota notice to {address} could not be queued");
                // Not mailed: keep the previous level so the next pass retries.
                match notified.get(address) {
                    Some(previous) => keep.insert(address.clone(), *previous),
                    None => keep.remove(address),
                };
            }
        }
    }
    if keep != notified {
        let value = serde_json::to_value(&keep).map_err(|_| "settings unavailable")?;
        sqlx::query(
            "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
        )
        .bind(NOTIFIED_KEY)
        .bind(value)
        .execute(pool)
        .await
        .map_err(|_| "settings unavailable")?;
    }
    Ok(sent)
}

/// [`quota_notice_pass`] every ten minutes until `stop`.
pub async fn quota_notice_loop(
    store_dir: PathBuf,
    pool: sqlx::PgPool,
    queue: std::sync::Arc<dyn crate::alias_forward::AliasForwarder + Send + Sync>,
    wake: std::sync::Arc<tokio::sync::Notify>,
    hostname: String,
    mut lock: Option<crate::instance_lock::InstanceLock>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), &'static str> {
    let Ok(store) = QuotaStore::open(&store_dir) else {
        eprintln!("quota notices off: QUOTA_STORE_DIR cannot be opened");
        return Ok(());
    };
    loop {
        if crate::instance_lock::try_acquire(&mut lock).await {
            match quota_notice_pass(&store, &pool, queue.as_ref(), &hostname).await {
                Ok(0) => {}
                Ok(_) => wake.notify_one(),
                Err(error) => eprintln!("quota notices skipped: {error}"),
            }
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(NOTICE_INTERVAL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    fn store() -> (tempfile::TempDir, QuotaStore) {
        let root = tempfile::tempdir().unwrap();
        let store = QuotaStore::create(root.path().join("quota")).unwrap();
        (root, store)
    }

    fn mail_root(root: &Path) -> PathBuf {
        let mail = root.join("mail");
        fs::create_dir_all(mail.join("example.test").join("alice")).unwrap();
        fs::write(
            mail.join("example.test").join("alice").join("message"),
            vec![b'x'; 10],
        )
        .unwrap();
        mail
    }

    #[test]
    fn parses_every_command_and_rejects_bad_values() {
        assert_eq!(parse(&args(&["quota", "show"])), Ok(QuotaCommand::Show));
        assert_eq!(
            parse(&args(&["quota", "set-user", "a@example.test", "10"])),
            Ok(QuotaCommand::SetUser {
                address: "a@example.test".into(),
                limit: 10
            })
        );
        assert_eq!(
            parse(&args(&["quota", "remove-domain", "example.test"])),
            Ok(QuotaCommand::RemoveDomain {
                domain: "example.test".into()
            })
        );
        assert_eq!(
            parse(&args(&["quota", "set-warn", "85"])),
            Ok(QuotaCommand::SetWarn { percent: 85 })
        );
        for bad in [
            &["quota"][..],
            &["quota", "set-user", "a@example.test"][..],
            &["quota", "set-user", "a@example.test", "0"][..],
            &["quota", "set-user", "a@example.test", "x"][..],
            &["quota", "set-warn", "0"][..],
            &["quota", "set-warn", "100"][..],
            &["quota", "nope"][..],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn refresh_loop_runs_immediately_and_stops() {
        let (root, store) = store();
        let mail = mail_root(root.path());
        store
            .save_config(&QuotaConfig {
                users: vec![("alice@example.test".into(), 5)],
                ..QuotaConfig::default()
            })
            .unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(refresh_loop(
            store.root().to_path_buf(),
            mail,
            MIN_REFRESH_INTERVAL,
            None,
            stop_rx,
        ));
        let mut state = None;
        for _ in 0..100 {
            if let Ok(loaded) = store.load_state() {
                state = Some(loaded);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let state = state.expect("state persisted");
        assert_eq!(state.users[0].used_bytes, 10);
        stop_tx.send_replace(true);
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn refresh_intervals_and_store_are_validated() {
        for interval in [
            Duration::ZERO,
            Duration::from_millis(999),
            MAX_REFRESH_INTERVAL + Duration::from_secs(1),
        ] {
            assert!(validate_refresh_interval(interval).is_err(), "{interval:?}");
        }
        assert!(validate_refresh_interval(MIN_REFRESH_INTERVAL).is_ok());
        assert!(validate_refresh_interval(MAX_REFRESH_INTERVAL).is_ok());

        let (root, store) = store();
        let (_stop_tx, stop_rx) = watch::channel(true);
        assert!(
            refresh_loop(
                store.root().to_path_buf(),
                root.path().join("missing-mail"),
                Duration::ZERO,
                None,
                stop_rx
            )
            .await
            .is_err()
        );

        let (_stop_tx, stop_rx) = watch::channel(true);
        assert!(
            refresh_loop(
                root.path().join("missing-store"),
                root.path().join("missing-mail"),
                MIN_REFRESH_INTERVAL,
                None,
                stop_rx
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn edits_replace_case_insensitively_and_remove() {
        let (root, store) = store();
        let mail = mail_root(root.path());
        let mut out = Vec::new();
        execute(
            &QuotaCommand::SetWarn { percent: 80 },
            &store,
            &mail,
            &mut out,
        )
        .unwrap();
        execute(
            &QuotaCommand::SetUser {
                address: "Alice@Example.TEST".into(),
                limit: 100,
            },
            &store,
            &mail,
            &mut out,
        )
        .unwrap();
        execute(
            &QuotaCommand::SetUser {
                address: "alice@example.test".into(),
                limit: 200,
            },
            &store,
            &mail,
            &mut out,
        )
        .unwrap();
        execute(
            &QuotaCommand::SetDomain {
                domain: "example.test".into(),
                limit: 1_000,
            },
            &store,
            &mail,
            &mut out,
        )
        .unwrap();

        let config = store.load_config().unwrap();
        assert_eq!(config.warn_percent, 80);
        assert_eq!(config.users.len(), 1);
        assert_eq!(config.users[0].1, 200);
        assert_eq!(config.domains.len(), 1);

        execute(
            &QuotaCommand::RemoveUser {
                address: "ALICE@example.test".into(),
            },
            &store,
            &mail,
            &mut out,
        )
        .unwrap();
        assert!(store.load_config().unwrap().users.is_empty());
        assert!(
            execute(
                &QuotaCommand::RemoveUser {
                    address: "alice@example.test".into()
                },
                &store,
                &mail,
                &mut out
            )
            .is_err()
        );
    }

    #[test]
    fn refresh_persists_usage_and_show_reports_it() {
        let (root, store) = store();
        let mail = mail_root(root.path());
        execute(
            &QuotaCommand::SetUser {
                address: "alice@example.test".into(),
                limit: 5,
            },
            &store,
            &mail,
            &mut Vec::new(),
        )
        .unwrap();
        let report = refresh_state(&store, &mail).unwrap();
        assert_eq!(report.users.len(), 1);
        assert_eq!(report.users[0].used_bytes, 10);
        assert_eq!(report.users[0].state.as_str(), "exceeded");

        let mut out = Vec::new();
        execute(&QuotaCommand::Show, &store, &mail, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("warn 90"), "{text}");
        assert!(text.contains("user alice@example.test 5"), "{text}");
        assert!(text.contains("state total 10"), "{text}");
        assert!(
            text.contains("state user alice@example.test 10 5 exceeded 0"),
            "{text}"
        );

        let state = store.load_state().unwrap();
        assert_eq!(state.users[0].used_bytes, 10);
        assert_eq!(state.total_bytes, 10);
    }
}
