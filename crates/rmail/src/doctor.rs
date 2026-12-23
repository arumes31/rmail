//! `rmail doctor` and the admin center's "Doctor" card: one OK/WARN/FAIL list
//! over the checks that already exist elsewhere (configuration, database and
//! schema, TLS certificate and key, DNS and DKIM per hosted domain, DNSBL,
//! disk and inodes, backups, queue, sidecars, alerting).
//!
//! ```text
//! rmail doctor                     exit 0: all OK or WARN; 1: any FAIL
//! GET /api/v1/admin/doctor         {"checks":[{"check","status":"ok|warn|fail","detail","hint"}],"failed"}
//! ```
//!
//! Admin route for full admins only (not in [`crate::admin_scope::route_allowed`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;

use crate::admin_auth::AdminAuthorizer;
use crate::dns_health::DnsHealthState;
use crate::ops_checks::CheckStatus;
use crate::setup_test::Item;

const DB_TIMEOUT: Duration = Duration::from_secs(5);
/// Hosted domains checked (DNS lookups per domain).
const MAX_DOMAINS: i64 = 20;
const BACKUP_FAIL_AGE: Duration = Duration::from_secs(7 * 86_400);
const QUEUE_WARN_AGE_SECS: u64 = 3_600;
const QUEUE_WARN_JOBS: usize = 1_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: String,
    /// ok, warn or fail.
    pub status: &'static str,
    pub detail: String,
    pub hint: String,
}

fn finding(check: impl Into<String>, status: &'static str, detail: impl Into<String>) -> Finding {
    Finding {
        check: check.into(),
        status,
        detail: detail.into(),
        hint: String::new(),
    }
}

impl Finding {
    fn hint(mut self, hint: &str) -> Self {
        if self.status != "ok" {
            self.hint = hint.to_owned();
        }
        self
    }

    /// A setup-test item (pass/warn/fail) under `prefix`.
    fn from_item(prefix: &str, item: Item) -> Self {
        let status = match item.status {
            "pass" => "ok",
            "fail" => "fail",
            _ => "warn",
        };
        Finding {
            check: if prefix.is_empty() {
                item.id.to_owned()
            } else {
                format!("{prefix} {}", item.id)
            },
            status,
            detail: item.detail,
            hint: item.hint.to_owned(),
        }
    }
}

/// Whether any finding failed (`rmail doctor` exits 1).
pub fn failed(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.status == "fail")
}

/// The list as text: one line per check, the hint indented below; `color`
/// adds ANSI red/yellow/green.
pub fn render(findings: &[Finding], color: bool) -> String {
    let mut out = String::new();
    for f in findings {
        let (label, code) = match f.status {
            "ok" => ("OK", "32"),
            "warn" => ("WARN", "33"),
            _ => ("FAIL", "31"),
        };
        let label = if color {
            format!("\x1b[{code}m{label:<4}\x1b[0m")
        } else {
            format!("{label:<4}")
        };
        out.push_str(&format!("{label}  {}: {}\n", f.check, f.detail));
        if !f.hint.is_empty() {
            out.push_str(&format!("      hint: {}\n", f.hint));
        }
    }
    out
}

/// What the checks look at. The CLI builds it from the environment, the
/// server from its running state.
pub struct Inputs {
    /// `Err` with the reason when the configuration does not load.
    pub config: Result<(), String>,
    pub pool: Option<PgPool>,
    pub dns: Option<Arc<DnsHealthState>>,
    pub tls: Option<rmail_config::TlsFiles>,
    pub data_dir: PathBuf,
    pub backup_dir: Option<PathBuf>,
    pub queue: Option<crate::queue_spool::QueueSpool>,
}

pub async fn run(inputs: &Inputs) -> Vec<Finding> {
    let mut findings = vec![match &inputs.config {
        Ok(()) => finding("Configuration", "ok", "valid"),
        Err(why) => finding("Configuration", "fail", why.clone())
            .hint("Fix the variable named above (see rmail.compose.env.example)."),
    }];
    findings.push(database(inputs.pool.as_ref()).await);
    findings.push(secrets(inputs.pool.as_ref()).await);
    findings.extend(tls(inputs).await);
    findings.extend(dns(inputs).await);
    let data_dir = inputs.data_dir.clone();
    let backup_dir = inputs.backup_dir.clone();
    let (disk_findings, backup_finding) = tokio::task::spawn_blocking(move || {
        (
            disks(&data_dir, backup_dir.as_deref()),
            backups(backup_dir.as_deref()),
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            vec![finding(
                "Disk data",
                "warn",
                "the disk check did not finish",
            )],
            finding("Backups", "warn", "the backup check did not finish"),
        )
    });
    findings.extend(disk_findings);
    findings.push(backup_finding);
    findings.push(queue(inputs.queue.clone()).await);
    findings.extend(sidecars().await);
    findings.push(alerting(inputs.pool.as_ref()).await);
    findings
}

async fn database(pool: Option<&PgPool>) -> Finding {
    const HINT: &str =
        "Check DATABASE_URL and that PostgreSQL runs; run `rmail migrate` after an update.";
    let Some(pool) = pool else {
        return finding("Database", "fail", "not configured").hint(HINT);
    };
    let contract = tokio::time::timeout(
        DB_TIMEOUT,
        sqlx::query_scalar::<_, i64>("SELECT version FROM rmail.runtime_schema").fetch_one(pool),
    )
    .await;
    let contract = match contract {
        Ok(Ok(version)) => version,
        _ => return finding("Database", "fail", "not reachable").hint(HINT),
    };
    if contract != crate::migration::RUNTIME_SCHEMA_CONTRACT_VERSION {
        return finding(
            "Database",
            "fail",
            format!(
                "reachable, runtime schema contract {contract} (this build needs {})",
                crate::migration::RUNTIME_SCHEMA_CONTRACT_VERSION
            ),
        )
        .hint(HINT);
    }
    // The runtime role may not read the migration table: then only the contract is known.
    // Every version, not the newest: migrations are not always applied in order.
    let applied = tokio::time::timeout(
        DB_TIMEOUT,
        sqlx::query_scalar::<_, i64>("SELECT version FROM rmail._sqlx_migrations WHERE success")
            .fetch_all(pool),
    )
    .await;
    database_finding(
        applied.ok().and_then(Result::ok).as_deref(),
        &crate::migration::versions(),
    )
}

fn database_finding(applied: Option<&[i64]>, known: &[i64]) -> Finding {
    const HINT: &str = "Run `rmail migrate` with MIGRATION_DATABASE_URL.";
    let list = |versions: Vec<i64>| {
        versions
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match applied {
        Some(applied) if known.iter().any(|version| !applied.contains(version)) => {
            let missing = known
                .iter()
                .copied()
                .filter(|version| !applied.contains(version))
                .collect();
            finding(
                "Database",
                "fail",
                format!(
                    "reachable, this build needs migrations {} applied",
                    list(missing)
                ),
            )
            .hint(HINT)
        }
        Some(applied) if applied.iter().any(|version| !known.contains(version)) => {
            let newer = applied
                .iter()
                .copied()
                .filter(|version| !known.contains(version))
                .collect();
            finding(
                "Database",
                "warn",
                format!(
                    "reachable, migrations {} are newer than this build",
                    list(newer)
                ),
            )
            .hint("An older image runs against a newer schema; update the image.")
        }
        Some(applied) => finding(
            "Database",
            "ok",
            format!(
                "reachable, schema version {}",
                applied.iter().max().copied().unwrap_or_default()
            ),
        ),
        None => finding(
            "Database",
            "ok",
            "reachable, schema contract matches (applied migrations not readable)",
        ),
    }
}

async fn tls(inputs: &Inputs) -> Vec<Finding> {
    let Some(files) = inputs.tls.clone() else {
        return vec![
            finding(
                "TLS certificate",
                "warn",
                "not configured: clients connect without TLS",
            )
            .hint("Set TLS_CERT_FILE and TLS_KEY_FILE, or use ACME."),
        ];
    };
    let hostname = inputs
        .dns
        .as_ref()
        .map_or_else(String::new, |dns| dns.hostname.clone());
    let mut findings = vec![Finding::from_item(
        "",
        crate::setup_test::certificate_check(Some(files.cert_file.clone()), &hostname).await,
    )];
    // The listener's own loader: rejects a key that does not belong to the certificate.
    let loaded = tokio::task::spawn_blocking(move || rmail_tls::load(&files).map(|_| ())).await;
    findings.push(match loaded {
        Ok(Ok(())) => finding("TLS key", "ok", "matches the certificate"),
        Ok(Err(rmail_tls::TlsError::InvalidKeyOrMismatch)) => finding(
            "TLS key",
            "fail",
            "does not match the certificate (or is invalid)",
        )
        .hint("Install the private key that belongs to the certificate."),
        Ok(Err(error)) => finding("TLS key", "fail", error.to_string())
            .hint("Check the certificate, key and chain files."),
        Err(_) => finding("TLS key", "warn", "the check did not finish"),
    });
    findings
}

pub(crate) async fn hosted_domains(pool: &PgPool) -> Result<Vec<String>, ()> {
    tokio::time::timeout(
        DB_TIMEOUT,
        sqlx::query_scalar::<_, String>(
            "SELECT name FROM rmail.admin_domain_list() WHERE NOT coalesce(disabled, false)
             ORDER BY name LIMIT $1",
        )
        .bind(MAX_DOMAINS + 1)
        .fetch_all(pool),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}

async fn dns(inputs: &Inputs) -> Vec<Finding> {
    let Some(dns) = &inputs.dns else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if dns.resolver.is_none() {
        findings.push(
            finding(
                "DNS",
                "warn",
                "OUTBOUND_DNS_SERVER is not set: DNS records are not checked",
            )
            .hint("Set OUTBOUND_DNS_SERVER to a resolver this server may use."),
        );
    }
    let domains = match &inputs.pool {
        Some(pool) => hosted_domains(pool).await,
        None => Err(()),
    };
    match &domains {
        Ok(domains) if domains.is_empty() => {
            findings.push(finding("Domains", "warn", "no hosted domain").hint("Add a domain."))
        }
        Ok(domains) if domains.len() as i64 > MAX_DOMAINS => findings.push(
            finding(
                "Domains",
                "warn",
                format!("checked the first {MAX_DOMAINS} hosted domains only"),
            )
            .hint("More hosted domains exist than doctor inspects at once."),
        ),
        Ok(_) => {}
        Err(()) => findings.push(finding("Domains", "warn", "the domain list cannot be read")),
    }
    for domain in domains
        .unwrap_or_default()
        .into_iter()
        .take(MAX_DOMAINS as usize)
    {
        let (health, dkim) = tokio::join!(
            crate::dns_health::evaluate_domain(dns, &domain),
            crate::setup_test::dkim_check(dns, &domain),
        );
        findings.extend(
            crate::setup_test::dns_items(&health)
                .into_iter()
                // PTR and blocklists are per server, listed once below.
                .filter(|item| !matches!(item.id, "PTR" | "Blocklists"))
                .map(|item| Finding::from_item(&domain, item)),
        );
        findings.push(Finding::from_item(&domain, dkim));
    }
    let report = dns.dnsbl().and_then(|monitor| monitor.report());
    let server = json!({ "checks": [
        crate::dns_health::evaluate_ptr(report.as_ref(), &dns.hostname),
        crate::dns_health::evaluate_blocklists(report.as_ref()),
    ]});
    findings.extend(
        crate::setup_test::dns_items(&server)
            .into_iter()
            .map(|item| Finding::from_item("", item)),
    );
    findings
}

fn disks(data_dir: &Path, backup_dir: Option<&Path>) -> Vec<Finding> {
    let minimum = crate::ops_checks::min_free_bytes().unwrap_or(1 << 30);
    let mut paths = vec![("Disk data", data_dir)];
    if let Some(dir) = backup_dir {
        paths.push(("Disk backups", dir));
    }
    paths
        .into_iter()
        .map(|(name, path)| disk_finding(name, path, crate::ops_checks::disk_report(path, minimum)))
        .collect()
}

fn disk_finding(
    name: &str,
    path: &Path,
    report: Result<crate::ops_checks::DiskReport, crate::ops_checks::OpsError>,
) -> Finding {
    const HINT: &str = "Free space on the volume or grow it (MIN_FREE_BYTES sets the limit).";
    let Ok(report) = report else {
        return finding(name, "warn", format!("{} cannot be read", path.display()));
    };
    let gib = |bytes: u64| bytes as f64 / f64::from(1u32 << 30);
    let detail = format!(
        "{}: {:.1} GiB free of {:.1} GiB, inodes {}",
        path.display(),
        gib(report.free.available_bytes),
        gib(report.free.total_bytes),
        (report.inodes_free * 100)
            .checked_div(report.inodes_total)
            .map_or_else(|| "not limited".to_owned(), |free| format!("{free} % free"))
    );
    let worst = [report.status, report.inode_status];
    let status = if worst.contains(&CheckStatus::Critical) {
        "fail"
    } else if worst.contains(&CheckStatus::Warning) {
        "warn"
    } else {
        "ok"
    };
    finding(name, status, detail).hint(HINT)
}

/// The newest complete backup and, when `BACKUP_DIR/.last-verify` exists, the
/// last verification it records (any text; "ok"/"fail" words decide).
fn backups(dir: Option<&Path>) -> Finding {
    let Some(dir) = dir else {
        return finding("Backups", "warn", "BACKUP_DIR is not set: no file backups")
            .hint("Set BACKUP_DIR (and BACKUP_INTERVAL_HOURS) to a volume outside /data.");
    };
    let interval = std::env::var("BACKUP_INTERVAL_HOURS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|h| (1..=720).contains(h))
        .unwrap_or(24);
    let verify = std::fs::read_to_string(dir.join(".last-verify")).ok();
    backup_finding(
        crate::backup_web::newest_backup_age(dir),
        Duration::from_secs(interval * 3_600),
        verify.as_deref(),
    )
}

fn backup_finding(newest: Option<Duration>, interval: Duration, verify: Option<&str>) -> Finding {
    const HINT: &str = "Check the backup log in the admin center (Backups) and BACKUP_DIR.";
    let hours = |d: Duration| d.as_secs() / 3_600;
    let Some(age) = newest else {
        return finding("Backups", "warn", "no complete backup yet").hint(HINT);
    };
    let mut status = if age > BACKUP_FAIL_AGE {
        "fail"
    } else if crate::ops_health::backup_overdue(Some(age), age, interval) {
        "warn"
    } else {
        "ok"
    };
    let mut detail = format!("newest complete backup {} h old", hours(age));
    if let Some(text) = verify {
        let line = text
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        let lower = line.to_ascii_lowercase();
        // rmail's own stamp is JSON whose "ok" decides ("failed":0 must not read as a failure).
        let json_ok = serde_json::from_str::<serde_json::Value>(text.trim())
            .ok()
            .and_then(|v| v.get("ok").and_then(serde_json::Value::as_bool));
        let line: String = line.chars().take(200).collect();
        let verdict = if json_ok == Some(false)
            || json_ok.is_none()
                && ["fail", "error", "corrupt", "mismatch"]
                    .iter()
                    .any(|w| lower.contains(w))
        {
            status = "fail";
            "failed"
        } else if json_ok == Some(true)
            || ["ok", "pass", "success", "verified"]
                .iter()
                .any(|w| lower.contains(w))
        {
            "passed"
        } else {
            if status == "ok" {
                status = "warn";
            }
            "unclear"
        };
        detail.push_str(&format!("; last verification {verdict}: {line}"));
    }
    finding("Backups", status, detail).hint(HINT)
}

async fn queue(spool: Option<crate::queue_spool::QueueSpool>) -> Finding {
    let Some(spool) = spool else {
        return finding("Queue", "warn", "the queue spool cannot be opened");
    };
    let section = tokio::task::spawn_blocking(move || {
        crate::monitoring_snapshot::queue_section(
            &spool,
            crate::queue_service::policy_from_env().unwrap_or_default(),
            crate::util::unix_now(),
            crate::monitoring_snapshot::SnapshotLimits::default(),
        )
        .ok()
    })
    .await
    .ok()
    .flatten();
    match section {
        Some(q) => queue_finding(q.active, q.deferred, q.oldest_age_seconds),
        None => finding("Queue", "warn", "the queue spool cannot be read"),
    }
}

fn queue_finding(active: usize, deferred: usize, oldest: Option<u64>) -> Finding {
    let age = oldest.unwrap_or(0);
    let status = if age > QUEUE_WARN_AGE_SECS || active > QUEUE_WARN_JOBS {
        "warn"
    } else {
        "ok"
    };
    finding(
        "Queue",
        status,
        format!(
            "{active} waiting, {deferred} deferred, oldest {} min",
            age / 60
        ),
    )
    .hint("See Mail flow > Queue for the deferral reasons.")
}

async fn sidecars() -> Vec<Finding> {
    let env = |key: &str| {
        std::env::var(key)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    };
    let probe = |name: &'static str, configured: bool, disabled: bool| async move {
        if disabled {
            return finding(name, "ok", "disabled");
        }
        let result = match (configured, name) {
            (false, "Redis") => return finding(name, "ok", "not configured"),
            (false, _) => {
                return finding(name, "warn", "not configured")
                    .hint("Set its _HOST/_PORT variables, or disable it explicitly.");
            }
            (true, "rspamd") => crate::ops_checks::check_rspamd().await,
            (true, "ClamAV") => crate::ops_checks::check_clamav().await,
            (true, _) => crate::ops_checks::check_redis().await,
        };
        match result {
            Ok(()) => finding(name, "ok", "answers"),
            Err(why) => finding(name, "fail", why).hint("Start the container and check its logs."),
        }
    };
    let (rspamd, clamav, redis) = tokio::join!(
        probe(
            "rspamd",
            env("RSPAMD_HOST") || env("RSPAMD_PORT"),
            crate::ops_checks::is_truthy("DISABLE_RSPAMD"),
        ),
        probe(
            "ClamAV",
            env("CLAMAV_HOST") || env("CLAMAV_PORT"),
            crate::ops_checks::is_truthy("DISABLE_CLAMAV"),
        ),
        probe("Redis", env("REDIS_HOST") || env("REDIS_PORT"), false),
    );
    vec![rspamd, clamav, redis]
}

/// Secrets at rest: a key is configured, and nothing stored before it is
/// still plaintext (counted, never shown).
async fn secrets(pool: Option<&PgPool>) -> Finding {
    let plaintext = match pool {
        Some(pool) => {
            tokio::time::timeout(DB_TIMEOUT, crate::secret_box::legacy_plaintext(pool, false))
                .await
                .ok()
                .and_then(Result::ok)
        }
        None => None,
    };
    secrets_finding(crate::secret_box::configured(), plaintext)
}

fn secrets_finding(
    configured: Result<bool, crate::secret_box::SecretError>,
    plaintext: Option<usize>,
) -> Finding {
    const CHECK: &str = "Secret key";
    match (configured, plaintext) {
        (Err(error), _) => finding(CHECK, "fail", error.to_string())
            .hint("Fix the file named by RMAIL_SECRET_KEY_FILE (32 bytes, mode 600)."),
        (Ok(true), Some(count)) if count > 0 => finding(
            CHECK,
            "warn",
            format!("configured, but {count} stored secret(s) are still plaintext"),
        )
        .hint("Restart rmail: it seals them at startup."),
        (Ok(true), _) => finding(CHECK, "ok", "configured"),
        (Ok(false), count) => finding(
            CHECK,
            "warn",
            format!(
                "RMAIL_SECRET_KEY_FILE is not set: secrets are stored as plaintext ({} now)",
                count.map_or_else(|| "unknown".to_owned(), |count| count.to_string())
            ),
        )
        .hint("Create a key (openssl rand -base64 32), set RMAIL_SECRET_KEY_FILE and restart."),
    }
}

async fn alerting(pool: Option<&PgPool>) -> Finding {
    let stored = match pool {
        Some(pool) => match tokio::time::timeout(
            DB_TIMEOUT,
            sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT value FROM rmail.server_settings WHERE key = $1",
            )
            .bind(crate::alerting::SETTINGS_KEY)
            .fetch_optional(pool),
        )
        .await
        {
            Ok(Ok(value)) => Ok(value),
            _ => Err(()),
        },
        None => Err(()),
    };
    match stored {
        Ok(value) => alerting_finding(value.and_then(|v| serde_json::from_value(v).ok())),
        Err(()) => finding("Alerting", "warn", "the alerting settings cannot be read")
            .hint("Check database reachability and permissions."),
    }
}

fn alerting_finding(settings: Option<crate::alerting::Settings>) -> Finding {
    const HINT: &str = "Turn alerting on and add a mail recipient or webhook (Settings > Alerts).";
    let Some(settings) = settings.filter(|s| s.enabled) else {
        return finding("Alerting", "warn", "off: problems are not announced").hint(HINT);
    };
    let webhook = !settings.webhook.is_empty();
    if settings.emails.is_empty() && !webhook {
        return finding("Alerting", "warn", "on, but without recipients").hint(HINT);
    }
    finding(
        "Alerting",
        "ok",
        format!(
            "{} mail recipient(s){}",
            settings.emails.len(),
            if webhook { " and a webhook" } else { "" }
        ),
    )
}

pub struct DoctorState {
    pub inputs: Inputs,
    pub authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl DoctorState {
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/doctor", get(show))
            .with_state(self)
    }
}

async fn show(State(state): State<Arc<DoctorState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    let checks = run(&state.inputs).await;
    Json(json!({ "failed": failed(&checks), "checks": checks })).into_response()
}

/// The configuration finding: the core settings, then the DNS/MTA-STS ones
/// (`OUTBOUND_DNS_SERVER`, `MTA_STS_MODE`) the server would refuse at start.
fn configuration(core: Result<(), String>, dns: Option<&str>) -> Result<(), String> {
    core.and_then(|()| dns.map_or(Ok(()), |why| Err(why.to_owned())))
}

/// `rmail doctor`: the checks against the environment of this container.
pub async fn cli() -> Result<bool, String> {
    let env = |key: &str| std::env::var(key).ok();
    let config = rmail_config::Config::from_env();
    let data_dir = PathBuf::from(
        env("RMAIL_DATA_DIR")
            .or_else(|| env("DATA_DIR"))
            .unwrap_or_else(|| "/data".into()),
    );
    let pool = config.as_ref().ok().and_then(|config| {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(3))
            .connect_lazy(&config.database_url)
            .ok()
    });
    let hostname = config
        .as_ref()
        .map_or_else(|_| "localhost".to_owned(), |c| c.mail_hostname.clone());
    let tls_files = config.as_ref().ok().and_then(|c| c.tls.clone());
    let authorizer: Arc<dyn AdminAuthorizer + Send + Sync> =
        Arc::new(crate::admin_auth::AnyAuthorizer::new(Vec::new()));
    let dns = DnsHealthState::from_lookup(env, hostname, authorizer);
    let config = configuration(
        config.as_ref().map(|_| ()).map_err(ToString::to_string),
        dns.as_ref().err().copied(),
    );
    let dns = match dns {
        Ok(dns) => {
            let dns = dns.with_dnsbl(pool.clone());
            if let Some(monitor) = dns.dnsbl() {
                monitor.load_settings().await;
                monitor.check().await;
            }
            Some(Arc::new(dns))
        }
        Err(_) => None,
    };
    let inputs = Inputs {
        config,
        tls: tls_files,
        pool,
        dns,
        // open, not create: never touch the live server's spool.
        queue: crate::queue_spool::QueueSpool::open(data_dir.join("queue")).ok(),
        backup_dir: env("BACKUP_DIR").map(PathBuf::from),
        data_dir,
    };
    let findings = run(&inputs).await;
    use std::io::IsTerminal;
    print!("{}", render(&findings, std::io::stdout().is_terminal()));
    Ok(!failed(&findings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_invalid_dns_or_mta_sts_setting_fails_the_configuration() {
        let authorizer: Arc<dyn AdminAuthorizer + Send + Sync> =
            Arc::new(crate::admin_auth::AnyAuthorizer::new(Vec::new()));
        let dns = DnsHealthState::from_lookup(
            |k| (k == "MTA_STS_MODE").then(|| "strict".to_owned()),
            "mail.example.test".into(),
            authorizer,
        );
        let config = configuration(Ok(()), dns.as_ref().err().copied());
        assert!(config.as_ref().unwrap_err().contains("MTA_STS_MODE"));
        assert_eq!(configuration(Ok(()), None), Ok(()));
        assert_eq!(
            configuration(Err("core".into()), Some("dns")),
            Err("core".into())
        );
        let dir = tempfile::tempdir().unwrap();
        let findings = run(&Inputs {
            config,
            pool: None,
            dns: None,
            tls: None,
            data_dir: dir.path().to_owned(),
            backup_dir: None,
            queue: None,
        })
        .await;
        assert_eq!(
            (findings[0].check.as_str(), findings[0].status),
            ("Configuration", "fail")
        );
        assert!(failed(&findings));
    }

    #[test]
    fn database_schema_versions() {
        let known = [59, 60, 61];
        assert_eq!(database_finding(Some(&[59, 60, 61]), &known).status, "ok");
        let old = database_finding(Some(&[59]), &known);
        assert_eq!(old.status, "fail");
        assert!(old.hint.contains("rmail migrate"));
        // 61 applied, 60 still pending: not ok although 61 is the newest.
        let gap = database_finding(Some(&[59, 61]), &known);
        assert_eq!(gap.status, "fail");
        assert!(gap.detail.contains("60"), "{}", gap.detail);
        assert_eq!(
            database_finding(Some(&[59, 60, 61, 62]), &known).status,
            "warn"
        );
        assert_eq!(database_finding(None, &known).status, "ok");
    }

    #[test]
    fn secrets_need_a_key_and_no_plaintext_left() {
        use crate::secret_box::SecretError;
        assert_eq!(secrets_finding(Ok(true), Some(0)).status, "ok");
        // The database is down: its own finding says so.
        assert_eq!(secrets_finding(Ok(true), None).status, "ok");
        let left = secrets_finding(Ok(true), Some(2));
        assert_eq!(left.status, "warn");
        assert!(left.detail.contains('2') && left.hint.contains("Restart"));
        let keyless = secrets_finding(Ok(false), Some(3));
        assert_eq!(keyless.status, "warn");
        assert!(keyless.detail.contains("RMAIL_SECRET_KEY_FILE") && keyless.detail.contains('3'));
        assert_eq!(
            secrets_finding(Err(SecretError::Permissive), None).status,
            "fail"
        );
    }

    #[test]
    fn backups_go_by_age_and_the_last_verification() {
        let day = Duration::from_secs(86_400);
        let f = |age: Option<Duration>, verify| backup_finding(age, day, verify).status;
        assert_eq!(f(None, None), "warn");
        assert_eq!(f(Some(day / 2), None), "ok");
        assert_eq!(f(Some(day + Duration::from_secs(3 * 3_600)), None), "warn");
        assert_eq!(f(Some(day * 3), None), "warn");
        assert_eq!(f(Some(day * 8), None), "fail");
        assert_eq!(f(Some(day / 2), Some("2026-12-01 OK rmail-20261201")), "ok");
        assert_eq!(
            f(Some(day / 2), Some("\nverify FAILED: manifest mismatch")),
            "fail"
        );
        assert_eq!(f(Some(day / 2), Some("1733000000")), "warn");
        let stamp = r#"{"at":1796398609,"backup":"rmail-20261203-185010","failed":0,"ok":true}"#;
        assert_eq!(f(Some(day / 2), Some(stamp)), "ok");
        let bad = r#"{"at":1796398609,"backup":"rmail-20261203-185010","failed":2,"ok":false}"#;
        assert_eq!(f(Some(day / 2), Some(bad)), "fail");
        let detail = backup_finding(Some(day / 2), day, Some("passed")).detail;
        assert!(detail.contains("last verification passed"), "{detail}");
    }

    #[test]
    fn queue_alerting_and_disk_thresholds() {
        assert_eq!(queue_finding(3, 1, Some(120)).status, "ok");
        assert_eq!(queue_finding(3, 1, Some(7_200)).status, "warn");
        assert_eq!(queue_finding(5_000, 0, None).status, "warn");
        assert_eq!(alerting_finding(None).status, "warn");
        let mut on = crate::alerting::Settings {
            enabled: true,
            ..Default::default()
        };
        assert!(
            alerting_finding(Some(on.clone()))
                .detail
                .contains("without recipients")
        );
        on.emails = vec!["ops@example.com".into()];
        assert_eq!(alerting_finding(Some(on)).status, "ok");

        let dir = tempfile::tempdir().unwrap();
        let ok = disk_finding(
            "Disk data",
            dir.path(),
            crate::ops_checks::disk_report(dir.path(), 0),
        );
        assert_eq!(ok.status, "ok", "{}", ok.detail);
        let full = disk_finding(
            "Disk data",
            dir.path(),
            crate::ops_checks::disk_report(dir.path(), u64::MAX),
        );
        assert_eq!((full.status, full.hint.is_empty()), ("fail", false));
    }

    #[test]
    fn render_marks_each_line_and_failed_decides_the_exit_code() {
        let list = vec![
            finding("Configuration", "ok", "valid"),
            finding("Backups", "fail", "none").hint("Set BACKUP_DIR."),
        ];
        let text = render(&list, false);
        assert_eq!(
            text,
            "OK    Configuration: valid\nFAIL  Backups: none\n      hint: Set BACKUP_DIR.\n"
        );
        assert!(render(&list, true).contains("\x1b[31mFAIL\x1b[0m"));
        assert!(failed(&list));
        assert!(!failed(&list[..1]));
        let warn = Finding::from_item(
            "example.com",
            crate::setup_test::Item {
                id: "MX",
                status: "warn",
                detail: "d".into(),
                hint: "h",
            },
        );
        assert_eq!(
            (warn.check.as_str(), warn.status),
            ("example.com MX", "warn")
        );
    }

    #[tokio::test]
    async fn the_api_needs_an_admin_and_lists_the_checks() {
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(DoctorState {
            inputs: Inputs {
                config: Ok(()),
                pool: None,
                dns: None,
                tls: None,
                data_dir: dir.path().to_owned(),
                backup_dir: None,
                queue: None,
            },
            authorizer: Arc::new(
                crate::admin_auth::StaticToken::new("t0ken-for-tests-1234567890").unwrap(),
            ),
        });
        let call = |token: Option<&str>| {
            let mut request = axum::http::Request::get("/api/v1/admin/doctor");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            state
                .clone()
                .router()
                .oneshot(request.body(axum::body::Body::empty()).unwrap())
        };
        assert_eq!(call(None).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let response = call(Some("t0ken-for-tests-1234567890")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // No database: the database check fails, so the run failed.
        assert_eq!(body["failed"], true);
        let checks = body["checks"].as_array().unwrap();
        assert_eq!(checks[0]["check"], "Configuration");
        assert!(
            checks
                .iter()
                .any(|c| c["check"] == "Database" && c["status"] == "fail")
        );
        assert!(
            checks
                .iter()
                .any(|c| c["check"] == "Backups" && c["status"] == "warn")
        );
    }
}
