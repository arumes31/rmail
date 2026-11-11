//! Environment configuration parsing without filesystem or network access.

use std::{
    cell::Cell,
    ffi::OsString,
    fmt,
    net::SocketAddr,
    path::{Component, PathBuf},
};

pub mod acme;
pub mod relay_acl;
pub use relay_acl::{IpNetwork, RelayAcl, RelayAclError};

pub struct Config {
    pub http_bind: SocketAddr,
    pub health_bind: SocketAddr,
    pub submission_bind: Option<SocketAddr>,
    pub smtps_bind: Option<SocketAddr>,
    pub smtp_bind: Option<SocketAddr>,
    pub imap_bind: Option<SocketAddr>,
    pub imaps_bind: Option<SocketAddr>,
    pub pop3_bind: Option<SocketAddr>,
    pub pop3s_bind: Option<SocketAddr>,
    pub lmtp_bind: Option<SocketAddr>,
    pub sieve_bind: Option<SocketAddr>,
    pub smtp_input: Option<SmtpInputProfile>,
    pub database_url: String,
    pub tls: Option<TlsFiles>,
    pub npm_sync: Option<NpmSync>,
    pub tls_reload_interval_secs: u64,
    /// Reject cleartext authentication in IMAP, POP3 and ManageSieve. SMTP
    /// submission already enforces this independently.
    pub auth_require_tls: bool,
    /// Optional dedicated Dovecot/passdb connection URL. Enables SQL login for
    /// IMAP/POP3 when set; there is no implicit default.
    pub dovecot_database_url: Option<String>,
    /// Domain appended to bare mail logins when the SQL passdb is enabled.
    pub auth_default_domain: Option<String>,
    /// Hostname advertised by client-discovery and monitoring endpoints.
    pub mail_hostname: String,
    /// the legacy server edition marker. Rmail never gates functionality by it.
    pub mode: String,
    pub monitoring: MonitoringConfig,
    /// Optional operator-configured heartbeat. Disabled unless `HEARTBEAT_URL`
    /// is set; there is no vendor default.
    pub heartbeat: Option<HeartbeatConfig>,
    /// Optional bounded log-retention worker. Disabled unless
    /// `CLEANING_ENABLED=true`.
    pub cleaning: Option<CleaningConfig>,
    /// Optional quarantine maintenance scheduler using a dedicated migrator URL.
    pub quarantine_maintenance: Option<QuarantineMaintenanceConfig>,
    pub relay_acl: RelayAcl,
    /// Reverse proxies whose `X-Forwarded-For` the admin HTTP guard trusts
    /// (`HTTP_TRUSTED_PROXIES`); separate from SMTP relay permission.
    pub http_trusted_proxies: RelayAcl,
    /// Parsed the legacy server image environment. Most switches are recorded for the
    /// compatibility layer; they do not silently change rmail defaults.
    pub legacy: LegacyEnvironment,
    /// ACME certificate automation; `None` unless `ACME_ENABLED=true`.
    pub acme: Option<acme::AcmeConfig>,
}

/// Read-only monitoring API settings.
///
/// the legacy server keeps the token in `server.ini`; rmail takes it from the
/// environment so the value never enters the configuration database.
#[derive(Clone, PartialEq, Eq)]
pub struct MonitoringConfig {
    pub enabled: bool,
    pub token: String,
}

impl MonitoringConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            token: String::new(),
        }
    }
}

/// Environment switches shipped by the the legacy server container.
///
/// Presence-based flags follow an explicit truth table rather than the shell
/// `[ ! -z "$FLAG" ]` shortcut: unset, empty, `0`, `false`, `no` and `off`
/// are false, every other nonempty value is true. This is a deliberate,
/// documented deviation that keeps `DISABLE_*=0` from disabling a feature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyEnvironment {
    pub https: bool,
    pub http_port: u16,
    pub https_port: u16,
    pub app_env: String,
    pub timezone: Option<String>,
    pub disable_clamav: bool,
    pub disable_rspamd: bool,
    pub disable_roundcube: bool,
    pub disable_webmail_admin_links: bool,
    pub download_clamav_bootstrap: bool,
    pub debug: bool,
    pub elasticsearch: Option<String>,
    pub redis_maxmemory: Option<String>,
    pub redis_maxmemory_policy: Option<String>,
}

impl Default for LegacyEnvironment {
    fn default() -> Self {
        Self {
            https: true,
            http_port: 80,
            https_port: 443,
            app_env: "prod".into(),
            timezone: None,
            disable_clamav: false,
            disable_rspamd: false,
            disable_roundcube: false,
            disable_webmail_admin_links: false,
            download_clamav_bootstrap: false,
            debug: false,
            elasticsearch: None,
            redis_maxmemory: None,
            redis_maxmemory_policy: None,
        }
    }
}

/// Explicit parser configuration, independent of AUTH, relay or queue rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpAddressProfile {
    Strict,
    Postel,
}

/// Operator-selected input settings; none are inferred from Legacy defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmtpInputProfile {
    /// Already resolved strictness, not a relaying decision derived from AUTH.
    pub rfc1869_strict: bool,
    pub address_profile: SmtpAddressProfile,
    /// Zero explicitly disables the message-size comparison.
    pub max_message_bytes: u64,
    /// Full command-line budget including the terminating CRLF.
    pub max_command_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub chain_file: Option<PathBuf>,
    /// Protocol/cipher policy applied by `rmail-tls` to every listener and
    /// to NPM refreshes.
    pub policy: TlsPolicy,
}

/// Lowest TLS protocol version a listener accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMinVersion {
    /// TLS 1.2 and TLS 1.3 (the historical default).
    #[default]
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

impl TlsMinVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "1.2" | "TLS1.2" | "TLSv1.2" => Some(Self::Tls12),
            "1.3" | "TLS1.3" | "TLSv1.3" => Some(Self::Tls13),
            _ => None,
        }
    }
}

/// Bounded TLS policy. An empty cipher list keeps the provider's safe defaults;
/// a non-empty list is an exact allowlist validated by `rmail-tls`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsPolicy {
    pub min_version: TlsMinVersion,
    pub cipher_suites: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NpmSync {
    pub source_dir: PathBuf,
    pub interval_secs: u64,
}

/// Optional operator heartbeat target. The URL is a secret-bearing value (for
/// example a healthchecks.io UUID), so `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct HeartbeatConfig {
    pub url: String,
    pub interval_secs: u64,
}

impl fmt::Debug for HeartbeatConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeartbeatConfig")
            .field("url", &"[REDACTED]")
            .field("interval_secs", &self.interval_secs)
            .finish()
    }
}

/// Bounded log-retention policy. Age limits count from the file mtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleaningConfig {
    pub interval_secs: u64,
    pub log_retention_days: u64,
    pub rotated_retention_days: u64,
    /// Active-log rotation threshold; 0 disables size rotation.
    pub log_max_bytes: u64,
    /// Active-log age threshold; 0 disables age rotation.
    pub log_max_age_days: u64,
    /// Number of `.1`..`.N` rotated generations kept.
    pub log_generations: u32,
}

/// Dedicated migrator scheduler for quarantine expiry/purge. The URL is a
/// secret-bearing credential, so `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct QuarantineMaintenanceConfig {
    pub migrator_url: String,
    pub interval_secs: u64,
    pub max_expire: u32,
    pub max_purge: u32,
    pub tombstone_age_days: u64,
}

impl fmt::Debug for QuarantineMaintenanceConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuarantineMaintenanceConfig")
            .field("migrator_url", &"[REDACTED]")
            .field("interval_secs", &self.interval_secs)
            .field("max_expire", &self.max_expire)
            .field("max_purge", &self.max_purge)
            .field("tombstone_age_days", &self.tombstone_age_days)
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub field: &'static str,
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for ConfigError {}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("http_bind", &self.http_bind)
            .field("health_bind", &self.health_bind)
            .field("submission_bind", &self.submission_bind)
            .field("smtps_bind", &self.smtps_bind)
            .field("smtp_bind", &self.smtp_bind)
            .field("imap_bind", &self.imap_bind)
            .field("imaps_bind", &self.imaps_bind)
            .field("pop3_bind", &self.pop3_bind)
            .field("pop3s_bind", &self.pop3s_bind)
            .field("lmtp_bind", &self.lmtp_bind)
            .field("sieve_bind", &self.sieve_bind)
            .field("smtp_input", &self.smtp_input)
            .field("database_url", &"[REDACTED]")
            .field("tls", &self.tls)
            .field("npm_sync", &self.npm_sync)
            .field("acme", &self.acme)
            .field("tls_reload_interval_secs", &self.tls_reload_interval_secs)
            .field("auth_require_tls", &self.auth_require_tls)
            .field("dovecot_database_url", &"[REDACTED]")
            .field("auth_default_domain", &self.auth_default_domain)
            .field("mail_hostname", &self.mail_hostname)
            .field("mode", &self.mode)
            .field("monitoring_enabled", &self.monitoring.enabled)
            .field("monitoring_token", &"[REDACTED]")
            .field("heartbeat", &self.heartbeat)
            .field("cleaning", &self.cleaning)
            .field("quarantine_maintenance", &self.quarantine_maintenance)
            .field("legacy_https", &self.legacy.https)
            .field("legacy_http_port", &self.legacy.http_port)
            .field("legacy_https_port", &self.legacy.https_port)
            .field("legacy_app_env", &self.legacy.app_env)
            .field(
                "legacy_flags",
                &(
                    self.legacy.disable_clamav,
                    self.legacy.disable_rspamd,
                    self.legacy.disable_roundcube,
                    self.legacy.disable_webmail_admin_links,
                    self.legacy.download_clamav_bootstrap,
                    self.legacy.debug,
                ),
            )
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_os_lookup(|key| std::env::var_os(key))
    }

    /// Reject invalid Unicode in every consumed setting. Disabled optional settings stay unread.
    pub fn from_os_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, ConfigError> {
        let invalid_unicode = Cell::new(false);
        let parsed = Self::from_lookup(|key| {
            lookup(key).and_then(|value| match value.into_string() {
                Ok(value) => Some(value),
                Err(_) => {
                    invalid_unicode.set(true);
                    None
                }
            })
        });
        if invalid_unicode.get() {
            Err(error(
                "environment",
                "configured values must be valid Unicode",
            ))
        } else {
            parsed
        }
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let database_url =
            lookup("DATABASE_URL").ok_or_else(|| error("DATABASE_URL", "is required"))?;
        let database_target = database_url
            .strip_prefix("postgresql://")
            .or_else(|| database_url.strip_prefix("postgres://"));
        if database_target.is_none_or(str::is_empty)
            || database_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(error(
                "DATABASE_URL",
                "must be a nonempty PostgreSQL connection URL",
            ));
        }
        let http_bind = lookup("HTTP_BIND")
            .unwrap_or_else(|| "127.0.0.1:8080".into())
            .parse()
            .map_err(|_| error("HTTP_BIND", "must be an IP address and port"))?;
        let mail_hostname = advertised_hostname(&lookup)?;
        let mode = legacy_mode(&lookup)?;
        let monitoring = monitoring_config(&lookup)?;
        let heartbeat = heartbeat_config(&lookup)?;
        let cleaning = cleaning_config(&lookup)?;
        let quarantine_maintenance = quarantine_maintenance_config(&lookup)?;
        let legacy = legacy_environment(&lookup)?;
        let relay_acl = match lookup("RELAY_NETWORKS").or_else(|| lookup("RELAY_ACL")) {
            Some(networks) => RelayAcl::parse(&networks).map_err(|_| {
                error(
                    "RELAY_NETWORKS",
                    "must be a valid list of CIDR subnets or IP addresses",
                )
            })?,
            None => RelayAcl::loopback_only(),
        };
        let http_trusted_proxies = match lookup("HTTP_TRUSTED_PROXIES") {
            Some(networks) => RelayAcl::parse(&networks).map_err(|_| {
                error(
                    "HTTP_TRUSTED_PROXIES",
                    "must be a valid list of CIDR subnets or IP addresses",
                )
            })?,
            None => RelayAcl::loopback_only(),
        };
        let tls_reload_interval_secs = interval(&lookup, "TLS_RELOAD_INTERVAL", 5, 3600)?;
        let auth_require_tls = match lookup("AUTH_REQUIRE_TLS").as_deref() {
            None | Some("true") => true,
            Some("false") => false,
            Some(_) => return Err(error("AUTH_REQUIRE_TLS", "must be true or false")),
        };
        let dovecot_database_url = match lookup("DOVECOT_DATABASE_URL") {
            None => None,
            Some(url) => {
                let target = url
                    .strip_prefix("postgresql://")
                    .or_else(|| url.strip_prefix("postgres://"));
                if target.is_none_or(str::is_empty)
                    || url.len() > 2048
                    || url.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(error(
                        "DOVECOT_DATABASE_URL",
                        "must be a nonempty PostgreSQL connection URL without whitespace or control characters",
                    ));
                }
                Some(url)
            }
        };
        let auth_default_domain = match lookup("AUTH_DEFAULT_DOMAIN") {
            None => None,
            Some(domain) => {
                let domain = domain.trim().trim_end_matches('.');
                if !valid_domain_name(domain) {
                    return Err(error(
                        "AUTH_DEFAULT_DOMAIN",
                        "must be a DNS domain name without whitespace or control characters",
                    ));
                }
                Some(domain.to_ascii_lowercase())
            }
        };
        let health_bind: SocketAddr = lookup("HEALTH_BIND")
            .unwrap_or_else(|| "127.0.0.1:8081".into())
            .parse()
            .map_err(|_| error("HEALTH_BIND", "must be a loopback IP address and port"))?;
        if !health_bind.ip().is_loopback() {
            return Err(error(
                "HEALTH_BIND",
                "must be a loopback IP address and port",
            ));
        }
        let submission_bind = optional_bind(&lookup, "SUBMISSION_BIND")?;
        let smtps_bind = optional_bind(&lookup, "SMTPS_BIND")?;
        let smtp_bind = optional_bind(&lookup, "SMTP_BIND")?;
        let imap_bind = optional_bind(&lookup, "IMAP_BIND")?;
        let imaps_bind = optional_bind(&lookup, "IMAPS_BIND")?;
        let pop3_bind = optional_bind(&lookup, "POP3_BIND")?;
        let pop3s_bind = optional_bind(&lookup, "POP3S_BIND")?;
        let lmtp_bind = optional_bind(&lookup, "LMTP_BIND")?;
        let sieve_bind = match optional_bind(&lookup, "SIEVE_BIND")? {
            Some(bind) => Some(bind),
            None => optional_bind(&lookup, "MANAGESIEVE_BIND")?,
        };
        let smtp_input = smtp_input_profile(&lookup)?;
        let tls_policy = tls_policy(&lookup)?;
        let cert = optional_path(&lookup, "TLS_CERT_FILE")?;
        let key = optional_path(&lookup, "TLS_KEY_FILE")?;
        let chain = optional_path(&lookup, "TLS_CHAIN_FILE")?;
        let tls = match cert {
            Some(cert_file) => {
                let key_file = key.unwrap_or_else(|| cert_file.clone());
                if chain
                    .as_ref()
                    .is_some_and(|chain| chain == &cert_file || chain == &key_file)
                {
                    return Err(error(
                        "TLS_CHAIN_FILE",
                        "must differ from certificate and key paths",
                    ));
                }
                Some(TlsFiles {
                    cert_file,
                    key_file,
                    chain_file: chain,
                    policy: tls_policy,
                })
            }
            None if key.is_some() || chain.is_some() => {
                return Err(error(
                    "TLS_CERT_FILE",
                    "is required when a key or chain is configured",
                ));
            }
            None => None,
        };
        if tls.is_none()
            && (submission_bind.is_some()
                || smtps_bind.is_some()
                || imaps_bind.is_some()
                || pop3s_bind.is_some())
        {
            return Err(error(
                "TLS_CERT_FILE",
                "is required when a submission or SMTPS listener is enabled",
            ));
        }
        let binds = [
            ("HTTP_BIND", Some(http_bind)),
            ("HEALTH_BIND", tls.as_ref().map(|_| health_bind)),
            ("SUBMISSION_BIND", submission_bind),
            ("SMTPS_BIND", smtps_bind),
            ("SMTP_BIND", smtp_bind),
            ("IMAP_BIND", imap_bind),
            ("IMAPS_BIND", imaps_bind),
            ("POP3_BIND", pop3_bind),
            ("POP3S_BIND", pop3s_bind),
            ("LMTP_BIND", lmtp_bind),
            ("SIEVE_BIND", sieve_bind),
        ];
        for (index, (field, bind)) in binds.iter().enumerate() {
            if let Some(bind) = bind
                && bind.port() != 0
                && binds[..index]
                    .iter()
                    .any(|(_, earlier)| earlier.as_ref() == Some(bind))
            {
                return Err(error(
                    field,
                    "must differ from other active listener addresses",
                ));
            }
        }
        // Port zero requests independent ephemeral ports. Wildcard/dual-stack
        // overlap remains an OS bind check; only exact addresses are compared.
        let npm_enabled = match lookup("NPM_CERT_SYNC_ENABLED").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(error("NPM_CERT_SYNC_ENABLED", "must be true or false")),
        };
        let npm_sync = if npm_enabled {
            let source_dir = optional_path(&lookup, "NPM_CERT_SOURCE_DIR")?.ok_or_else(|| {
                error(
                    "NPM_CERT_SOURCE_DIR",
                    "is required when certificate sync is enabled",
                )
            })?;
            let files = tls.as_ref().ok_or_else(|| {
                error(
                    "TLS_CERT_FILE",
                    "is required when certificate sync is enabled",
                )
            })?;
            // The copier writes certificate and private key as distinct files. A shared
            // bundle is supported when externally managed, but cannot be two copy targets.
            if files.cert_file == files.key_file {
                return Err(error(
                    "TLS_KEY_FILE",
                    "must differ from the certificate path when sync is enabled",
                ));
            }
            // Paths are only checked lexically here. The copier must additionally
            // verify resolved paths/symlinks before opening any destination for writing.
            let targets = [&files.cert_file, &files.key_file]
                .into_iter()
                .chain(files.chain_file.iter());
            if source_dir
                .components()
                .any(|part| part == Component::ParentDir)
            {
                return Err(error(
                    "NPM_CERT_SOURCE_DIR",
                    "must not contain parent-directory components",
                ));
            }
            for target in targets {
                if target.components().any(|part| part == Component::ParentDir)
                    || target.starts_with(&source_dir)
                {
                    return Err(error(
                        "NPM_CERT_SYNC_ENABLED",
                        "copy targets must be outside the source directory and contain no parent-directory components",
                    ));
                }
            }
            Some(NpmSync {
                source_dir,
                interval_secs: interval(&lookup, "NPM_CERT_SYNC_INTERVAL", 60, 86400)?,
            })
        } else {
            None
        };
        let acme = acme::acme_config(&lookup, &mail_hostname, tls.as_ref(), npm_sync.is_some())?;
        Ok(Self {
            http_bind,
            health_bind,
            submission_bind,
            smtps_bind,
            smtp_bind,
            imap_bind,
            imaps_bind,
            pop3_bind,
            pop3s_bind,
            lmtp_bind,
            sieve_bind,
            smtp_input,
            database_url,
            tls,
            npm_sync,
            tls_reload_interval_secs,
            auth_require_tls,
            dovecot_database_url,
            auth_default_domain,
            mail_hostname,
            mode,
            monitoring,
            heartbeat,
            cleaning,
            quarantine_maintenance,
            relay_acl,
            http_trusted_proxies,
            legacy,
            acme,
        })
    }
}

fn advertised_hostname(lookup: &impl Fn(&str) -> Option<String>) -> Result<String, ConfigError> {
    let value = lookup("MAIL_HOSTNAME").unwrap_or_else(|| "localhost".into());
    if value.is_empty()
        || value.len() > 253
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(error(
            "MAIL_HOSTNAME",
            "must be a nonempty hostname without whitespace or control characters",
        ));
    }
    Ok(value)
}

fn legacy_mode(lookup: &impl Fn(&str) -> Option<String>) -> Result<String, ConfigError> {
    let mode = lookup("MODE")
        .unwrap_or_else(|| "FREE".into())
        .to_ascii_uppercase();
    match mode.as_str() {
        "FREE" | "PRO" => Ok(mode),
        _ => Err(error("MODE", "must be FREE or PRO")),
    }
}

fn heartbeat_config(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<HeartbeatConfig>, ConfigError> {
    let Some(url) = lookup("HEARTBEAT_URL") else {
        // No vendor default: the heartbeat is off unless an operator sets it.
        return Ok(None);
    };
    if url.len() < 8
        || url.len() > 2048
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || !(url.starts_with("http://") || url.starts_with("https://"))
        || url.contains('#')
    {
        return Err(error(
            "HEARTBEAT_URL",
            "must be an http(s) URL without whitespace, control characters or fragment",
        ));
    }
    let authority = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .unwrap_or_default();
    if authority.contains('@') {
        return Err(error("HEARTBEAT_URL", "must not contain user credentials"));
    }
    let interval_secs = interval(lookup, "HEARTBEAT_INTERVAL", 60, 86400)?;
    if interval_secs < 10 {
        return Err(error(
            "HEARTBEAT_INTERVAL",
            "must be between 10 and 86400 seconds",
        ));
    }
    Ok(Some(HeartbeatConfig { url, interval_secs }))
}

fn cleaning_config(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<CleaningConfig>, ConfigError> {
    let enabled = match lookup("CLEANING_ENABLED").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err(error("CLEANING_ENABLED", "must be true or false")),
    };
    if !enabled {
        // Disabled optional settings are not read.
        return Ok(None);
    }
    let interval_secs = interval(lookup, "CLEANING_INTERVAL", 3600, 86400)?;
    if interval_secs < 60 {
        return Err(error(
            "CLEANING_INTERVAL",
            "must be between 60 and 86400 seconds",
        ));
    }
    let log_retention_days = retention_days(lookup, "CLEANING_LOG_RETENTION_DAYS", 30)?;
    let rotated_retention_days = retention_days(lookup, "CLEANING_ROTATED_RETENTION_DAYS", 14)?;
    let log_max_bytes = match lookup("CLEANING_LOG_MAX_BYTES") {
        None => 10 * 1024 * 1024,
        Some(value) => match value.parse::<u64>() {
            Ok(bytes) if bytes == 0 || (1..=1024 * 1024 * 1024).contains(&bytes) => bytes,
            _ => {
                return Err(error(
                    "CLEANING_LOG_MAX_BYTES",
                    "must be 0 or between 1 and 1073741824 bytes",
                ));
            }
        },
    };
    let log_max_age_days = match lookup("CLEANING_LOG_MAX_AGE_DAYS") {
        None => 7,
        Some(value) => match value.parse::<u64>() {
            Ok(days) if days == 0 || (1..=3650).contains(&days) => days,
            _ => {
                return Err(error(
                    "CLEANING_LOG_MAX_AGE_DAYS",
                    "must be 0 or between 1 and 3650 days",
                ));
            }
        },
    };
    let log_generations = match lookup("CLEANING_LOG_GENERATIONS") {
        None => 5,
        Some(value) => match value.parse::<u32>() {
            Ok(generations) if (1..=20).contains(&generations) => generations,
            _ => {
                return Err(error(
                    "CLEANING_LOG_GENERATIONS",
                    "must be between 1 and 20",
                ));
            }
        },
    };
    Ok(Some(CleaningConfig {
        interval_secs,
        log_retention_days,
        rotated_retention_days,
        log_max_bytes,
        log_max_age_days,
        log_generations,
    }))
}

fn retention_days(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match lookup(field) {
        None => Ok(default),
        Some(value) => match value.parse::<u64>() {
            Ok(days) if (1..=3650).contains(&days) => Ok(days),
            _ => Err(error(field, "must be between 1 and 3650 days")),
        },
    }
}

fn quarantine_maintenance_config(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<QuarantineMaintenanceConfig>, ConfigError> {
    let Some(migrator_url) = lookup("QUARANTINE_MAINTENANCE_URL") else {
        // No scheduler without an explicit dedicated migrator URL.
        return Ok(None);
    };
    let target = migrator_url
        .strip_prefix("postgresql://")
        .or_else(|| migrator_url.strip_prefix("postgres://"));
    if migrator_url.len() > 2048
        || target.is_none_or(str::is_empty)
        || migrator_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(error(
            "QUARANTINE_MAINTENANCE_URL",
            "must be a nonempty PostgreSQL connection URL without whitespace or control characters",
        ));
    }
    let interval_secs = interval(lookup, "QUARANTINE_MAINTENANCE_INTERVAL", 3600, 86400)?;
    if interval_secs < 60 {
        return Err(error(
            "QUARANTINE_MAINTENANCE_INTERVAL",
            "must be between 60 and 86400 seconds",
        ));
    }
    let max_expire = maintenance_limit(lookup, "QUARANTINE_MAINTENANCE_MAX_EXPIRE", 32)?;
    let max_purge = maintenance_limit(lookup, "QUARANTINE_MAINTENANCE_MAX_PURGE", 32)?;
    let tombstone_age_days = retention_days(lookup, "QUARANTINE_TOMBSTONE_AGE_DAYS", 7)?;
    Ok(Some(QuarantineMaintenanceConfig {
        migrator_url,
        interval_secs,
        max_expire,
        max_purge,
        tombstone_age_days,
    }))
}

fn maintenance_limit(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    default: u32,
) -> Result<u32, ConfigError> {
    match lookup(field) {
        None => Ok(default),
        Some(value) => match value.parse::<u32>() {
            Ok(limit) if (1..=128).contains(&limit) => Ok(limit),
            _ => Err(error(field, "must be between 1 and 128")),
        },
    }
}

fn valid_domain_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn monitoring_config(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<MonitoringConfig, ConfigError> {
    let enabled = match lookup("MONITORING_ENABLED").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(error("MONITORING_ENABLED", "must be true or false"));
        }
    };
    if !enabled {
        // Disabled optional settings are not read, so a broken token cannot
        // prevent the service from starting while the API is off.
        return Ok(MonitoringConfig::disabled());
    }
    let token = lookup("MONITORING_TOKEN").ok_or_else(|| {
        error(
            "MONITORING_TOKEN",
            "is required when MONITORING_ENABLED is true",
        )
    })?;
    if token.len() < 16
        || token.len() > 256
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(error(
            "MONITORING_TOKEN",
            "must be 16 to 256 bytes without whitespace or control characters",
        ));
    }
    Ok(MonitoringConfig {
        enabled: true,
        token,
    })
}

fn legacy_environment(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<LegacyEnvironment, ConfigError> {
    let https = match lookup("HTTPS").as_deref() {
        None => true,
        Some(value) => !legacy_false_word(value),
    };
    let http_port = legacy_port(lookup, "HTTP_PORT", 80)?;
    let https_port = legacy_port(lookup, "HTTPS_PORT", 443)?;
    let app_env = lookup("APP_ENV").unwrap_or_else(|| "prod".into());
    if app_env.is_empty()
        || app_env.len() > 32
        || app_env.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(error(
            "APP_ENV",
            "must be 1 to 32 bytes without whitespace or control characters",
        ));
    }
    Ok(LegacyEnvironment {
        https,
        http_port,
        https_port,
        app_env,
        timezone: optional_text(lookup, "TZ", 64)?,
        disable_clamav: legacy_flag(lookup, "DISABLE_CLAMAV"),
        disable_rspamd: legacy_flag(lookup, "DISABLE_RSPAMD"),
        disable_roundcube: legacy_flag(lookup, "DISABLE_ROUNDCUBE"),
        disable_webmail_admin_links: legacy_flag(lookup, "DISABLE_WEBMAIL_ADMIN_LINKS"),
        download_clamav_bootstrap: legacy_flag(lookup, "DOWNLOAD_CLAMAV_BOOTSTRAP"),
        debug: legacy_flag(lookup, "DEBUG"),
        elasticsearch: optional_text(lookup, "ELASTICSEARCH", 255)?,
        redis_maxmemory: optional_text(lookup, "REDIS_MAXMEMORY", 64)?,
        redis_maxmemory_policy: optional_text(lookup, "REDIS_MAXMEMORY_POLICY", 64)?,
    })
}

fn legacy_port(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    default: u16,
) -> Result<u16, ConfigError> {
    match lookup(field) {
        None => Ok(default),
        Some(value) => match value.parse::<u16>() {
            Ok(port) if port != 0 => Ok(port),
            _ => Err(error(field, "must be a port between 1 and 65535")),
        },
    }
}

fn legacy_flag(lookup: &impl Fn(&str) -> Option<String>, field: &str) -> bool {
    match lookup(field) {
        None => false,
        Some(value) => !value.is_empty() && !legacy_false_word(&value),
    }
}

fn legacy_false_word(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn optional_text(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    max: usize,
) -> Result<Option<String>, ConfigError> {
    match lookup(field) {
        None => Ok(None),
        Some(value) if value.is_empty() => Ok(None),
        Some(value) => {
            if value.len() > max || value.chars().any(char::is_control) {
                return Err(error(field, "is too long or contains control characters"));
            }
            Ok(Some(value))
        }
    }
}

fn error(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError { field, reason }
}

fn smtp_input_profile(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Option<SmtpInputProfile>, ConfigError> {
    match lookup("SMTP_INPUT_PROFILE").as_deref() {
        None => return Ok(None),
        Some("haraka-3.3.5") => {}
        Some(_) => {
            return Err(error(
                "SMTP_INPUT_PROFILE",
                "must be haraka-3.3.5 when configured",
            ));
        }
    }
    let rfc1869_strict = match lookup("SMTP_RFC1869_STRICT").as_deref() {
        Some("true") => true,
        Some("false") => false,
        _ => {
            return Err(error(
                "SMTP_RFC1869_STRICT",
                "must be explicitly true or false",
            ));
        }
    };
    let address_profile = match lookup("SMTP_ADDRESS_PROFILE").as_deref() {
        Some("strict") => SmtpAddressProfile::Strict,
        Some("postel") => SmtpAddressProfile::Postel,
        _ => {
            return Err(error(
                "SMTP_ADDRESS_PROFILE",
                "must be explicitly strict or postel",
            ));
        }
    };
    let max_message_bytes =
        canonical_unsigned(lookup, "SMTP_MAX_MESSAGE_BYTES", 0, 9_007_199_254_740_991)?;
    let max_command_bytes = canonical_unsigned(lookup, "SMTP_COMMAND_LINE_BYTES", 2, 65_536)?;
    Ok(Some(SmtpInputProfile {
        rfc1869_strict,
        address_profile,
        max_message_bytes,
        // The validated upper bound fits usize even on 32-bit targets.
        max_command_bytes: max_command_bytes as usize,
    }))
}

fn canonical_unsigned(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    minimum: u64,
    maximum: u64,
) -> Result<u64, ConfigError> {
    const REASON: &str = "must be canonical unsigned decimal within the documented bounds";
    let value = lookup(field).ok_or_else(|| error(field, REASON))?;
    // Bound input before the decimal parser or byte scan. These configured
    // maxima are metadata, not values copied from the environment.
    if value.is_empty()
        || value.len() > maximum.to_string().len()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(error(field, REASON));
    }
    match value.parse::<u64>() {
        Ok(number) if (minimum..=maximum).contains(&number) => Ok(number),
        _ => Err(error(field, REASON)),
    }
}

fn optional_bind(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
) -> Result<Option<SocketAddr>, ConfigError> {
    lookup(field)
        .map(|value| {
            value
                .parse()
                .map_err(|_| error(field, "must be an IP address and port"))
        })
        .transpose()
}

fn optional_path(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
) -> Result<Option<PathBuf>, ConfigError> {
    lookup(field)
        .map(|value| {
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                Err(error(
                    field,
                    "must be a nonempty file path without control characters",
                ))
            } else {
                Ok(PathBuf::from(value))
            }
        })
        .transpose()
}

fn interval(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    default: u64,
    maximum: u64,
) -> Result<u64, ConfigError> {
    match lookup(field) {
        None => Ok(default),
        Some(value) => match value.parse::<u64>() {
            Ok(seconds) if seconds > 0 && seconds <= maximum => Ok(seconds),
            _ => Err(error(
                field,
                "must be an integer within the documented interval bounds",
            )),
        },
    }
}

/// Parse the central TLS policy. The cipher-suite names are validated here for
/// shape only; `rmail-tls` resolves them against the crypto provider and
/// fails closed on unknown or unavailable suites.
fn tls_policy(lookup: &impl Fn(&str) -> Option<String>) -> Result<TlsPolicy, ConfigError> {
    let min_version = match lookup("TLS_MIN_VERSION") {
        None => TlsMinVersion::Tls12,
        Some(value) => TlsMinVersion::parse(&value)
            .ok_or_else(|| error("TLS_MIN_VERSION", "must be 1.2 or 1.3"))?,
    };
    let cipher_suites = match lookup("TLS_CIPHER_SUITES") {
        None => Vec::new(),
        Some(value) => parse_cipher_suites(&value)?,
    };
    Ok(TlsPolicy {
        min_version,
        cipher_suites,
    })
}

fn parse_cipher_suites(value: &str) -> Result<Vec<String>, ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(error(
            "TLS_CIPHER_SUITES",
            "must not be empty when set; omit it to use provider defaults",
        ));
    }
    let mut suites: Vec<String> = Vec::new();
    for raw in value.split(',') {
        let suite = raw.trim();
        if suite.is_empty()
            || suite.len() > 64
            || !suite
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(error(
                "TLS_CIPHER_SUITES",
                "must be a comma-separated list of cipher-suite names",
            ));
        }
        if suites.iter().any(|existing| existing == suite) {
            return Err(error(
                "TLS_CIPHER_SUITES",
                "must not contain duplicate cipher suites",
            ));
        }
        if suites.len() >= 16 {
            return Err(error(
                "TLS_CIPHER_SUITES",
                "must contain at most 16 cipher suites",
            ));
        }
        suites.push(suite.to_owned());
    }
    Ok(suites)
}
