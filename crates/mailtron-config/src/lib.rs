//! Environment configuration parsing without filesystem or network access.

use std::{
    cell::Cell,
    ffi::OsString,
    fmt,
    net::SocketAddr,
    path::{Component, PathBuf},
};

pub struct Config {
    pub http_bind: SocketAddr,
    pub health_bind: SocketAddr,
    pub submission_bind: Option<SocketAddr>,
    pub smtps_bind: Option<SocketAddr>,
    pub smtp_input: Option<SmtpInputProfile>,
    pub database_url: String,
    pub tls: Option<TlsFiles>,
    pub npm_sync: Option<NpmSync>,
    pub tls_reload_interval_secs: u64,
    /// Hostname advertised by client-discovery and monitoring endpoints.
    pub mail_hostname: String,
    /// the legacy server edition marker. Mailtron never gates functionality by it.
    pub mode: String,
    pub monitoring: MonitoringConfig,
}

/// Read-only monitoring API settings.
///
/// the legacy server keeps the token in `server.ini`; mailtron takes it from the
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
}

#[derive(Debug, PartialEq, Eq)]
pub struct NpmSync {
    pub source_dir: PathBuf,
    pub interval_secs: u64,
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
            .field("smtp_input", &self.smtp_input)
            .field("database_url", &"[REDACTED]")
            .field("tls", &self.tls)
            .field("npm_sync", &self.npm_sync)
            .field("tls_reload_interval_secs", &self.tls_reload_interval_secs)
            .field("mail_hostname", &self.mail_hostname)
            .field("mode", &self.mode)
            .field("monitoring_enabled", &self.monitoring.enabled)
            .field("monitoring_token", &"[REDACTED]")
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
        let tls_reload_interval_secs = interval(&lookup, "TLS_RELOAD_INTERVAL", 5, 3600)?;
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
        let smtp_input = smtp_input_profile(&lookup)?;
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
        if tls.is_none() && (submission_bind.is_some() || smtps_bind.is_some()) {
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
        Ok(Self {
            http_bind,
            health_bind,
            submission_bind,
            smtps_bind,
            smtp_input,
            database_url,
            tls,
            npm_sync,
            tls_reload_interval_secs,
            mail_hostname,
            mode,
            monitoring,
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
