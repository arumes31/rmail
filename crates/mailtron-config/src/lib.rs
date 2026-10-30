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
    pub database_url: String,
    pub tls: Option<TlsFiles>,
    pub npm_sync: Option<NpmSync>,
    pub tls_reload_interval_secs: u64,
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
            .field("database_url", &"[REDACTED]")
            .field("tls", &self.tls)
            .field("npm_sync", &self.npm_sync)
            .field("tls_reload_interval_secs", &self.tls_reload_interval_secs)
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_os_lookup(|key| std::env::var_os(key))
    }

    /// Reject invalid Unicode in every consumed setting. Unused NPM settings stay unread.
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
            database_url,
            tls,
            npm_sync,
            tls_reload_interval_secs,
        })
    }
}

fn error(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError { field, reason }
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
