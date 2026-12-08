//! ACME (Let's Encrypt) certificate automation settings.
//!
//! Parsing never touches the filesystem: `*_FILE` secrets are recorded as
//! paths and only read by [`Secret::resolve`] when the service starts.

use std::{fmt, net::SocketAddr, path::PathBuf};

use crate::{ConfigError, TlsFiles, error, optional_path};

pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const MAX_SECRET_BYTES: usize = 4096;
const MAX_DOMAINS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcmeChallenge {
    Http01,
    Dns01,
}

impl AcmeChallenge {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
        }
    }
}

/// A credential given inline or as `*_FILE`. `Debug` never shows the value.
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    Value(String),
    File(PathBuf),
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(_) => formatter.write_str("Secret([REDACTED])"),
            Self::File(path) => write!(formatter, "Secret(file {})", path.display()),
        }
    }
}

impl Secret {
    /// Return the inline value or the trimmed file content.
    pub fn resolve(&self) -> Result<String, ConfigError> {
        let value = match self {
            Self::Value(value) => value.clone(),
            Self::File(path) => {
                let metadata = std::fs::metadata(path)
                    .map_err(|_| error("ACME secret file", "cannot be read"))?;
                if !metadata.is_file() || metadata.len() > MAX_SECRET_BYTES as u64 {
                    return Err(error("ACME secret file", "must be a small regular file"));
                }
                std::fs::read_to_string(path)
                    .map_err(|_| error("ACME secret file", "cannot be read as UTF-8"))?
                    .trim()
                    .to_owned()
            }
        };
        if value.is_empty() || value.len() > MAX_SECRET_BYTES || value.chars().any(char::is_control)
        {
            return Err(error(
                "ACME secret",
                "must be nonempty, at most 4096 bytes and without control characters",
            ));
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsProviderConfig {
    Cloudflare {
        api_token: Secret,
    },
    Hetzner {
        api_token: Secret,
    },
    DigitalOcean {
        token: Secret,
    },
    Desec {
        token: Secret,
    },
    /// Hook run as `<path> present|cleanup <fqdn> <value>`.
    Exec {
        path: PathBuf,
    },
}

impl DnsProviderConfig {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Cloudflare { .. } => "cloudflare",
            Self::Hetzner { .. } => "hetzner",
            Self::DigitalOcean { .. } => "digitalocean",
            Self::Desec { .. } => "desec",
            Self::Exec { .. } => "exec",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcmeConfig {
    pub directory_url: String,
    pub email: Option<String>,
    /// Lowercase ASCII names; `*.` prefixes only with dns-01.
    pub domains: Vec<String>,
    pub challenge: AcmeChallenge,
    /// Optional dedicated plain-HTTP listener for http-01 (for example `0.0.0.0:80`).
    pub http_bind: Option<SocketAddr>,
    pub dns_provider: Option<DnsProviderConfig>,
    /// Recursive resolver used to confirm TXT propagation.
    pub dns_resolver: SocketAddr,
    pub propagation_timeout_secs: u64,
    pub renew_before_days: u64,
    /// `None` means `<data dir>/acme/account.json`.
    pub account_key_file: Option<PathBuf>,
    pub ca_bundle: Option<PathBuf>,
}

pub(crate) fn acme_config(
    lookup: &impl Fn(&str) -> Option<String>,
    mail_hostname: &str,
    tls: Option<&TlsFiles>,
    npm_sync_enabled: bool,
) -> Result<Option<AcmeConfig>, ConfigError> {
    match lookup("ACME_ENABLED").as_deref() {
        None | Some("false") => return Ok(None),
        Some("true") => {}
        Some(_) => return Err(error("ACME_ENABLED", "must be true or false")),
    }
    if npm_sync_enabled {
        return Err(error(
            "ACME_ENABLED",
            "cannot be combined with NPM_CERT_SYNC_ENABLED (single certificate writer)",
        ));
    }
    let files = tls.ok_or_else(|| {
        error(
            "TLS_CERT_FILE",
            "is required as the ACME certificate target",
        )
    })?;
    if files.cert_file == files.key_file {
        return Err(error(
            "TLS_KEY_FILE",
            "must differ from the certificate path when ACME is enabled",
        ));
    }
    let directory_url =
        lookup("ACME_DIRECTORY_URL").unwrap_or_else(|| LETS_ENCRYPT_PRODUCTION.into());
    if !directory_url.starts_with("https://")
        || directory_url.len() > 2048
        || directory_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(error(
            "ACME_DIRECTORY_URL",
            "must be an https URL without whitespace or control characters",
        ));
    }
    let email = match lookup("ACME_EMAIL") {
        None => None,
        Some(email) => {
            let email = email.trim().to_owned();
            let valid = email.len() <= 254
                && email
                    .split_once('@')
                    .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
                && !email
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == ',');
            if !valid {
                return Err(error("ACME_EMAIL", "must be a single e-mail address"));
            }
            Some(email)
        }
    };
    let challenge = match lookup("ACME_CHALLENGE").as_deref() {
        None | Some("http-01") => AcmeChallenge::Http01,
        Some("dns-01") => AcmeChallenge::Dns01,
        Some(_) => return Err(error("ACME_CHALLENGE", "must be http-01 or dns-01")),
    };
    let raw_domains = lookup("ACME_DOMAINS").unwrap_or_else(|| mail_hostname.to_owned());
    let mut domains: Vec<String> = Vec::new();
    for raw in raw_domains.split(',') {
        let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let (wildcard, base) = match domain.strip_prefix("*.") {
            Some(base) => (true, base),
            None => (false, domain.as_str()),
        };
        if !valid_acme_name(base) {
            return Err(error(
                "ACME_DOMAINS",
                "must be a comma-separated list of public DNS names (ASCII, at least two labels)",
            ));
        }
        if wildcard && challenge == AcmeChallenge::Http01 {
            return Err(error(
                "ACME_DOMAINS",
                "wildcard names require ACME_CHALLENGE=dns-01",
            ));
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if domains.len() > MAX_DOMAINS {
        return Err(error("ACME_DOMAINS", "must list at most 100 names"));
    }
    let http_bind = match lookup("ACME_HTTP_BIND") {
        None => None,
        Some(value) => Some(
            value
                .parse()
                .map_err(|_| error("ACME_HTTP_BIND", "must be an IP address and port"))?,
        ),
    };
    let dns_provider = match challenge {
        AcmeChallenge::Http01 => None,
        AcmeChallenge::Dns01 => Some(dns_provider(lookup)?),
    };
    let dns_resolver = lookup("ACME_DNS_RESOLVER")
        .unwrap_or_else(|| "1.1.1.1:53".into())
        .parse::<SocketAddr>()
        .ok()
        .filter(|address| address.port() != 0 && !address.ip().is_unspecified())
        .ok_or_else(|| error("ACME_DNS_RESOLVER", "must be an IP address and port"))?;
    let propagation_timeout_secs =
        bounded(lookup, "ACME_DNS_PROPAGATION_TIMEOUT_SECS", 300, 10, 3600)?;
    let mut renew_before_days = bounded(lookup, "ACME_RENEW_BEFORE_DAYS", 30, 1, 60)?;
    // Renewal starts before the 7-day expiry alert; 1..7 (valid before) still start.
    if renew_before_days < MIN_RENEW_BEFORE_DAYS {
        eprintln!(
            "rmail: warning: ACME_RENEW_BEFORE_DAYS={renew_before_days} is inside the 7-day \
             certificate alert; using {MIN_RENEW_BEFORE_DAYS}"
        );
        renew_before_days = MIN_RENEW_BEFORE_DAYS;
    }
    Ok(Some(AcmeConfig {
        directory_url,
        email,
        domains,
        challenge,
        http_bind,
        dns_provider,
        dns_resolver,
        propagation_timeout_secs,
        renew_before_days,
        account_key_file: optional_path(lookup, "ACME_ACCOUNT_KEY_FILE")?,
        ca_bundle: optional_path(lookup, "ACME_CA_BUNDLE")?,
    }))
}

fn dns_provider(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<DnsProviderConfig, ConfigError> {
    Ok(match lookup("ACME_DNS_PROVIDER").as_deref() {
        Some("cloudflare") => DnsProviderConfig::Cloudflare {
            api_token: secret(lookup, "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_TOKEN_FILE")?,
        },
        Some("hetzner") => DnsProviderConfig::Hetzner {
            api_token: secret(
                lookup,
                "HETZNER_DNS_API_TOKEN",
                "HETZNER_DNS_API_TOKEN_FILE",
            )?,
        },
        Some("digitalocean") => DnsProviderConfig::DigitalOcean {
            token: secret(lookup, "DIGITALOCEAN_TOKEN", "DIGITALOCEAN_TOKEN_FILE")?,
        },
        Some("desec") => DnsProviderConfig::Desec {
            token: secret(lookup, "DESEC_TOKEN", "DESEC_TOKEN_FILE")?,
        },
        Some("exec") => DnsProviderConfig::Exec {
            path: optional_path(lookup, "ACME_DNS_EXEC")?
                .filter(|path| path.is_absolute())
                .ok_or_else(|| {
                    error(
                        "ACME_DNS_EXEC",
                        "must be an absolute path to the hook program",
                    )
                })?,
        },
        _ => {
            return Err(error(
                "ACME_DNS_PROVIDER",
                "must be cloudflare, hetzner, digitalocean, desec or exec for dns-01",
            ));
        }
    })
}

fn secret(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    file_field: &'static str,
) -> Result<Secret, ConfigError> {
    match (lookup(field), optional_path(lookup, file_field)?) {
        (Some(_), Some(_)) => Err(error(
            field,
            "must not be set together with its _FILE variant",
        )),
        (Some(value), None) => {
            let value = value.trim().to_owned();
            if value.is_empty()
                || value.len() > MAX_SECRET_BYTES
                || value.chars().any(char::is_control)
            {
                return Err(error(field, "must be nonempty without control characters"));
            }
            Ok(Secret::Value(value))
        }
        (None, Some(path)) => Ok(Secret::File(path)),
        (None, None) => Err(error(field, "is required for the selected DNS provider")),
    }
}

/// Fewest renewal days: one more than the certificate alert's 7.
const MIN_RENEW_BEFORE_DAYS: u64 = 8;

fn bounded(
    lookup: &impl Fn(&str) -> Option<String>,
    field: &'static str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, ConfigError> {
    match lookup(field) {
        None => Ok(default),
        Some(value) => match value.trim().parse::<u64>() {
            Ok(number) if (minimum..=maximum).contains(&number) => Ok(number),
            _ => Err(error(field, "is outside the documented bounds")),
        },
    }
}

fn valid_acme_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').count() >= 2
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
