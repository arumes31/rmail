//! ACME (Let's Encrypt) certificate issuance and renewal.
//!
//! One background task checks the configured certificate on startup and every
//! 12 hours. It renews when fewer than `ACME_RENEW_BEFORE_DAYS` remain or the
//! certificate names differ from `ACME_DOMAINS`, using http-01 (in-memory
//! responder) or dns-01 (provider API or exec hook). The new key and full
//! chain go through the same validated atomic writer as the admin upload
//! ([`crate::tls_admin::TlsUploader`]); the running listeners pick the files up
//! through their existing reload watcher, so no restart is needed.
//!
//! The process is the only certificate writer: configuration refuses ACME
//! together with the NPM certificate copier. Logs contain domain names and
//! outcomes only, never keys, tokens or key authorizations.

pub mod dns;
pub mod http01;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::Limited;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rmail_config::TlsFiles;
use rmail_config::acme::{AcmeChallenge, AcmeConfig};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use serde_json::json;

use self::dns::DnsProvider;
use self::http01::ChallengeTokens;
use crate::admin_auth::AdminAuthorizer;
use crate::dns::{DnsResolver, ResolverConfig, UdpTcpResolver};
use crate::tls_admin::{TlsAdminLimits, TlsUploadRequest, TlsUploader};

pub type HttpsClient = Client<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>;

const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);
const FIRST_BACKOFF: Duration = Duration::from_secs(3600);
const MAX_BACKOFF: Duration = Duration::from_secs(24 * 3600);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;
const DNS_POLL: Duration = Duration::from_secs(5);
const MAX_ERROR_CHARS: usize = 300;
/// "Renew now" is refused this long after the last request or attempt, so
/// repeated clicks never queue a second order (Let's Encrypt rate limits).
const RENEW_COOLDOWN_SECS: u64 = 10 * 60;

/// HTTP client for the ACME CA and DNS provider APIs: webpki roots plus an
/// optional extra CA bundle (for a test CA such as Pebble). Enforces HTTPS.
pub fn https_client(ca_bundle: Option<&Path>) -> Result<HttpsClient, String> {
    build_client(ca_bundle, true)
}

#[cfg(test)]
pub(crate) fn http_or_https_client(ca_bundle: Option<&Path>) -> Result<HttpsClient, String> {
    build_client(ca_bundle, false)
}

fn build_client(ca_bundle: Option<&Path>, https_only: bool) -> Result<HttpsClient, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_bundle {
        for certificate in CertificateDer::pem_file_iter(path)
            .map_err(|_| "ACME_CA_BUNDLE cannot be read".to_owned())?
        {
            roots
                .add(certificate.map_err(|_| "ACME_CA_BUNDLE is not valid PEM".to_owned())?)
                .map_err(|_| "ACME_CA_BUNDLE contains an unusable certificate".to_owned())?;
        }
    }
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(rmail_tls::crypto_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| "TLS client configuration failed".to_owned())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let builder = HttpsConnectorBuilder::new().with_tls_config(config);
    let connector = if https_only {
        builder.https_only().enable_http1().build()
    } else {
        builder.https_or_http().enable_http1().build()
    };
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

/// Bounded adapter so instant-acme uses the same client as the DNS providers.
struct AcmeHttp(HttpsClient);

impl instant_acme::HttpClient for AcmeHttp {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let future = self.0.request(request);
        Box::pin(async move {
            match tokio::time::timeout(HTTP_TIMEOUT, future).await {
                Ok(Ok(response)) => Ok(BytesResponse::from(
                    response.map(|body| Limited::new(body, MAX_HTTP_BODY)),
                )),
                Ok(Err(error)) => Err(instant_acme::Error::Other(Box::new(error))),
                Err(_) => Err(instant_acme::Error::Other("ACME request timed out".into())),
            }
        })
    }
}

/// Why the current certificate must be replaced, or `None` when it is fine.
pub fn renewal_reason(
    now: SystemTime,
    not_after: Option<SystemTime>,
    certificate_names: &[String],
    domains: &[String],
    renew_before_days: u64,
) -> Option<&'static str> {
    let Some(not_after) = not_after else {
        return Some("no readable certificate");
    };
    let mut have: Vec<String> = certificate_names
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut want: Vec<String> = domains
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    have.sort();
    have.dedup();
    want.sort();
    want.dedup();
    if have != want {
        return Some("certificate names differ from ACME_DOMAINS");
    }
    let threshold = Duration::from_secs(renew_before_days.saturating_mul(86_400));
    match not_after.duration_since(now) {
        Ok(remaining) if remaining >= threshold => None,
        _ => Some("certificate expires soon"),
    }
}

/// Exponential failure backoff: 1 h, 2 h, 4 h ... capped at 24 h.
pub fn failure_backoff(failures: u32) -> Duration {
    let factor = 1u32 << failures.saturating_sub(1).min(5);
    (FIRST_BACKOFF * factor).min(MAX_BACKOFF)
}

/// If ACME is the writer and no usable certificate exists yet (missing or
/// expired), write a short-lived self-signed placeholder so the TLS listeners
/// can start; the first ACME run replaces it. Other validation failures are
/// left untouched so operator material is never overwritten silently.
pub fn bootstrap_placeholder(files: &TlsFiles, domains: &[String]) -> Result<bool, String> {
    match rmail_tls::load(files) {
        Ok(_) => return Ok(false),
        Err(rmail_tls::TlsError::FileRead | rmail_tls::TlsError::InvalidValidity) => {}
        Err(_) => {
            return Err("existing TLS material is invalid; refusing to replace it".into());
        }
    }
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let generated = (|| -> Result<(String, String, String), rcgen::Error> {
        let now = time::OffsetDateTime::now_utc();
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "rmail ACME placeholder CA");
        ca_params.not_before = now - time::Duration::hours(1);
        ca_params.not_after = now + time::Duration::hours(12);
        let ca = ca_params.self_signed(&ca_key)?;
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(domains.to_vec())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "rmail ACME placeholder");
        params.not_before = ca_params.not_before;
        params.not_after = ca_params.not_after;
        let leaf = params.signed_by(&key, &Issuer::from_params(&ca_params, &ca_key))?;
        Ok((leaf.pem(), ca.pem(), key.serialize_pem()))
    })()
    .map_err(|_| "placeholder certificate generation failed".to_owned())?;
    let (leaf, ca, key) = generated;
    let uploader = TlsUploader::new(files.clone(), TlsAdminLimits::default())
        .map_err(|error| error.to_string())?;
    write_chain(&uploader, files, &format!("{leaf}{ca}"), key)?;
    Ok(true)
}

/// Write a full chain (leaf first) and key through the shared validated writer.
fn write_chain(
    uploader: &TlsUploader,
    files: &TlsFiles,
    fullchain: &str,
    key: String,
) -> Result<(), String> {
    const END: &str = "-----END CERTIFICATE-----";
    let request = match files.chain_file {
        Some(_) => {
            let split = fullchain
                .find(END)
                .map(|index| index + END.len())
                .ok_or("ACME returned no certificate")?;
            let (leaf, chain) = fullchain.split_at(split);
            let chain = chain.trim_start();
            if chain.is_empty() {
                return Err("ACME returned no intermediate certificate".into());
            }
            TlsUploadRequest {
                cert_pem: format!("{leaf}\n"),
                key_pem: key,
                chain_pem: Some(chain.to_owned()),
                combined: false,
            }
        }
        None => TlsUploadRequest {
            cert_pem: fullchain.to_owned(),
            key_pem: key,
            chain_pem: None,
            combined: false,
        },
    };
    uploader
        .apply(&request)
        .map(drop)
        .map_err(|error| format!("certificate write failed: {error}"))
}

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory_url: String,
    credentials: AccountCredentials,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RuntimeStatus {
    pub running: bool,
    pub last_check: Option<u64>,
    pub last_attempt: Option<u64>,
    pub last_result: Option<&'static str>,
    pub last_error: Option<String>,
    pub next_check: Option<u64>,
    pub consecutive_failures: u32,
    /// Last accepted "Renew now".
    pub last_requested: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    NotDue,
    Issued,
}

pub struct AcmeManager {
    config: AcmeConfig,
    files: TlsFiles,
    uploader: TlsUploader,
    tokens: ChallengeTokens,
    account_file: PathBuf,
    client: HttpsClient,
    provider: Option<Box<dyn DnsProvider>>,
    resolver: Arc<dyn DnsResolver>,
    retry: RetryPolicy,
    status: Mutex<RuntimeStatus>,
    issuing: tokio::sync::Mutex<()>,
    running: AtomicBool,
    trigger: tokio::sync::Notify,
    instance_lock: tokio::sync::Mutex<Option<crate::instance_lock::InstanceLock>>,
}

impl AcmeManager {
    /// `data_root` provides the default account file `<data>/acme/account.json`.
    pub fn new(config: AcmeConfig, files: TlsFiles, data_root: &Path) -> Result<Arc<Self>, String> {
        let client = https_client(config.ca_bundle.as_deref())?;
        let provider = match &config.dns_provider {
            Some(provider) => Some(dns::provider(provider, client.clone(), None)?),
            None => None,
        };
        let resolver = UdpTcpResolver::new(ResolverConfig {
            server: config.dns_resolver,
            ..ResolverConfig::default()
        })
        .map_err(|_| "invalid ACME_DNS_RESOLVER".to_owned())?;
        let account_file = config
            .account_key_file
            .clone()
            .unwrap_or_else(|| data_root.join("acme").join("account.json"));
        Ok(Arc::new(Self {
            uploader: TlsUploader::new(files.clone(), TlsAdminLimits::default())
                .map_err(|error| error.to_string())?,
            config,
            files,
            tokens: ChallengeTokens::default(),
            account_file,
            client,
            provider,
            resolver: Arc::new(resolver),
            retry: RetryPolicy::new()
                .initial_delay(Duration::from_secs(2))
                .backoff(1.5)
                .timeout(Duration::from_secs(300)),
            status: Mutex::new(RuntimeStatus::default()),
            issuing: tokio::sync::Mutex::new(()),
            running: AtomicBool::new(false),
            trigger: tokio::sync::Notify::new(),
            instance_lock: tokio::sync::Mutex::new(None),
        }))
    }

    pub async fn set_instance_lock(&self, lock: crate::instance_lock::InstanceLock) {
        *self.instance_lock.lock().await = Some(lock);
    }

    /// In-memory http-01 tokens; merge `tokens().router()` into a plain HTTP router.
    pub fn tokens(&self) -> &ChallengeTokens {
        &self.tokens
    }

    /// Ask the background task to renew now. `false` while an attempt runs.
    /// Queue a forced renewal. Refused while one runs, and during the backoff
    /// after a failure: repeated clicks against a broken setup would burn Let's
    /// Encrypt's failed-validation and duplicate-certificate rate limits.
    /// Also refused within [`RENEW_COOLDOWN_SECS`] of the last request or
    /// attempt; the check and the timestamp are set under one lock, so two
    /// clicks at once queue one renewal.
    pub fn trigger(&self) -> bool {
        if self.running.load(Ordering::SeqCst) {
            return false;
        }
        {
            let mut status = self.lock_status();
            let now = crate::util::unix_now();
            let recent = |at: Option<u64>| at.is_some_and(|at| now < at + RENEW_COOLDOWN_SECS);
            if status.consecutive_failures > 0 && status.next_check.is_some_and(|next| now < next)
                || recent(status.last_requested)
                || recent(status.last_attempt)
            {
                return false;
            }
            status.last_requested = Some(now);
        }
        self.trigger.notify_one();
        true
    }

    pub fn status_json(&self) -> serde_json::Value {
        let runtime = self.lock_status().clone();
        let (not_after, names) = rmail_tls::certificate_not_after_and_names(&self.files.cert_file)
            .map_or((None, Vec::new()), |(t, n)| (Some(t), n));
        let not_after_secs = not_after
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let days_remaining = not_after_secs
            .map(|secs| (secs as i64 - crate::util::unix_now() as i64).div_euclid(86_400));
        json!({
            "enabled": true,
            "directory_url": self.config.directory_url,
            "challenge": self.config.challenge.as_str(),
            "provider": self.config.dns_provider.as_ref().map(|provider| provider.name()),
            "domains": self.config.domains,
            "renew_before_days": self.config.renew_before_days,
            "not_after": not_after_secs,
            "days_remaining": days_remaining,
            "certificate_names": names,
            "issuer": rmail_tls::certificate_issuer(&self.files.cert_file).ok(),
            "running": runtime.running,
            "last_check": runtime.last_check,
            "last_attempt": runtime.last_attempt,
            "last_result": runtime.last_result,
            "last_error": runtime.last_error,
            "next_check": runtime.next_check,
            "consecutive_failures": runtime.consecutive_failures,
        })
    }

    fn lock_status(&self) -> std::sync::MutexGuard<'_, RuntimeStatus> {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// One check, renewing when due (or always with `force`).
    pub async fn check(&self, force: bool) -> Result<CheckOutcome, String> {
        let _guard = self.issuing.lock().await;
        let now = SystemTime::now();
        let (not_after, names) = rmail_tls::certificate_not_after_and_names(&self.files.cert_file)
            .map_or((None, Vec::new()), |(t, n)| (Some(t), n));
        let reason = if force {
            Some("renewal requested by an administrator")
        } else {
            renewal_reason(
                now,
                not_after,
                &names,
                &self.config.domains,
                self.config.renew_before_days,
            )
        };
        self.lock_status().last_check = Some(crate::util::unix_now());
        let Some(reason) = reason else {
            self.lock_status().last_result = Some("not_due");
            return Ok(CheckOutcome::NotDue);
        };
        let domains = self.config.domains.join(",");
        eprintln!("rmail: ACME renewal for {domains}: {reason}");
        self.running.store(true, Ordering::SeqCst);
        {
            let mut status = self.lock_status();
            status.running = true;
            status.last_attempt = Some(crate::util::unix_now());
        }
        let result = self.issue().await;
        self.running.store(false, Ordering::SeqCst);
        let mut status = self.lock_status();
        status.running = false;
        match result {
            Ok(()) => {
                eprintln!("rmail: ACME certificate issued for {domains}");
                status.last_result = Some("issued");
                status.last_error = None;
                status.consecutive_failures = 0;
                Ok(CheckOutcome::Issued)
            }
            Err(error) => {
                let error: String = error.chars().take(MAX_ERROR_CHARS).collect();
                eprintln!("rmail: ACME renewal for {domains} failed: {error}");
                status.last_result = Some("failed");
                status.last_error = Some(error.clone());
                status.consecutive_failures = status.consecutive_failures.saturating_add(1);
                Err(error)
            }
        }
    }

    async fn account(&self) -> Result<Account, String> {
        let builder = || Account::builder_with_http(Box::new(AcmeHttp(self.client.clone())));
        if let Ok(raw) = tokio::fs::read(&self.account_file).await
            && let Ok(stored) = serde_json::from_slice::<StoredAccount>(&raw)
            && stored.directory_url == self.config.directory_url
        {
            return builder()
                .from_credentials(stored.credentials)
                .await
                .map_err(acme_error);
        }
        let contact = self
            .config
            .email
            .as_ref()
            .map(|email| format!("mailto:{email}"));
        let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
        let (account, credentials) = builder()
            .create(
                &NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.config.directory_url.clone(),
                None,
            )
            .await
            .map_err(acme_error)?;
        let bytes = serde_json::to_vec(&StoredAccount {
            directory_url: self.config.directory_url.clone(),
            credentials,
        })
        .map_err(|_| "ACME account cannot be serialized".to_owned())?;
        let path = self.account_file.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let parent = path.parent().ok_or("invalid ACME account path")?;
            std::fs::create_dir_all(parent)
                .map_err(|_| "ACME account directory cannot be created")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            crate::tls_admin::write_atomic(&path, &bytes, 0o600)
                .map_err(|_| "ACME account cannot be stored".to_owned())
        })
        .await
        .map_err(|_| "ACME account store task failed".to_owned())??;
        Ok(account)
    }

    async fn issue(&self) -> Result<(), String> {
        let account = self.account().await?;
        let identifiers: Vec<Identifier> = self
            .config
            .domains
            .iter()
            .map(|domain| Identifier::Dns(domain.clone()))
            .collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(acme_error)?;
        let mut cleanup = Vec::new();
        let mut result = self.authorize(&mut order, &mut cleanup).await;
        if result.is_ok() {
            result = self.finish(&mut order).await.and_then(|(chain, key)| {
                // Filesystem write is small and bounded; the uploader serializes writers.
                write_chain(&self.uploader, &self.files, &chain, key)
            });
        }
        for item in cleanup {
            match item {
                Cleanup::Token(token) => self.tokens.remove(&token),
                Cleanup::Txt {
                    fqdn,
                    value,
                    handle,
                } => {
                    if let Some(provider) = &self.provider
                        && let Err(error) = provider.cleanup(&fqdn, &value, &handle).await
                    {
                        eprintln!("rmail: ACME DNS cleanup for {fqdn} failed: {error}");
                    }
                }
            }
        }
        result
    }

    async fn authorize(&self, order: &mut Order, cleanup: &mut Vec<Cleanup>) -> Result<(), String> {
        let challenge_type = match self.config.challenge {
            AcmeChallenge::Http01 => ChallengeType::Http01,
            AcmeChallenge::Dns01 => ChallengeType::Dns01,
        };
        let mut authorizations = order.authorizations();
        while let Some(next) = authorizations.next().await {
            let mut authorization = next.map_err(acme_error)?;
            match authorization.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(format!("ACME authorization is {other:?}")),
            }
            let mut challenge = authorization
                .challenge(challenge_type.clone())
                .ok_or("the CA offered no matching challenge type")?;
            let key_authorization = challenge.key_authorization();
            match self.config.challenge {
                AcmeChallenge::Http01 => {
                    let token = challenge.token.clone();
                    if !self.tokens.insert(&token, key_authorization.as_str()) {
                        return Err("the CA sent an invalid http-01 token".into());
                    }
                    cleanup.push(Cleanup::Token(token));
                }
                AcmeChallenge::Dns01 => {
                    let Identifier::Dns(domain) = challenge.identifier().identifier else {
                        return Err("dns-01 requires a DNS identifier".into());
                    };
                    let fqdn = format!("_acme-challenge.{domain}");
                    let value = key_authorization.dns_value();
                    let provider = self.provider.as_ref().ok_or("no DNS provider configured")?;
                    let handle = provider.present(&fqdn, &value).await?;
                    cleanup.push(Cleanup::Txt {
                        fqdn: fqdn.clone(),
                        value: value.clone(),
                        handle,
                    });
                    dns::wait_for_txt(
                        &*self.resolver,
                        &fqdn,
                        &value,
                        Duration::from_secs(self.config.propagation_timeout_secs),
                        DNS_POLL,
                    )
                    .await?;
                }
            }
            challenge.set_ready().await.map_err(acme_error)?;
        }
        Ok(())
    }

    async fn finish(&self, order: &mut Order) -> Result<(String, String), String> {
        let status = order.poll_ready(&self.retry).await.map_err(acme_error)?;
        if status != OrderStatus::Ready {
            return Err(format!("ACME order is {status:?}"));
        }
        let key = order.finalize().await.map_err(acme_error)?;
        let chain = order
            .poll_certificate(&self.retry)
            .await
            .map_err(acme_error)?;
        Ok((chain, key))
    }

    /// Background loop: check now, then every 12 h; back off 1 h .. 24 h after failures.
    pub async fn run(
        self: Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), &'static str> {
        let mut force = false;
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            let held = {
                let mut lock = self.instance_lock.lock().await;
                crate::instance_lock::try_acquire(&mut lock).await
            };
            if !held {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    _ = stop.wait_for(|stop| *stop) => return Ok(()),
                }
                continue;
            }
            let check = self.check(force);
            tokio::pin!(check);
            let outcome = tokio::select! {
                outcome = &mut check => Some(outcome),
                _ = stop.wait_for(|stop| *stop) => None,
            };
            let Some(outcome) = outcome else {
                // Let a running order finish, so it removes the challenge
                // tokens / TXT records it published.
                // shortcut: an order still in DNS propagation after the grace
                // period is dropped with its TXT records; add a persisted
                // cleanup list if that shows up in practice.
                let _ = tokio::time::timeout(STOP_GRACE, &mut check).await;
                return Ok(());
            };
            force = false;
            let wait = match outcome {
                Ok(_) => CHECK_INTERVAL,
                Err(_) => failure_backoff(self.lock_status().consecutive_failures),
            };
            self.lock_status().next_check = Some(crate::util::unix_now() + wait.as_secs());
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.trigger.notified() => force = true,
                _ = stop.wait_for(|stop| *stop) => return Ok(()),
            }
        }
    }

    /// `GET /api/v1/admin/tls/acme` and `POST /api/v1/admin/tls/acme/renew`.
    pub fn admin_router(
        self: Arc<Self>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Router {
        Router::new()
            .route("/api/v1/admin/tls/acme", get(admin_status))
            .route("/api/v1/admin/tls/acme/renew", post(admin_renew))
            .with_state(Arc::new(AdminState {
                manager: self,
                authorizer,
            }))
    }
}

/// How long shutdown waits for a running ACME order to finish and clean up
/// (kept inside `main.rs`'s 12s service shutdown timeout).
const STOP_GRACE: Duration = Duration::from_secs(8);

enum Cleanup {
    Token(String),
    Txt {
        fqdn: String,
        value: String,
        handle: String,
    },
}

struct AdminState {
    manager: Arc<AcmeManager>,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

async fn admin_status(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let manager = state.manager.clone();
    match tokio::task::spawn_blocking(move || manager.status_json()).await {
        Ok(status) => Json(status).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn admin_renew(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    client: Option<axum::Extension<crate::http_guard::ClientAddr>>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return unauthorized();
    }
    let queued = state.manager.trigger();
    crate::admin_audit::record_global(
        &headers,
        client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip),
        "acme_renew",
        &state.manager.config.domains.join(","),
        json!({ "queued": queued }),
    )
    .await;
    if queued {
        (StatusCode::ACCEPTED, Json(json!({"queued": true}))).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({"error": "an ACME renewal is running, ran in the last 10 minutes or is backing off after a failure"})),
        )
            .into_response()
    }
}

fn acme_error(error: instant_acme::Error) -> String {
    format!("ACME request failed: {error}")
        .chars()
        .take(MAX_ERROR_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_auth::StaticToken;
    use axum::body::Body;
    use tower::ServiceExt;

    const DAY: Duration = Duration::from_secs(86_400);

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn acme_renewal_decision() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let domains = names(&["mail.example.com", "*.example.com"]);
        let current = names(&["*.example.com", "MAIL.example.com"]);
        assert_eq!(
            renewal_reason(now, Some(now + 60 * DAY), &current, &domains, 30),
            None
        );
        assert_eq!(
            renewal_reason(now, Some(now + 30 * DAY), &current, &domains, 30),
            None
        );
        assert!(renewal_reason(now, Some(now + 29 * DAY), &current, &domains, 30).is_some());
        assert!(renewal_reason(now, Some(now - DAY), &current, &domains, 30).is_some());
        assert!(renewal_reason(now, None, &current, &domains, 30).is_some());
        let missing = names(&["mail.example.com"]);
        assert_eq!(
            renewal_reason(now, Some(now + 60 * DAY), &missing, &domains, 30),
            Some("certificate names differ from ACME_DOMAINS")
        );
    }

    #[test]
    fn acme_failure_backoff_is_bounded() {
        assert_eq!(failure_backoff(1), Duration::from_secs(3600));
        assert_eq!(failure_backoff(2), Duration::from_secs(7200));
        assert_eq!(failure_backoff(5), Duration::from_secs(16 * 3600));
        assert_eq!(failure_backoff(6), MAX_BACKOFF);
        assert_eq!(failure_backoff(40), MAX_BACKOFF);
    }

    fn files(root: &Path, chain: bool) -> TlsFiles {
        TlsFiles {
            cert_file: root.join("cert.pem"),
            key_file: root.join("key.pem"),
            chain_file: chain.then(|| root.join("chain.pem")),
            policy: rmail_config::TlsPolicy::default(),
        }
    }

    #[test]
    fn acme_placeholder_bootstraps_only_missing_material() {
        let directory = tempfile::tempdir().unwrap();
        for chain in [false, true] {
            let files = files(&directory.path().join(chain.to_string()), chain);
            std::fs::create_dir_all(files.cert_file.parent().unwrap()).unwrap();
            let domains = names(&["mail.example.com"]);
            assert!(bootstrap_placeholder(&files, &domains).unwrap());
            rmail_tls::load(&files).unwrap();
            assert_eq!(
                rmail_tls::certificate_dns_names(&files.cert_file).unwrap(),
                domains
            );
            // The placeholder is always due for renewal.
            let not_after = rmail_tls::certificate_not_after(&files.cert_file).ok();
            assert!(renewal_reason(SystemTime::now(), not_after, &domains, &domains, 1).is_some());
            assert!(!bootstrap_placeholder(&files, &domains).unwrap());
        }
        let broken = files(&directory.path().join("broken"), false);
        std::fs::create_dir_all(broken.cert_file.parent().unwrap()).unwrap();
        std::fs::write(&broken.cert_file, "garbage").unwrap();
        std::fs::write(&broken.key_file, "garbage").unwrap();
        assert!(bootstrap_placeholder(&broken, &names(&["mail.example.com"])).is_err());
        assert_eq!(
            std::fs::read_to_string(&broken.cert_file).unwrap(),
            "garbage"
        );
    }

    fn config() -> AcmeConfig {
        AcmeConfig {
            directory_url: "https://127.0.0.1:9/directory".into(),
            email: None,
            domains: names(&["mail.example.com"]),
            challenge: AcmeChallenge::Http01,
            http_bind: None,
            dns_provider: None,
            dns_resolver: "127.0.0.1:53".parse().unwrap(),
            propagation_timeout_secs: 10,
            renew_before_days: 30,
            account_key_file: None,
            ca_bundle: None,
        }
    }

    #[tokio::test]
    async fn acme_admin_routes_require_auth_and_report_status() {
        let directory = tempfile::tempdir().unwrap();
        let manager =
            AcmeManager::new(config(), files(directory.path(), false), directory.path()).unwrap();
        let token = "acme-admin-token-0123456789";
        let router = manager
            .clone()
            .admin_router(Arc::new(StaticToken::new(token).unwrap()));
        let request = |method: &str, uri: &str, auth: bool| {
            let mut builder = Request::builder().method(method).uri(uri);
            if auth {
                builder = builder.header("authorization", format!("Bearer {token}"));
            }
            builder.body(Body::empty()).unwrap()
        };
        for (method, uri) in [
            ("GET", "/api/v1/admin/tls/acme"),
            ("POST", "/api/v1/admin/tls/acme/renew"),
        ] {
            let response = router
                .clone()
                .oneshot(request(method, uri, false))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let response = router
            .clone()
            .oneshot(request("GET", "/api/v1/admin/tls/acme", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["challenge"], "http-01");
        assert_eq!(value["domains"], json!(["mail.example.com"]));
        assert_eq!(value["not_after"], serde_json::Value::Null);
        let response = router
            .clone()
            .oneshot(request("POST", "/api/v1/admin/tls/acme/renew", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = router
            .clone()
            .oneshot(request("POST", "/api/v1/admin/tls/acme/renew", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        manager.lock_status().last_requested = None;
        manager.running.store(true, Ordering::SeqCst);
        let response = router
            .oneshot(request("POST", "/api/v1/admin/tls/acme/renew", true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn acme_failed_attempt_is_recorded_without_tight_retry() {
        let directory = tempfile::tempdir().unwrap();
        let manager =
            AcmeManager::new(config(), files(directory.path(), false), directory.path()).unwrap();
        let error = manager.check(false).await.unwrap_err();
        assert!(error.starts_with("ACME request failed"), "{error}");
        let status = manager.status_json();
        assert_eq!(status["last_result"], "failed");
        assert_eq!(status["consecutive_failures"], 1);
        assert_eq!(status["running"], false);
        assert!(!directory.path().join("acme").join("account.json").exists());
        // A manual renew waits out the failure backoff.
        manager.lock_status().next_check = Some(crate::util::unix_now() + 3600);
        assert!(!manager.trigger());
        manager.lock_status().next_check = Some(0);
        // ...and the cooldown after the attempt itself.
        assert!(!manager.trigger());
        manager.lock_status().last_attempt = Some(1);
        assert!(manager.trigger());
        // A second click right after is refused: one queued renewal only.
        assert!(!manager.trigger());
    }

    #[tokio::test]
    async fn https_client_rejects_plain_http_urls() {
        let client = https_client(None).unwrap();
        let req = Request::builder()
            .uri("http://127.0.0.1:9/")
            .body(BodyWrapper::<Bytes>::default())
            .unwrap();
        assert!(client.request(req).await.is_err());
    }
}
