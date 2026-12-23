//! Bounded outbound SMTP delivery for planned MX targets.
//!
//! Connects to one planned address at a time, speaks EHLO/STARTTLS/MAIL/RCPT/
//! DATA, classifies every reply, and falls back through the target's addresses
//! and then the next MX target. Per-recipient outcomes are returned as
//! [`RecipientStatus`] values suitable for `queue_worker`.
//!
//! TLS uses an injected rustls `ClientConfig` (see [`SmtpClient::webpki_tls`]).
//! `TlsPolicy::None` never upgrades, `Opportunistic` upgrades when STARTTLS is
//! advertised *and* a config is present, and `Required` refuses plaintext
//! delivery. Under `Opportunistic`, a peer that does not advertise STARTTLS gets
//! cleartext at once, and a peer whose certificate does not verify (self-signed,
//! expired, wrong name) is retried at once with TLS that skips verification
//! (RFC 7435: encrypted beats cleartext). A refused STARTTLS, or a handshake
//! that fails even then, falls through to the next target and otherwise defers
//! with [`TLS_DEFERRAL_STATUS`] (the queue retries on
//! [`crate::queue_spool::TLS_RETRY_DELAYS_SECS`]). Only callers that pass
//! `cleartext_fallback` (all TLS retries used up) retry the same address in
//! cleartext.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::dns::DnsResolver;
use crate::outbound::{DomainPlan, OutboundLimits, RecipientStatus, TlsPolicy};
use crate::queue_spool::{QueueJob, RecipientOutcome, TLS_DEFERRAL_STATUS};

pub const MAX_REPLY_BYTES: usize = 16 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 100 * 1024 * 1024;
pub const MAX_RECIPIENTS: usize = 1_000;
/// Status prefix of a STARTTLS refusal or handshake failure.
const STARTTLS_FAILED: &str = "4.7.0 STARTTLS";
/// Its detail when the TLS handshake itself failed (certificate, protocol).
const HANDSHAKE_FAILED: &str = "handshake failed";
/// Write granularity for the per-chunk progress timeout.
const WRITE_CHUNK_BYTES: usize = 64 * 1024;
/// Overall cap for one write (100 MB at >= ~28 KB/s).
const MAX_SEND_DURATION: Duration = Duration::from_secs(60 * 60);
/// Addresses tried for one domain in one attempt, across all its MX hosts:
/// a domain publishing dozens of slow hosts must not hold a delivery slot
/// for each of them. The next attempt starts over with the best ones
/// (two addresses of each host before any third one).
const MAX_ADDRESSES_PER_ATTEMPT: usize = 5;
/// One job stops starting new domains after this long; the recipients left
/// are deferred to the next attempt.
const JOB_BUDGET: Duration = Duration::from_secs(30 * 60);
/// Status of recipients whose domain ran out of time before the final dot.
const DEADLINE_STATUS: &str = "4.4.2 delivery attempt timed out";

/// How long one domain may take up to the final dot in one attempt: a few
/// slow addresses plus sending the message at >= 16 KiB/s. The wait for the
/// reply to the dot is not part of it.
fn domain_deadline(message_bytes: usize) -> Duration {
    Duration::from_secs(10 * 60 + message_bytes as u64 / (16 * 1024))
}

/// Which pooled sessions a policy may reuse: only kinds it opens itself.
fn pooled_modes(tls: TlsPolicy) -> &'static [Starttls] {
    match tls {
        TlsPolicy::Required => &[Starttls::Verified],
        TlsPolicy::Opportunistic => &[Starttls::Verified, Starttls::Unverified, Starttls::Skip],
        TlsPolicy::None => &[Starttls::Skip],
    }
}

/// Pool key of a session protected as `mode`.
fn pool_mode_key(base: &str, mode: Starttls) -> String {
    match mode {
        Starttls::Verified => base.to_owned(),
        Starttls::Unverified => format!("{base}-unverified"),
        Starttls::Skip => format!("{base}-cleartext"),
    }
}

/// How [`SmtpClient::connect_once`] treats an advertised STARTTLS, and how
/// the session it returns ended up protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Starttls {
    /// Upgrade and verify the certificate.
    Verified,
    /// Upgrade without verifying the certificate.
    Unverified,
    /// Stay in cleartext.
    Skip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmtpClientLimits {
    pub port: u16,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub max_reply_bytes: usize,
    pub max_message_bytes: usize,
}

impl Default for SmtpClientLimits {
    fn default() -> Self {
        Self {
            port: 25,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
            max_reply_bytes: MAX_REPLY_BYTES,
            max_message_bytes: MAX_MESSAGE_BYTES,
        }
    }
}

impl SmtpClientLimits {
    pub fn validate(self) -> Result<(), ClientError> {
        if self.port == 0
            || self.connect_timeout.is_zero()
            || self.connect_timeout > Duration::from_secs(60)
            || self.io_timeout.is_zero()
            || self.io_timeout > Duration::from_secs(300)
            || !(512..=1024 * 1024).contains(&self.max_reply_bytes)
            || !(1..=MAX_MESSAGE_BYTES).contains(&self.max_message_bytes)
        {
            return Err(ClientError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolPolicy {
    pub max_idle_per_key: usize,
    pub max_idle_total: usize,
    pub idle_ttl: Duration,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            max_idle_per_key: 2,
            max_idle_total: 8,
            idle_ttl: Duration::from_secs(30),
        }
    }
}

impl PoolPolicy {
    pub fn validate(self) -> Result<(), ClientError> {
        if !(1..=16).contains(&self.max_idle_per_key)
            || self.max_idle_total < self.max_idle_per_key
            || self.max_idle_total > 64
            || self.idle_ttl < Duration::from_secs(1)
            || self.idle_ttl > Duration::from_secs(300)
        {
            return Err(ClientError::InvalidConfig);
        }
        Ok(())
    }
}

struct PooledConnection {
    stream: Box<dyn AsyncStream>,
    last_used: Instant,
}

#[derive(Default)]
struct ConnectionPool {
    entries: HashMap<String, Vec<PooledConnection>>,
    total: usize,
}

impl ConnectionPool {
    fn take(
        &mut self,
        key: &str,
        now: Instant,
        policy: PoolPolicy,
    ) -> Option<Box<dyn AsyncStream>> {
        self.prune(now, policy);
        let entry = self.entries.get_mut(key)?;
        let connection = entry.pop()?;
        if entry.is_empty() {
            self.entries.remove(key);
        }
        self.total = self.total.saturating_sub(1);
        Some(connection.stream)
    }

    fn put(&mut self, key: String, stream: Box<dyn AsyncStream>, now: Instant, policy: PoolPolicy) {
        self.prune(now, policy);
        if self.total >= policy.max_idle_total {
            return;
        }
        let entry = self.entries.entry(key).or_default();
        if entry.len() >= policy.max_idle_per_key {
            return;
        }
        entry.push(PooledConnection {
            stream,
            last_used: now,
        });
        self.total += 1;
    }

    fn prune(&mut self, now: Instant, policy: PoolPolicy) {
        let ttl = policy.idle_ttl;
        let mut removed = 0usize;
        self.entries.retain(|_, connections| {
            let before = connections.len();
            connections
                .retain(|connection| now.saturating_duration_since(connection.last_used) < ttl);
            removed += before - connections.len();
            !connections.is_empty()
        });
        self.total = self.total.saturating_sub(removed);
    }

    fn len(&self) -> usize {
        self.total
    }
}

#[derive(Clone)]
pub struct SmtpClient {
    ehlo_name: String,
    tls: Option<Arc<ClientConfig>>,
    /// Like `tls` without certificate verification; `Opportunistic` only.
    tls_unverified: Option<Arc<ClientConfig>>,
    limits: SmtpClientLimits,
    pool: Option<Arc<Mutex<ConnectionPool>>>,
    pool_policy: PoolPolicy,
    /// Relay routes ("smarthosts"), shared with the admin API.
    routes: Arc<std::sync::RwLock<crate::smtp_routes::SmtpRoutes>>,
    /// MTA-STS policies of recipient domains (RFC 8461); `None` disables it.
    mta_sts: Option<Arc<crate::mta_sts::MtaSts>>,
    source: SourceAddresses,
}

/// Outbound source addresses (`OUTBOUND_BIND_V4`/`_V6`) and whether IPv6
/// targets are used at all (`OUTBOUND_IPV6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceAddresses {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
    pub ipv6: bool,
}

impl SourceAddresses {
    /// Configured source addresses no local interface has (a throwaway
    /// bind fails), checked once at startup.
    pub fn unavailable(&self) -> Vec<IpAddr> {
        [self.v4.map(IpAddr::V4), self.v6.map(IpAddr::V6)]
            .into_iter()
            .flatten()
            .filter(|ip| std::net::UdpSocket::bind(SocketAddr::new(*ip, 0)).is_err())
            .collect()
    }
}

impl Default for SourceAddresses {
    fn default() -> Self {
        Self {
            v4: None,
            v6: None,
            ipv6: true,
        }
    }
}

impl std::fmt::Debug for SmtpClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SmtpClient")
            .field("ehlo_name", &self.ehlo_name)
            .field("tls", &self.tls.is_some())
            .field("limits", &self.limits)
            .field("pooled", &self.pool.is_some())
            .field("mta_sts", &self.mta_sts.is_some())
            .finish()
    }
}

impl SmtpClient {
    pub fn new(
        ehlo_name: impl Into<String>,
        tls: Option<Arc<ClientConfig>>,
        limits: SmtpClientLimits,
    ) -> Result<Self, ClientError> {
        limits.validate()?;
        let ehlo_name = ehlo_name.into();
        if ehlo_name.is_empty()
            || ehlo_name.len() > 253
            || ehlo_name
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(ClientError::InvalidConfig);
        }
        let tls_unverified = match &tls {
            Some(_) => Some(unverified_tls()?),
            None => None,
        };
        Ok(Self {
            ehlo_name,
            tls,
            tls_unverified,
            limits,
            pool: None,
            pool_policy: PoolPolicy::default(),
            routes: Arc::default(),
            mta_sts: None,
            source: SourceAddresses::default(),
        })
    }

    /// Bind outgoing connections to these source addresses; with
    /// `ipv6 == false` IPv6 targets are skipped.
    pub fn with_source(mut self, source: SourceAddresses) -> Self {
        for ip in source.unavailable() {
            eprintln!(
                "rmail: OUTBOUND_BIND address {ip} is not available in this container; \
                 outbound connections from it will fail"
            );
        }
        if source.v4.is_some() && source.v6.is_none() && source.ipv6 {
            eprintln!(
                "rmail: OUTBOUND_BIND_V4 is set but IPv6 delivery is on without a source \
                 address; set OUTBOUND_BIND_V6 or OUTBOUND_IPV6=off so mail cannot leave \
                 from an address without PTR/SPF"
            );
        }
        self.source = source;
        self
    }

    async fn tcp_connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        let (socket, bind) = match address {
            SocketAddr::V4(_) => match self.source.v4 {
                Some(ip) => (TcpSocket::new_v4()?, IpAddr::V4(ip)),
                None => return TcpStream::connect(address).await,
            },
            SocketAddr::V6(_) => match self.source.v6 {
                Some(ip) => (TcpSocket::new_v6()?, IpAddr::V6(ip)),
                None => return TcpStream::connect(address).await,
            },
        };
        socket.bind(SocketAddr::new(bind, 0))?;
        socket.connect(address).await
    }

    /// Apply recipient domains' MTA-STS policies to direct (non-relay) delivery.
    pub fn with_mta_sts(mut self, mta_sts: Arc<crate::mta_sts::MtaSts>) -> Self {
        self.mta_sts = Some(mta_sts);
        self
    }

    /// Use `routes` (edited by the admin API) to pick relay hosts.
    pub fn set_routes(&mut self, routes: Arc<std::sync::RwLock<crate::smtp_routes::SmtpRoutes>>) {
        self.routes = routes;
    }

    fn route_for(&self, domain: &str) -> Option<crate::smtp_routes::SmtpRoute> {
        self.routes.read().ok()?.route_for_domain(domain).cloned()
    }

    /// Enable bounded idle-connection reuse.
    pub fn with_pool(mut self, policy: PoolPolicy) -> Result<Self, ClientError> {
        policy.validate()?;
        self.pool = Some(Arc::new(Mutex::new(ConnectionPool::default())));
        self.pool_policy = policy;
        Ok(self)
    }

    /// Number of currently idle pooled connections.
    pub async fn idle_connections(&self) -> usize {
        match &self.pool {
            Some(pool) => pool.lock().await.len(),
            None => 0,
        }
    }

    /// Client config trusting the Mozilla/webpki root set.
    pub fn webpki_tls() -> Result<Arc<ClientConfig>, ClientError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(Arc::new(rmail_tls::crypto_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| ClientError::Tls)?;
        Ok(Arc::new(
            config.with_root_certificates(roots).with_no_client_auth(),
        ))
    }
}

/// TLS that accepts any certificate (handshake signatures are still
/// checked): no protection from an active attacker, but encryption against
/// eavesdroppers for the many MX hosts with certificates that do not verify.
fn unverified_tls() -> Result<Arc<ClientConfig>, ClientError> {
    let config = ClientConfig::builder_with_provider(Arc::new(rmail_tls::crypto_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ClientError::Tls)?;
    Ok(Arc::new(
        config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::imap_migration::AnyCertificate))
            .with_no_client_auth(),
    ))
}

impl SmtpClient {
    /// Deliver one domain's recipients through the plan's targets in order.
    /// `cleartext_fallback` lets `Opportunistic` retry an address in cleartext
    /// after a STARTTLS failure; without it such a failure defers.
    pub async fn deliver_domain(
        &self,
        plan: &DomainPlan,
        tls: TlsPolicy,
        cleartext_fallback: bool,
        sender: &str,
        recipients: &[String],
        message: &[u8],
    ) -> DomainDelivery {
        self.deliver_domain_via(
            plan,
            tls,
            cleartext_fallback,
            sender,
            recipients,
            message,
            self.limits.port,
            None,
            Instant::now() + domain_deadline(message.len()),
        )
        .await
    }

    /// [`Self::deliver_domain`] on `port`, signing in with `auth` after
    /// STARTTLS (relay routes). After `deadline` no new address or session
    /// is tried and a session still before its final dot gives up; a peer
    /// answering just inside every single timeout must not hold a delivery
    /// slot for hours.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_domain_via(
        &self,
        plan: &DomainPlan,
        tls: TlsPolicy,
        cleartext_fallback: bool,
        sender: &str,
        recipients: &[String],
        message: &[u8],
        port: u16,
        auth: Option<&crate::smtp_routes::SmtpAuth>,
        deadline: Instant,
    ) -> DomainDelivery {
        if recipients.is_empty() {
            return DomainDelivery {
                target: None,
                statuses: Vec::new(),
            };
        }
        if let Some(failure) = plan.failure {
            return DomainDelivery {
                target: None,
                statuses: failure_statuses(failure, recipients),
            };
        }
        if message.len() > self.limits.max_message_bytes {
            return DomainDelivery {
                target: None,
                statuses: statuses_for_accepted(
                    recipients,
                    RecipientOutcome::Failed,
                    "5.3.4 message too large",
                ),
            };
        }
        // RFC 5321 §5.1: if this host is an MX for the domain, only more
        // preferred MXs are usable; if it is the best one, mail would loop.
        let usable = plan
            .targets
            .iter()
            .position(|target| target.host.eq_ignore_ascii_case(&self.ehlo_name))
            .unwrap_or(plan.targets.len());
        if usable == 0 && !plan.targets.is_empty() {
            return DomainDelivery {
                target: None,
                statuses: statuses_for_accepted(
                    recipients,
                    RecipientOutcome::Failed,
                    "5.4.6 MX loops back to this host",
                ),
            };
        }
        let mut last_reason = "4.4.1 no reachable target".to_owned();
        // Two addresses of every host first, then the rest: dead hosts must
        // not use up the attempt before a backup MX is reached.
        let mut order = Vec::new();
        for late in [false, true] {
            for target in &plan.targets[..usable] {
                let addresses = target
                    .addresses
                    .iter()
                    .filter(|address| !address.is_ipv6() || self.source.ipv6);
                order.extend(
                    addresses
                        .enumerate()
                        .filter(|(index, _)| (*index >= 2) == late)
                        .map(|(_, address)| (target, address)),
                );
            }
        }
        for (target, address) in order.into_iter().take(MAX_ADDRESSES_PER_ATTEMPT) {
            if Instant::now() >= deadline {
                keep_reason(&mut last_reason, DEADLINE_STATUS.to_owned());
                break;
            }
            let base = self.pool_key(&target.host, port, auth, tls, cleartext_fallback);
            // Sessions are pooled by how they are protected, and a policy
            // only takes the kinds it would have opened itself.
            for mode in pooled_modes(tls) {
                let Some(pool) = &self.pool else {
                    break;
                };
                let key = pool_mode_key(&base, *mode);
                let taken = pool
                    .lock()
                    .await
                    .take(&key, Instant::now(), self.pool_policy);
                if let Some(mut stream) = taken {
                    match self
                        .transaction(&mut *stream, sender, recipients, message, deadline)
                        .await
                    {
                        Ok((result, reusable)) => {
                            if reusable {
                                self.release(key, stream).await;
                            }
                            return DomainDelivery {
                                target: Some(target.host.clone()),
                                statuses: result,
                            };
                        }
                        Err(SessionFailure::Permanent(reason)) => {
                            return DomainDelivery {
                                target: Some(target.host.clone()),
                                statuses: statuses_for_accepted(
                                    recipients,
                                    RecipientOutcome::Failed,
                                    &reason,
                                ),
                            };
                        }
                        Err(SessionFailure::Retryable(_)) => {}
                    }
                }
            }
            let connect = async {
                let (mut stream, mode) = self
                    .connect(
                        &target.host,
                        SocketAddr::new(*address, port),
                        tls,
                        cleartext_fallback,
                    )
                    .await?;
                if let Some(auth) = auth {
                    self.authenticate(&mut *stream, auth).await?;
                }
                Ok((stream, mode))
            };
            let connected = tokio::time::timeout_at(deadline.into(), connect)
                .await
                .unwrap_or_else(|_| Err(SessionFailure::Retryable(DEADLINE_STATUS.into())));
            match connected {
                Ok((mut stream, mode)) => match self
                    .transaction(&mut *stream, sender, recipients, message, deadline)
                    .await
                {
                    Ok((result, reusable)) => {
                        if reusable {
                            self.release(pool_mode_key(&base, mode), stream).await;
                        }
                        return DomainDelivery {
                            target: Some(target.host.clone()),
                            statuses: result,
                        };
                    }
                    Err(SessionFailure::Permanent(reason)) => {
                        return DomainDelivery {
                            target: Some(target.host.clone()),
                            statuses: statuses_for_accepted(
                                recipients,
                                RecipientOutcome::Failed,
                                &reason,
                            ),
                        };
                    }
                    Err(SessionFailure::Retryable(reason)) => keep_reason(&mut last_reason, reason),
                },
                Err(SessionFailure::Permanent(reason)) => {
                    return DomainDelivery {
                        target: Some(target.host.clone()),
                        statuses: statuses_for_accepted(
                            recipients,
                            RecipientOutcome::Failed,
                            &reason,
                        ),
                    };
                }
                Err(SessionFailure::Retryable(reason)) => keep_reason(&mut last_reason, reason),
            }
        }
        DomainDelivery {
            target: None,
            statuses: statuses_for_accepted(recipients, RecipientOutcome::Deferred, &last_reason),
        }
    }

    fn pool_key(
        &self,
        host: &str,
        port: u16,
        auth: Option<&crate::smtp_routes::SmtpAuth>,
        tls: TlsPolicy,
        cleartext_fallback: bool,
    ) -> String {
        // A cleartext-fallback session must never serve a recipient whose TLS
        // retries are not used up yet.
        let mode = match tls {
            TlsPolicy::None => "plain",
            TlsPolicy::Opportunistic if cleartext_fallback => "opportunistic-fallback",
            TlsPolicy::Opportunistic => "opportunistic",
            TlsPolicy::Required => "required",
        };
        // A signed-in relay session only serves the same account.
        let user = auth.map_or("", |auth| auth.username.as_str());
        format!("{}:{port}:{mode}:{user}", host.to_ascii_lowercase())
    }

    /// One transaction straight to `address` with certificate-verified
    /// STARTTLS required, without pooling or the MX-loop guard: the setup test
    /// sends to this server's own MX on purpose. `Err` is why the session
    /// failed (`4.4.1 connect ...` when the address cannot be reached).
    pub async fn probe(
        &self,
        host: &str,
        address: SocketAddr,
        sender: &str,
        recipient: &str,
        message: &[u8],
    ) -> Result<RecipientStatus, String> {
        let reason = |failure| match failure {
            SessionFailure::Retryable(reason) | SessionFailure::Permanent(reason) => reason,
        };
        let (mut stream, _) = self
            .connect_once(host, address, TlsPolicy::Required, Starttls::Verified)
            .await
            .map_err(reason)?;
        let deadline = Instant::now() + domain_deadline(message.len());
        let result = self
            .transaction(
                &mut *stream,
                sender,
                &[recipient.to_owned()],
                message,
                deadline,
            )
            .await;
        let _ = self.send(&mut *stream, b"QUIT\r\n").await;
        let _ = self.read_reply(&mut *stream).await;
        result
            .map_err(reason)?
            .0
            .pop()
            .ok_or_else(|| "no reply for the recipient".to_owned())
    }

    async fn release(&self, key: String, mut stream: Box<dyn AsyncStream>) {
        if let Some(pool) = &self.pool {
            // A transaction can end without DATA (all RCPTs or DATA refused);
            // reusing it without RSET would make the next MAIL a 503 and
            // permanently fail the next job. Only pool a reset session.
            if self.send(&mut *stream, b"RSET\r\n").await.is_err()
                || !matches!(self.read_reply(&mut *stream).await, Ok((250, _)))
            {
                return;
            }
            pool.lock()
                .await
                .put(key, stream, Instant::now(), self.pool_policy);
        } else {
            let _ = self.send(&mut *stream, b"QUIT\r\n").await;
            let _ = self.read_reply(&mut *stream).await;
        }
    }

    /// The session and how it is protected.
    async fn connect(
        &self,
        host: &str,
        address: SocketAddr,
        tls: TlsPolicy,
        cleartext_fallback: bool,
    ) -> Result<(Box<dyn AsyncStream>, Starttls), SessionFailure> {
        let first = self
            .connect_once(host, address, tls, Starttls::Verified)
            .await;
        let Err(SessionFailure::Retryable(reason)) = &first else {
            return first;
        };
        if tls != TlsPolicy::Opportunistic || !reason.starts_with(STARTTLS_FAILED) {
            return first;
        }
        // A certificate that does not verify still encrypts: far better than
        // the cleartext this policy would end up sending. `Required` (and
        // with it MTA-STS enforce and relay sign-ins) never gets here.
        let second = if reason.ends_with(HANDSHAKE_FAILED) {
            self.connect_once(host, address, tls, Starttls::Unverified)
                .await
        } else {
            first
        };
        match second {
            // STARTTLS refused, or broken even without verification: defer on
            // the queue's TLS schedule; only after it is used up may the same
            // address be retried in cleartext.
            Err(SessionFailure::Retryable(reason)) if reason.starts_with(STARTTLS_FAILED) => {
                if cleartext_fallback {
                    self.connect_once(host, address, tls, Starttls::Skip).await
                } else {
                    let detail = reason[STARTTLS_FAILED.len()..].trim_start();
                    Err(SessionFailure::Retryable(format!(
                        "{TLS_DEFERRAL_STATUS}: {detail}"
                    )))
                }
            }
            other => other,
        }
    }

    /// One connection; the returned [`Starttls`] says how it ended up
    /// protected (`Skip`: cleartext).
    async fn connect_once(
        &self,
        host: &str,
        address: SocketAddr,
        tls: TlsPolicy,
        starttls: Starttls,
    ) -> Result<(Box<dyn AsyncStream>, Starttls), SessionFailure> {
        let mut tcp = io_timeout(
            self.limits.connect_timeout,
            self.tcp_connect(address),
            "4.4.1 connect timeout",
        )
        .await
        .map_err(|_| SessionFailure::Retryable("4.4.1 connect failed".to_owned()))?;
        let _ = tcp.set_nodelay(true);

        // Port 465 (submissions, RFC 8314): TLS from the first byte.
        if address.port() == 465 {
            let Some(config) = &self.tls else {
                return Err(SessionFailure::Retryable(
                    "5.7.10 TLS required but no trust store".to_owned(),
                ));
            };
            let server_name = ServerName::try_from(host.to_owned())
                .map_err(|_| SessionFailure::Retryable("5.7.0 invalid TLS name".to_owned()))?;
            let upgraded = io_timeout(
                self.limits.io_timeout,
                TlsConnector::from(config.clone()).connect(server_name, tcp),
                "4.4.2 TLS handshake timeout",
            )
            .await
            .map_err(|_| {
                SessionFailure::Retryable("4.4.2 implicit TLS handshake failed".to_owned())
            })?;
            let mut boxed: Box<dyn AsyncStream> = Box::new(upgraded);
            self.handshake(&mut *boxed).await?;
            return Ok((boxed, Starttls::Verified));
        }

        let capabilities = self.handshake(&mut tcp).await?;
        // The unverified retry follows a peer that did offer STARTTLS; if it
        // vanishes now, someone may be stripping it, and cleartext stays a
        // matter for the fallback rules.
        if starttls == Starttls::Unverified && !capabilities.starttls {
            return Err(SessionFailure::Retryable(format!(
                "{STARTTLS_FAILED} not advertised on retry"
            )));
        }
        let stream: (Box<dyn AsyncStream>, Starttls) = if capabilities.starttls
            && tls != TlsPolicy::None
            && starttls != Starttls::Skip
        {
            let config = match starttls {
                Starttls::Unverified => &self.tls_unverified,
                _ => &self.tls,
            };
            match config {
                Some(config) => {
                    self.send(&mut tcp, b"STARTTLS\r\n").await?;
                    let (code, _) = self.read_reply(&mut tcp).await?;
                    if code != 220 {
                        return Err(SessionFailure::Retryable(format!(
                            "{STARTTLS_FAILED} refused {code}"
                        )));
                    }
                    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| {
                        SessionFailure::Retryable("5.7.0 invalid TLS name".to_owned())
                    })?;
                    let connector = TlsConnector::from(config.clone());
                    let upgraded = io_timeout(
                        self.limits.io_timeout,
                        connector.connect(server_name, tcp),
                        "4.4.2 TLS handshake timeout",
                    )
                    .await
                    .map_err(|_| {
                        SessionFailure::Retryable(format!("{STARTTLS_FAILED} {HANDSHAKE_FAILED}"))
                    })?;
                    let mut boxed: Box<dyn AsyncStream> = Box::new(upgraded);
                    self.ehlo(&mut *boxed).await?;
                    (boxed, starttls)
                }
                None if tls == TlsPolicy::Required => {
                    return Err(SessionFailure::Retryable(
                        "5.7.10 TLS required but no trust store".to_owned(),
                    ));
                }
                None => (Box::new(tcp), Starttls::Skip),
            }
        } else if tls == TlsPolicy::Required {
            return Err(SessionFailure::Retryable(
                "5.7.10 STARTTLS not advertised".to_owned(),
            ));
        } else {
            (Box::new(tcp), Starttls::Skip)
        };

        Ok(stream)
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
    ) -> Result<Capabilities, SessionFailure> {
        let (code, _) = self.read_reply(stream).await?;
        if code / 100 != 2 {
            return Err(SessionFailure::Retryable(format!("4.4.1 greeting {code}")));
        }
        self.ehlo(stream).await
    }

    /// Send EHLO and parse capabilities. Used after the greeting and again
    /// after a TLS upgrade (RFC 3207).
    async fn ehlo<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
    ) -> Result<Capabilities, SessionFailure> {
        self.send(stream, format!("EHLO {}\r\n", self.ehlo_name).as_bytes())
            .await?;
        let (code, text) = self.read_reply(stream).await?;
        if code / 100 != 2 {
            return Err(SessionFailure::Retryable(format!("4.4.1 EHLO {code}")));
        }
        Ok(Capabilities {
            starttls: text
                .split_whitespace()
                .any(|token| token.eq_ignore_ascii_case("STARTTLS")),
        })
    }

    /// AUTH PLAIN on an encrypted relay session (RFC 4954). Refused
    /// credentials defer the mail so the admin can fix the route.
    async fn authenticate<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
        auth: &crate::smtp_routes::SmtpAuth,
    ) -> Result<(), SessionFailure> {
        use base64::Engine as _;
        let mut plain = Vec::with_capacity(auth.username.len() + auth.password.len() + 2);
        plain.push(0);
        plain.extend_from_slice(auth.username.as_bytes());
        plain.push(0);
        plain.extend_from_slice(auth.password.as_bytes());
        let command = format!(
            "AUTH PLAIN {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(&plain)
        );
        self.send(stream, command.as_bytes()).await?;
        match self.read_reply(stream).await? {
            (235, _) => Ok(()),
            (code, text) => Err(SessionFailure::Retryable(format!(
                "4.7.0 relay refused the sign-in {code} {}",
                sanitize(&text)
            ))),
        }
    }

    /// Returns `(recipient_statuses, reusable)`. When the final reply fails or
    /// times out, `reusable` is `false` so the desynchronized stream is dropped.
    async fn transaction<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
        sender: &str,
        recipients: &[String],
        message: &[u8],
        deadline: Instant,
    ) -> Result<(Vec<RecipientStatus>, bool), SessionFailure> {
        use std::ops::ControlFlow;
        // Everything up to the final dot runs under the domain's deadline;
        // once the dot is out the peer may accept, so nothing cancels that.
        let before_dot = async {
            let (statuses, accepted) = match self.envelope(stream, sender, recipients).await? {
                ControlFlow::Break(statuses) => return Ok(ControlFlow::Break(statuses)),
                ControlFlow::Continue(state) => state,
            };
            self.send_dot_stuffed(stream, message).await?;
            Ok(ControlFlow::Continue((statuses, accepted)))
        };
        let (mut statuses, accepted) =
            match tokio::time::timeout_at(deadline.into(), before_dot).await {
                Err(_) => return Err(SessionFailure::Retryable(DEADLINE_STATUS.to_owned())),
                Ok(Err(failure)) => return Err(failure),
                Ok(Ok(ControlFlow::Break(statuses))) => return Ok((statuses, true)),
                Ok(Ok(ControlFlow::Continue(state))) => state,
            };
        self.send(stream, b".\r\n").await?;
        // RFC 5321 4.5.3.2.6: wait 10 minutes for the reply to the final dot. The
        // remote may already have accepted, so a lost reply defers this attempt
        // instead of resending to the next MX right away.
        let (code, text) = match protocol_timeout(
            FINAL_REPLY_TIMEOUT,
            read_reply(stream, self.limits.max_reply_bytes),
            "4.4.2 no reply after message data",
        )
        .await
        {
            Ok(reply) => reply,
            Err(SessionFailure::Retryable(reason) | SessionFailure::Permanent(reason)) => {
                return Ok((
                    statuses
                        .into_iter()
                        .chain(statuses_for_accepted(
                            &accepted,
                            RecipientOutcome::Deferred,
                            &reason,
                        ))
                        .collect(),
                    false,
                ));
            }
        };
        let (outcome, status) = match code {
            200..=299 => (RecipientOutcome::Delivered, "2.0.0 ok".to_owned()),
            400..=499 => (
                RecipientOutcome::Deferred,
                format!("{code} {}", sanitize(&text)),
            ),
            _ => (
                RecipientOutcome::Failed,
                format!("{code} {}", sanitize(&text)),
            ),
        };
        statuses.extend(statuses_for_accepted(&accepted, outcome, &status));
        statuses.sort_by(|a, b| a.address.cmp(&b.address));
        Ok((statuses, true))
    }

    async fn send_dot_stuffed<S: AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
        message: &[u8],
    ) -> Result<(), SessionFailure> {
        if message.len() > self.limits.max_message_bytes {
            return Err(SessionFailure::Permanent(
                "5.3.4 message too large".to_owned(),
            ));
        }
        let mut buf = Vec::with_capacity(WRITE_CHUNK_BYTES);
        let mut line_start = true;
        for &byte in message {
            if line_start && byte == b'.' {
                buf.push(b'.');
            }
            buf.push(byte);
            line_start = byte == b'\n' || byte == b'\r';
            if buf.len() >= WRITE_CHUNK_BYTES {
                self.send(stream, &buf).await?;
                buf.clear();
            }
        }
        if !message.ends_with(b"\r\n") {
            buf.extend_from_slice(b"\r\n");
        }
        if !buf.is_empty() {
            self.send(stream, &buf).await?;
        }
        Ok(())
    }

    /// MAIL, RCPT and DATA. `Break` carries the final statuses when no
    /// message data is to follow; `Continue` the statuses so far and the
    /// accepted recipients once the peer answered 354.
    async fn envelope<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
        sender: &str,
        recipients: &[String],
    ) -> Result<
        std::ops::ControlFlow<Vec<RecipientStatus>, (Vec<RecipientStatus>, Vec<String>)>,
        SessionFailure,
    > {
        use std::ops::ControlFlow;
        self.send(stream, mail_from_command(sender).as_bytes())
            .await?;
        let (code, text) = self.read_reply(stream).await?;
        match code / 100 {
            2 => {}
            4 => {
                return Err(SessionFailure::Retryable(format!(
                    "4.4.1 MAIL {code} {}",
                    sanitize(&text)
                )));
            }
            _ => {
                return Err(SessionFailure::Permanent(format!(
                    "5.1.0 MAIL {code} {}",
                    sanitize(&text)
                )));
            }
        }

        let mut accepted = Vec::new();
        let mut statuses = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            self.send(stream, format!("RCPT TO:<{recipient}>\r\n").as_bytes())
                .await?;
            let (code, text) = self.read_reply(stream).await?;
            match code {
                250 | 251 => accepted.push(recipient.clone()),
                400..=499 => statuses.push(RecipientStatus {
                    address: recipient.clone(),
                    target: None,
                    outcome: RecipientOutcome::Deferred,
                    status: Some(format!("{code} {}", sanitize(&text))),
                }),
                _ => statuses.push(RecipientStatus {
                    address: recipient.clone(),
                    target: None,
                    outcome: RecipientOutcome::Failed,
                    status: Some(format!("{code} {}", sanitize(&text))),
                }),
            }
        }
        if accepted.is_empty() {
            return Ok(ControlFlow::Break(statuses));
        }

        self.send(stream, b"DATA\r\n").await?;
        let (code, text) = self.read_reply(stream).await?;
        let outcome = match code {
            354 => return Ok(ControlFlow::Continue((statuses, accepted))),
            400..=499 => RecipientOutcome::Deferred,
            _ => RecipientOutcome::Failed,
        };
        Ok(ControlFlow::Break(
            statuses
                .into_iter()
                .chain(statuses_for_accepted(
                    &accepted,
                    outcome,
                    &format!("{code} {}", sanitize(&text)),
                ))
                .collect(),
        ))
    }

    async fn send<S: AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
        bytes: &[u8],
    ) -> Result<(), SessionFailure> {
        // `io_timeout` bounds each chunk (progress), not the whole message, so a
        // large DATA body on a slow link is not cut off; MAX_SEND_DURATION caps
        // the total.
        let write = async {
            for chunk in bytes.chunks(WRITE_CHUNK_BYTES) {
                io_timeout(
                    self.limits.io_timeout,
                    stream.write_all(chunk),
                    "4.4.2 write timeout",
                )
                .await?;
            }
            io_timeout(
                self.limits.io_timeout,
                stream.flush(),
                "4.4.2 write timeout",
            )
            .await
        };
        protocol_timeout(MAX_SEND_DURATION, write, "4.4.2 write timeout")
            .await
            .map_err(|_| SessionFailure::Retryable("4.4.2 write failed".to_owned()))
    }

    async fn read_reply<S: AsyncRead + Unpin + ?Sized>(
        &self,
        stream: &mut S,
    ) -> Result<(u16, String), SessionFailure> {
        protocol_timeout(
            self.limits.io_timeout,
            read_reply(stream, self.limits.max_reply_bytes),
            "4.4.2 reply timeout",
        )
        .await
    }
}

/// RFC 5321 4.5.3.2.6 "DATA Termination" timeout.
const FINAL_REPLY_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainDelivery {
    pub target: Option<String>,
    pub statuses: Vec<RecipientStatus>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    InvalidConfig,
    Tls,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfig => "invalid outbound SMTP configuration",
            Self::Tls => "cannot build the outbound TLS configuration",
        })
    }
}

impl std::error::Error for ClientError {}

/// Plan and deliver one queue job through the SMTP client, returning statuses in
/// job recipient order.
pub async fn deliver_job(
    client: &SmtpClient,
    resolver: &dyn DnsResolver,
    job: &QueueJob,
    limits: OutboundLimits,
    tls: TlsPolicy,
) -> Vec<RecipientStatus> {
    deliver_job_within(client, resolver, job, limits, tls, JOB_BUDGET).await
}

/// Each attempt starts at another domain, so a domain that stalls every
/// time cannot keep the ones after it from ever being tried.
fn attempt_order(domains: &[DomainPlan], attempts: u32) -> Vec<&DomainPlan> {
    let mut order: Vec<&DomainPlan> = domains.iter().collect();
    if !domains.is_empty() {
        order.rotate_left(attempts as usize % domains.len());
    }
    order
}

async fn deliver_job_within(
    client: &SmtpClient,
    resolver: &dyn DnsResolver,
    job: &QueueJob,
    limits: OutboundLimits,
    tls: TlsPolicy,
    budget: Duration,
) -> Vec<RecipientStatus> {
    if limits.validate().is_err() {
        return job
            .recipients
            .iter()
            .map(|recipient| RecipientStatus {
                address: recipient.address.clone(),
                target: None,
                outcome: RecipientOutcome::Deferred,
                status: Some("4.4.1 outbound planning failed".to_owned()),
            })
            .collect();
    }
    let mut domain_names: Vec<String> = Vec::new();
    for recipient in &job.recipients {
        let Some(domain) = recipient
            .address
            .rsplit_once('@')
            .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
            .filter(|domain| !domain.is_empty())
        else {
            continue;
        };
        if !domain_names.iter().any(|known| known == &domain) {
            if domain_names.len() >= limits.max_domains {
                return job
                    .recipients
                    .iter()
                    .map(|recipient| RecipientStatus {
                        address: recipient.address.clone(),
                        target: None,
                        outcome: RecipientOutcome::Deferred,
                        status: Some("4.4.1 outbound planning failed".to_owned()),
                    })
                    .collect();
            }
            domain_names.push(domain);
        }
    }
    let mut domains = Vec::with_capacity(domain_names.len());
    for name in domain_names {
        // Avoid external MX/A/AAAA lookups for domains routed via a smarthost relay.
        if client.route_for(&name).is_some() {
            domains.push(DomainPlan {
                domain: name,
                targets: Vec::new(),
                failure: None,
            });
        } else {
            domains.push(crate::outbound::plan_domain(&name, resolver, limits).await);
        }
    }
    let plan = crate::outbound::DeliveryPlan { tls, domains };
    let mut statuses = Vec::with_capacity(job.recipients.len());
    let budget_end = Instant::now() + budget;
    for domain in attempt_order(&plan.domains, job.attempts) {
        let route = client.route_for(&domain.domain);
        // Over budget, domains are left "not attempted" and retried with the
        // job, except those whose answer is already known (a bounce or a
        // DNS deferral costs no time).
        let known = route.is_none() && domain.failure.is_some();
        if !known && Instant::now() >= budget_end {
            continue;
        }
        let relay = match &route {
            Some(route) => Some(
                crate::outbound::relay_plan(&domain.domain, route.relay_host(), resolver, limits)
                    .await,
            ),
            None => None,
        };
        let (mut target, port, auth) = match (&route, &relay) {
            (Some(route), Some(relay)) => (relay, route.port(), route.auth()),
            _ => (domain, client.limits.port, None),
        };
        // MTA-STS applies to the recipient domain's own MX hosts, not relays.
        let sts = match (&route, &client.mta_sts) {
            (None, Some(mta_sts)) => mta_sts.policy(&domain.domain).await,
            _ => None,
        };
        let enforced;
        let mut enforce = false;
        if let Some(policy) = &sts {
            let allowed: Vec<_> = domain
                .targets
                .iter()
                .filter(|candidate| policy.allows(&candidate.host))
                .cloned()
                .collect();
            match policy.mode {
                crate::mta_sts::Mode::Enforce => {
                    enforce = true;
                    if domain.failure.is_none() && allowed.is_empty() {
                        let recipients: Vec<String> = job
                            .recipients
                            .iter()
                            .filter(|recipient| domain_of(&recipient.address) == domain.domain)
                            .map(|recipient| recipient.address.clone())
                            .collect();
                        statuses.extend(statuses_for_accepted(
                            &recipients,
                            RecipientOutcome::Deferred,
                            "4.7.5 no MX host matches the MTA-STS policy",
                        ));
                        continue;
                    }
                    enforced = DomainPlan {
                        targets: allowed,
                        ..domain.clone()
                    };
                    target = &enforced;
                }
                crate::mta_sts::Mode::Testing if allowed.len() != domain.targets.len() => {
                    eprintln!(
                        "mta-sts: {} (testing mode) has MX hosts outside its policy",
                        domain.domain
                    );
                }
                _ => {}
            }
        }
        // Credentials only ever travel encrypted; an enforced MTA-STS policy
        // needs certificate-verified TLS and never falls back to cleartext.
        let tls = if auth.is_some() || enforce {
            TlsPolicy::Required
        } else {
            plan.tls
        };
        // Recipients whose TLS retries are used up travel separately so the
        // others never ride a cleartext fallback session.
        for fallback in [false, true] {
            let recipients: Vec<String> = job
                .recipients
                .iter()
                .filter(|recipient| {
                    domain_of(&recipient.address) == domain.domain
                        && (recipient.cleartext_fallback_allowed() && !enforce) == fallback
                })
                .map(|recipient| recipient.address.clone())
                .collect();
            if recipients.is_empty() {
                continue;
            }
            let deadline = (Instant::now() + domain_deadline(job.payload.len())).min(budget_end);
            let delivery = client
                .deliver_domain_via(
                    target,
                    tls,
                    fallback,
                    &job.sender,
                    &recipients,
                    &job.payload,
                    port,
                    auth,
                    deadline,
                )
                .await;
            statuses.extend(delivery.statuses.into_iter().map(|status| RecipientStatus {
                target: delivery.target.clone(),
                ..status
            }));
        }
    }
    job.recipients
        .iter()
        .map(|recipient| {
            statuses
                .iter()
                .find(|status| status.address.eq_ignore_ascii_case(&recipient.address))
                .cloned()
                .unwrap_or_else(|| {
                    // No domain to plan for: only this recipient bounces.
                    let (outcome, status) = if domain_of(&recipient.address).is_empty() {
                        (RecipientOutcome::Failed, "5.1.2 bad recipient domain")
                    } else {
                        (RecipientOutcome::Deferred, "4.4.1 delivery not attempted")
                    };
                    RecipientStatus {
                        address: recipient.address.clone(),
                        target: None,
                        outcome,
                        status: Some(status.to_owned()),
                    }
                })
        })
        .collect()
}

/// A TLS deferral wins over later connect errors from other targets, so the
/// queue keeps applying the TLS schedule.
fn keep_reason(last: &mut String, reason: String) {
    if !last.starts_with(TLS_DEFERRAL_STATUS) {
        *last = reason;
    }
}

fn domain_of(address: &str) -> String {
    address
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

fn failure_statuses(
    failure: crate::outbound::DomainFailure,
    recipients: &[String],
) -> Vec<RecipientStatus> {
    let (outcome, status) = failure.status();
    statuses_for_accepted(recipients, outcome, status)
}

fn statuses_for_accepted(
    recipients: &[String],
    outcome: RecipientOutcome,
    status: &str,
) -> Vec<RecipientStatus> {
    recipients
        .iter()
        .map(|address| RecipientStatus {
            address: address.clone(),
            target: None,
            outcome,
            status: Some(sanitize(status)),
        })
        .collect()
}

fn sanitize(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        if out.len() >= 120 {
            break;
        }
        out.push(if character.is_ascii_graphic() || character == ' ' {
            character
        } else {
            ' '
        });
    }
    let out = out.trim();
    if out.is_empty() {
        "delivery failed".to_owned()
    } else {
        out.to_owned()
    }
}

fn mail_from_command(sender: &str) -> String {
    if sender == "<>" {
        "MAIL FROM:<>\r\n".to_owned()
    } else {
        format!("MAIL FROM:<{sender}>\r\n")
    }
}

#[cfg(test)]
fn dot_stuffed(message: &[u8], limit: usize) -> Result<Vec<u8>, SessionFailure> {
    if message.len() > limit {
        return Err(SessionFailure::Permanent(
            "5.3.4 message too large".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(message.len() + 8);
    let mut line_start = true;
    for &byte in message {
        if line_start && byte == b'.' {
            out.push(b'.');
        }
        out.push(byte);
        // A bare CR counts too: some MTAs end a line on it (SMTP smuggling).
        line_start = byte == b'\n' || byte == b'\r';
    }
    if !message.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
struct Capabilities {
    starttls: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SessionFailure {
    Retryable(String),
    Permanent(String),
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

async fn io_timeout<T, F>(
    duration: Duration,
    future: F,
    reason: &'static str,
) -> Result<T, SessionFailure>
where
    F: Future<Output = io::Result<T>>,
{
    match tokio::time::timeout(duration, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(SessionFailure::Retryable(reason.to_owned())),
        Err(_) => Err(SessionFailure::Retryable(reason.to_owned())),
    }
}

async fn protocol_timeout<T, F>(
    duration: Duration,
    future: F,
    reason: &'static str,
) -> Result<T, SessionFailure>
where
    F: Future<Output = Result<T, SessionFailure>>,
{
    match tokio::time::timeout(duration, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(SessionFailure::Retryable(reason.to_owned())),
    }
}

async fn read_reply<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    max_bytes: usize,
) -> Result<(u16, String), SessionFailure> {
    use tokio::io::{AsyncBufReadExt as _, BufReader};
    // SMTP replies are lockstep request/response, so buffering one reply never steals bytes from the next.
    let mut reader = BufReader::new(stream);
    let mut total = 0usize;
    let mut code = None;
    let mut text = String::new();
    loop {
        let mut line = Vec::new();
        loop {
            let available = reader
                .fill_buf()
                .await
                .map_err(|_| SessionFailure::Retryable("4.4.2 read failed".to_owned()))?;
            if available.is_empty() {
                return Err(SessionFailure::Retryable(
                    "4.4.2 connection closed".to_owned(),
                ));
            }
            if let Some(nl) = available.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                total += take;
                if total > max_bytes {
                    return Err(SessionFailure::Retryable(
                        "4.4.2 reply too large".to_owned(),
                    ));
                }
                line.extend_from_slice(&available[..take]);
                reader.consume(take);
                if line.ends_with(b"\r\n") {
                    break;
                }
            } else {
                let take = available.len();
                total += take;
                if total > max_bytes {
                    return Err(SessionFailure::Retryable(
                        "4.4.2 reply too large".to_owned(),
                    ));
                }
                line.extend_from_slice(available);
                reader.consume(take);
            }
        }
        if line.len() < 3 || !line[..3].iter().all(u8::is_ascii_digit) {
            return Err(SessionFailure::Retryable(
                "4.4.2 malformed reply".to_owned(),
            ));
        }
        let this = u16::from(line[0] - b'0') * 100
            + u16::from(line[1] - b'0') * 10
            + u16::from(line[2] - b'0');
        if let Some(code) = code {
            if code != this {
                return Err(SessionFailure::Retryable(
                    "4.4.2 inconsistent reply code".to_owned(),
                ));
            }
        } else {
            code = Some(this);
        }
        let continuation = line.get(3) == Some(&b'-');
        // `line` ends in CRLF; a bare "250\r\n" is valid and has no text.
        let body = if line.len() > 6 {
            String::from_utf8_lossy(&line[4..line.len() - 2]).into_owned()
        } else {
            String::new()
        };
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(body.trim());
        if !continuation {
            let code = code.unwrap_or(0);
            return Ok((code, text));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Answer, DnsError, DnsFuture, Record, RecordType};
    use crate::outbound::{DomainFailure, DomainPlan, OutboundTarget};
    use crate::queue_spool::{QueuePolicy, RecipientState};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct FakeResolver {
        answers: BTreeMap<(String, RecordType), Answer>,
    }

    impl FakeResolver {
        fn a(mut self, host: &str, addresses: &[&str]) -> Self {
            self.answers.insert(
                (host.to_owned(), RecordType::A),
                Answer {
                    records: addresses
                        .iter()
                        .map(|address| Record::A(address.parse().unwrap()))
                        .collect(),
                    authoritative: true,
                    truncated: false,
                },
            );
            self
        }

        fn mx(mut self, domain: &str, records: &[(u16, &str)]) -> Self {
            self.answers.insert(
                (domain.to_owned(), RecordType::Mx),
                Answer {
                    records: records
                        .iter()
                        .map(|(preference, exchange)| Record::Mx {
                            preference: *preference,
                            exchange: (*exchange).to_owned(),
                        })
                        .collect(),
                    authoritative: true,
                    truncated: false,
                },
            );
            self
        }
    }

    impl DnsResolver for FakeResolver {
        fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a, Answer> {
            Box::pin(async move {
                let key = (name.trim_end_matches('.').to_ascii_lowercase(), record_type);
                self.answers.get(&key).cloned().ok_or(DnsError::NoData)
            })
        }
    }

    struct FakeServer {
        address: SocketAddr,
    }

    fn spawn_server(
        accepted: Vec<String>,
        data_code: u16,
        advertise_starttls: bool,
        connections: usize,
    ) -> FakeServer {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..connections {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let accepted = accepted.clone();
                    tasks.spawn(async move {
                        server_session(stream, accepted, data_code, advertise_starttls).await;
                    });
                }
                while tasks.join_next().await.is_some() {}
            });
        });
        FakeServer { address }
    }

    async fn server_session(
        stream: TcpStream,
        accepted: Vec<String>,
        data_code: u16,
        advertise_starttls: bool,
    ) {
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        write.write_all(b"220 fake.test ESMTP\r\n").await.unwrap();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                break;
            }
            let line = line.trim_end();
            if line.starts_with("EHLO ") {
                let mut reply = String::from("250-fake.test\r\n250-8BITMIME\r\n");
                if advertise_starttls {
                    reply.push_str("250-STARTTLS\r\n");
                }
                reply.push_str("250 SIZE 10485760\r\n");
                write.write_all(reply.as_bytes()).await.unwrap();
            } else if line.starts_with("MAIL FROM:") || line == "RSET" {
                write.write_all(b"250 2.1.0 Ok\r\n").await.unwrap();
            } else if let Some(rest) = line.strip_prefix("RCPT TO:<") {
                let address = rest.trim_end_matches('>');
                let ok = accepted.iter().any(|known| known == address);
                let reply = if ok {
                    "250 2.1.5 Ok\r\n"
                } else {
                    "550 5.1.1 unknown\r\n"
                };
                write.write_all(reply.as_bytes()).await.unwrap();
            } else if line == "DATA" {
                write.write_all(b"354 go ahead\r\n").await.unwrap();
                loop {
                    let mut body = String::new();
                    reader.read_line(&mut body).await.unwrap();
                    if body == ".\r\n" || body == ".\n" {
                        break;
                    }
                }
                write
                    .write_all(format!("{data_code} 2.0.0 done\r\n").as_bytes())
                    .await
                    .unwrap();
            } else if line == "QUIT" {
                write.write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else if line == "STARTTLS" {
                write
                    .write_all(b"454 4.7.0 TLS not available\r\n")
                    .await
                    .unwrap();
            } else {
                write.write_all(b"500 unknown\r\n").await.unwrap();
            }
        }
    }

    fn client(port: u16) -> SmtpClient {
        SmtpClient::new(
            "mail.example.test",
            None,
            SmtpClientLimits {
                port,
                connect_timeout: Duration::from_secs(2),
                io_timeout: Duration::from_secs(2),
                ..SmtpClientLimits::default()
            },
        )
        .unwrap()
    }

    fn plan(host: &str, preference: u16, address: &str) -> DomainPlan {
        DomainPlan {
            domain: "example.test".into(),
            targets: vec![OutboundTarget {
                host: host.into(),
                preference,
                implicit: false,
                addresses: vec![address.parse().unwrap()],
            }],
            failure: None,
        }
    }

    #[tokio::test]
    async fn delivers_and_reports_per_recipient_statuses() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let client = client(server.address.port());
        let delivery = client
            .deliver_domain(
                &plan("mx.test", 10, "127.0.0.1"),
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@example.test".into(), "bob@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(delivery.target.as_deref(), Some("mx.test"));
        assert_eq!(delivery.statuses.len(), 2);
        assert_eq!(delivery.statuses[0].address, "alice@example.test");
        assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Delivered);
        assert_eq!(delivery.statuses[1].outcome, RecipientOutcome::Failed);
        assert!(
            delivery.statuses[1]
                .status
                .as_deref()
                .unwrap()
                .contains("550")
        );
    }

    #[tokio::test]
    async fn falls_back_to_the_next_target() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let client = client(server.address.port());
        let delivery = client
            .deliver_domain(
                &DomainPlan {
                    domain: "example.test".into(),
                    targets: vec![
                        OutboundTarget {
                            host: "mx1.test".into(),
                            preference: 10,
                            implicit: false,
                            addresses: vec!["127.0.0.2".parse().unwrap()],
                        },
                        OutboundTarget {
                            host: "mx2.test".into(),
                            preference: 20,
                            implicit: false,
                            addresses: vec!["127.0.0.1".parse().unwrap()],
                        },
                    ],
                    failure: None,
                },
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(delivery.target.as_deref(), Some("mx2.test"));
        assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Delivered);
    }

    #[tokio::test]
    async fn tls_policy_controls_plaintext_acceptance() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 2);
        let client = client(server.address.port());
        let domain = plan("mx.test", 10, "127.0.0.1");
        let opportunistic = client
            .deliver_domain(
                &domain,
                TlsPolicy::Opportunistic,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(
            opportunistic.statuses[0].outcome,
            RecipientOutcome::Delivered
        );

        let required = client
            .deliver_domain(
                &domain,
                TlsPolicy::Required,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(required.statuses[0].outcome, RecipientOutcome::Deferred);
        assert!(
            required.statuses[0]
                .status
                .as_deref()
                .unwrap()
                .contains("STARTTLS")
        );
    }

    #[tokio::test]
    async fn temporary_data_failure_defers_accepted_recipients() {
        let server = spawn_server(vec!["alice@example.test".into()], 451, false, 1);
        let delivery = client(server.address.port())
            .deliver_domain(
                &plan("mx.test", 10, "127.0.0.1"),
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Deferred);
        assert!(
            delivery.statuses[0]
                .status
                .as_deref()
                .unwrap()
                .starts_with("451")
        );
    }

    #[tokio::test]
    async fn plan_failures_map_without_connecting() {
        let client = client(25);
        let null = client
            .deliver_domain(
                &DomainPlan {
                    domain: "null.test".into(),
                    targets: Vec::new(),
                    failure: Some(DomainFailure::NullMx),
                },
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@null.test".into()],
                b"x",
            )
            .await;
        assert_eq!(null.statuses[0].outcome, RecipientOutcome::Failed);
        assert_eq!(null.statuses[0].status.as_deref(), Some("5.1.10 null MX"));

        let no_targets = client
            .deliver_domain(
                &DomainPlan {
                    domain: "empty.test".into(),
                    targets: Vec::new(),
                    failure: Some(DomainFailure::NoTargets),
                },
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@empty.test".into()],
                b"x",
            )
            .await;
        assert_eq!(no_targets.statuses[0].outcome, RecipientOutcome::Deferred);
    }

    #[tokio::test]
    async fn mta_sts_enforce_requires_tls_to_a_policy_mx_and_testing_only_logs() {
        use crate::mta_sts::{MtaSts, tests::FakeSource};
        let resolver = FakeResolver::default()
            .mx("example.test", &[(10, "mx.example.test")])
            .a("mx.example.test", &["127.0.0.1"]);
        let job = QueueJob::new(
            "job",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: x

body
"
            .to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        let limits = OutboundLimits {
            allow_local_targets: true,
            ..OutboundLimits::default()
        };
        let with_policy = |port: u16, mode: &str, mx: &str| {
            let body = format!(
                "version: STSv1
mode: {mode}
mx: {mx}
max_age: 600
"
            );
            client(port).with_mta_sts(Arc::new(MtaSts::new(FakeSource::new(
                Some("1"),
                Some(body.as_str()),
            ))))
        };

        // Enforce, matching MX, but no STARTTLS offered: deferred, never cleartext.
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let client_ = with_policy(server.address.port(), "enforce", "*.example.test");
        let statuses =
            deliver_job(&client_, &resolver, &job, limits, TlsPolicy::Opportunistic).await;
        assert_eq!(
            statuses[0].outcome,
            RecipientOutcome::Deferred,
            "{statuses:?}"
        );

        // Even a recipient whose TLS retries are used up gets no cleartext fallback.
        let mut exhausted = job.clone();
        exhausted.recipients[0].tls_failures =
            crate::queue_spool::TLS_RETRY_DELAYS_SECS.len() as u32;
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let client_ = with_policy(server.address.port(), "enforce", "mx.example.test");
        let statuses = deliver_job(
            &client_,
            &resolver,
            &exhausted,
            limits,
            TlsPolicy::Opportunistic,
        )
        .await;
        assert_eq!(
            statuses[0].outcome,
            RecipientOutcome::Deferred,
            "{statuses:?}"
        );

        // Enforce with no matching MX: deferred without connecting anywhere.
        let client_ = with_policy(1, "enforce", "mx.other.test");
        let statuses =
            deliver_job(&client_, &resolver, &job, limits, TlsPolicy::Opportunistic).await;
        assert_eq!(statuses[0].outcome, RecipientOutcome::Deferred);
        assert!(
            statuses[0]
                .status
                .as_deref()
                .is_some_and(|status| status.contains("MTA-STS")),
            "{statuses:?}"
        );

        // Testing mode only logs: the configured (opportunistic) delivery goes on.
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let client_ = with_policy(server.address.port(), "testing", "mx.other.test");
        let statuses =
            deliver_job(&client_, &resolver, &job, limits, TlsPolicy::Opportunistic).await;
        assert_eq!(
            statuses[0].outcome,
            RecipientOutcome::Delivered,
            "{statuses:?}"
        );
    }

    #[tokio::test]
    async fn deliver_job_plans_and_delivers_with_the_worker_callback_shape() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let resolver = FakeResolver::default()
            .mx("example.test", &[(10, "mx.example.test")])
            .a("mx.example.test", &["127.0.0.1"]);
        let job = QueueJob::new(
            "job",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        let statuses = deliver_job(
            &client(server.address.port()),
            &resolver,
            &job,
            OutboundLimits {
                allow_local_targets: true,
                ..OutboundLimits::default()
            },
            TlsPolicy::None,
        )
        .await;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].outcome, RecipientOutcome::Delivered);
        assert_eq!(statuses[0].address, "alice@example.test");
        assert_eq!(statuses[0].target.as_deref(), Some("mx.example.test"));

        // Without the harness opt-out the loopback MX is a permanent loop.
        let statuses = deliver_job(
            &client(server.address.port()),
            &resolver,
            &job,
            OutboundLimits::default(),
            TlsPolicy::None,
        )
        .await;
        assert_eq!(statuses[0].outcome, RecipientOutcome::Failed);
        assert_eq!(
            statuses[0].status.as_deref(),
            Some("5.4.6 MX loops back to this host")
        );
    }

    #[tokio::test]
    async fn relay_routes_send_through_the_relay_and_keep_credentials_encrypted() {
        let relay = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        // The domain's own MX is unreachable; only the relay route delivers.
        let resolver = FakeResolver::default()
            .mx("example.test", &[(10, "mx.example.test")])
            .a("mx.example.test", &["192.0.2.1"]);
        let job = QueueJob::new(
            "job",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        let mut client = client(1);
        let routes = crate::smtp_routes::parse_definition(&format!(
            "example.test:127.0.0.1;{}",
            relay.address.port()
        ))
        .unwrap();
        client.set_routes(Arc::new(std::sync::RwLock::new(routes)));
        let limits = OutboundLimits {
            allow_local_targets: true,
            ..OutboundLimits::default()
        };
        let statuses = deliver_job(&client, &resolver, &job, limits, TlsPolicy::None).await;
        assert_eq!(
            statuses[0].outcome,
            RecipientOutcome::Delivered,
            "{statuses:?}"
        );

        // A route with credentials never signs in over a cleartext session:
        // the relay offers no STARTTLS, so the mail waits.
        let plain = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        client.set_routes(Arc::new(std::sync::RwLock::new(
            crate::smtp_routes::parse_definition(&format!(
                "example.test:127.0.0.1;{}|user|secret",
                plain.address.port()
            ))
            .unwrap(),
        )));
        let statuses = deliver_job(&client, &resolver, &job, limits, TlsPolicy::None).await;
        assert_eq!(statuses[0].outcome, RecipientOutcome::Deferred);
    }

    #[tokio::test]
    async fn best_mx_naming_this_host_is_a_loop_and_lower_ones_are_skipped() {
        let local = client(25);
        let own = |preference| OutboundTarget {
            host: "MAIL.example.test".into(),
            preference,
            implicit: false,
            addresses: vec!["192.0.2.1".parse().unwrap()],
        };
        let looped = local
            .deliver_domain(
                &DomainPlan {
                    domain: "example.test".into(),
                    targets: vec![own(10)],
                    failure: None,
                },
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"x",
            )
            .await;
        assert_eq!(looped.statuses[0].outcome, RecipientOutcome::Failed);
        assert_eq!(
            looped.statuses[0].status.as_deref(),
            Some("5.4.6 MX loops back to this host")
        );

        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let mut domain = plan("mx.test", 5, "127.0.0.1");
        domain.targets.push(own(10));
        let delivered = client(server.address.port())
            .deliver_domain(
                &domain,
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(delivered.target.as_deref(), Some("mx.test"));
        assert_eq!(delivered.statuses[0].outcome, RecipientOutcome::Delivered);
    }

    // Paused time: a loaded host stalling the drain task must not trip the
    // 600 ms per-chunk timeout; the in-memory duplex needs no real time.
    #[tokio::test(start_paused = true)]
    async fn large_writes_time_out_per_chunk_not_per_message() {
        let client = SmtpClient::new(
            "mail.example.test",
            None,
            SmtpClientLimits {
                io_timeout: Duration::from_millis(600),
                ..SmtpClientLimits::default()
            },
        )
        .unwrap();
        let (mut writer, mut reader) = tokio::io::duplex(WRITE_CHUNK_BYTES);
        let drain = tokio::spawn(async move {
            let mut buffer = vec![0u8; WRITE_CHUNK_BYTES];
            let mut total = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(40)).await;
                match reader.read(&mut buffer).await.unwrap() {
                    0 => return total,
                    read => total += read,
                }
            }
        });
        // 19 chunks wait 40 ms each for the drain: 760 ms, beyond one io_timeout.
        let body = vec![b'x'; 20 * WRITE_CHUNK_BYTES];
        let started = tokio::time::Instant::now();
        client.send(&mut writer, &body).await.unwrap();
        assert!(started.elapsed() > Duration::from_millis(600));
        drop(writer);
        assert_eq!(drain.await.unwrap(), body.len());

        // A peer that stops reading still trips the per-chunk timeout.
        let (mut stalled, _keep) = tokio::io::duplex(1024);
        assert_eq!(
            client.send(&mut stalled, &body).await,
            Err(SessionFailure::Retryable("4.4.2 write failed".to_owned()))
        );
    }

    #[test]
    fn bind_addresses_missing_from_the_host_are_reported() {
        let source = SourceAddresses {
            v4: Some("127.0.0.1".parse().unwrap()),
            v6: None,
            ipv6: true,
        };
        assert!(source.unavailable().is_empty());
        // TEST-NET-1: no interface has it.
        let missing = SourceAddresses {
            v4: Some("192.0.2.10".parse().unwrap()),
            ..source
        };
        assert_eq!(
            missing.unavailable(),
            ["192.0.2.10".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn invalid_configuration_and_message_bounds_fail_closed() {
        assert_eq!(
            SmtpClient::new("bad host", None, SmtpClientLimits::default()).err(),
            Some(ClientError::InvalidConfig)
        );
        for limits in [
            SmtpClientLimits {
                port: 0,
                ..SmtpClientLimits::default()
            },
            SmtpClientLimits {
                connect_timeout: Duration::ZERO,
                ..SmtpClientLimits::default()
            },
            SmtpClientLimits {
                io_timeout: Duration::ZERO,
                ..SmtpClientLimits::default()
            },
            SmtpClientLimits {
                max_reply_bytes: 1,
                ..SmtpClientLimits::default()
            },
            SmtpClientLimits {
                max_message_bytes: 0,
                ..SmtpClientLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(ClientError::InvalidConfig));
        }
        assert_eq!(mail_from_command("<>"), "MAIL FROM:<>\r\n");
        assert_eq!(
            mail_from_command("sender@example.org"),
            "MAIL FROM:<sender@example.org>\r\n"
        );
        assert_eq!(
            dot_stuffed(b"12345", 4),
            Err(SessionFailure::Permanent("5.3.4 message too large".into()))
        );
        assert_eq!(
            dot_stuffed(b".leading\r\nbody\r\n", 1024)
                .unwrap()
                .as_slice(),
            b"..leading\r\nbody\r\n.\r\n".as_slice()
        );
        // A bare CR before a dot cannot end the data early on a lenient peer.
        assert_eq!(
            dot_stuffed(b"a\r.\r\nMAIL FROM:<x@y>\r\n", 1024)
                .unwrap()
                .as_slice(),
            b"a\r..\r\nMAIL FROM:<x@y>\r\n.\r\n".as_slice()
        );
    }

    #[tokio::test]
    async fn outbound_connections_use_the_configured_source_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let bound = client(address.port()).with_source(SourceAddresses {
            v4: Some(Ipv4Addr::new(127, 0, 0, 2)),
            ..SourceAddresses::default()
        });
        let (connected, accepted) = tokio::join!(bound.tcp_connect(address), listener.accept());
        connected.unwrap();
        assert_eq!(
            accepted.unwrap().1.ip(),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
        );

        // IPv6 off: an IPv6-only target is never dialled.
        let no_v6 = client(address.port()).with_source(SourceAddresses {
            ipv6: false,
            ..SourceAddresses::default()
        });
        let delivery = no_v6
            .deliver_domain(
                &plan("mx.example.test", 10, "::1"),
                TlsPolicy::None,
                false,
                "s@example.org",
                &["r@example.test".to_owned()],
                b"Subject: x\r\n\r\nx\r\n",
            )
            .await;
        assert_eq!(delivery.target, None);
        assert!(
            delivery
                .statuses
                .iter()
                .all(|status| status.outcome == RecipientOutcome::Deferred)
        );
    }

    #[tokio::test]
    async fn bare_reply_code_without_text_does_not_panic() {
        let mut input: &[u8] = b"250-a\r\n250\r\n";
        assert_eq!(
            read_reply(&mut input, 1024).await,
            Ok((250, "a ".to_owned()))
        );
        let mut input: &[u8] = b"221\r\n";
        assert_eq!(read_reply(&mut input, 1024).await, Ok((221, String::new())));
    }

    #[tokio::test]
    async fn reuses_a_pooled_connection_for_a_second_delivery() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let client = client(server.address.port())
            .with_pool(PoolPolicy::default())
            .unwrap();
        let domain = plan("mx.test", 10, "127.0.0.1");
        for _ in 0..2 {
            let delivery = client
                .deliver_domain(
                    &domain,
                    TlsPolicy::None,
                    false,
                    "sender@example.org",
                    &["alice@example.test".into()],
                    b"Subject: x\r\n\r\nbody\r\n",
                )
                .await;
            assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Delivered);
        }
        assert_eq!(client.idle_connections().await, 1);
    }

    #[tokio::test]
    async fn pool_bounds_and_expiry_are_enforced() {
        let policy = PoolPolicy {
            max_idle_per_key: 1,
            max_idle_total: 1,
            idle_ttl: Duration::from_secs(10),
        };
        let mut pool = ConnectionPool::default();
        let now = Instant::now();
        let (first, _peer) = tokio::io::duplex(64);
        pool.put("a".into(), Box::new(first), now, policy);
        assert_eq!(pool.len(), 1);
        let (second, _peer) = tokio::io::duplex(64);
        pool.put("b".into(), Box::new(second), now, policy);
        assert_eq!(pool.len(), 1);
        assert!(pool.take("b", now, policy).is_none());
        assert!(
            pool.take("a", now + Duration::from_secs(11), policy)
                .is_none()
        );
        assert_eq!(pool.len(), 0);

        let (third, _peer) = tokio::io::duplex(64);
        pool.put("a".into(), Box::new(third), now, policy);
        let (fourth, _peer) = tokio::io::duplex(64);
        pool.put("a".into(), Box::new(fourth), now, policy);
        assert_eq!(pool.len(), 1);
        assert!(pool.take("a", now, policy).is_some());

        for bad in [
            PoolPolicy {
                max_idle_per_key: 0,
                ..PoolPolicy::default()
            },
            PoolPolicy {
                max_idle_total: 0,
                ..PoolPolicy::default()
            },
            PoolPolicy {
                idle_ttl: Duration::ZERO,
                ..PoolPolicy::default()
            },
        ] {
            assert_eq!(bad.validate(), Err(ClientError::InvalidConfig));
            assert_eq!(
                client(25).with_pool(bad).err(),
                Some(ClientError::InvalidConfig)
            );
        }
    }

    fn tls_configs() -> (
        std::sync::Arc<rustls::ServerConfig>,
        std::sync::Arc<rustls::ClientConfig>,
    ) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["mx.test".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rmail_tls::crypto_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rmail_tls::crypto_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        (std::sync::Arc::new(server), std::sync::Arc::new(client))
    }

    fn spawn_tls_server(
        config: std::sync::Arc<rustls::ServerConfig>,
        accepted: Vec<String>,
    ) -> FakeServer {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                // One session after another; a client that rejects the
                // certificate may come back.
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    stream.write_all(b"220 fake.test ESMTP\r\n").await.unwrap();
                    let line = read_line_async(&mut stream).await;
                    assert!(line.starts_with("EHLO "), "{line}");
                    stream
                        .write_all(b"250-fake.test\r\n250-STARTTLS\r\n250 SIZE 10485760\r\n")
                        .await
                        .unwrap();
                    let line = read_line_async(&mut stream).await;
                    assert_eq!(line, "STARTTLS\r\n");
                    stream.write_all(b"220 ready\r\n").await.unwrap();
                    let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
                    if let Ok(tls) = acceptor.accept(stream).await {
                        tls_session(tls, accepted.clone()).await;
                    }
                }
            });
        });
        FakeServer { address }
    }

    async fn read_line_async<S: AsyncRead + Unpin>(stream: &mut S) -> String {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte).await {
                Ok(0) | Err(_) => break,
                Ok(_) => out.push(byte[0]),
            }
            if out.ends_with(b"\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn tls_session<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, accepted: Vec<String>) {
        loop {
            let line = read_line_async(&mut stream).await;
            let line = line.trim_end();
            if line.starts_with("EHLO ") {
                stream
                    .write_all(b"250-fake.test\r\n250-8BITMIME\r\n250 SIZE 10485760\r\n")
                    .await
                    .unwrap();
            } else if let Some(token) = line.strip_prefix("AUTH PLAIN ") {
                // "\0user\0secret"
                let reply: &[u8] = if token == "AHVzZXIAc2VjcmV0" {
                    b"235 2.7.0 ok\r\n"
                } else {
                    b"535 5.7.8 no\r\n"
                };
                stream.write_all(reply).await.unwrap();
            } else if line.starts_with("MAIL FROM:") {
                stream.write_all(b"250 2.1.0 Ok\r\n").await.unwrap();
            } else if let Some(rest) = line.strip_prefix("RCPT TO:<") {
                let address = rest.trim_end_matches('>');
                let reply = if accepted.iter().any(|known| known == address) {
                    "250 2.1.5 Ok\r\n"
                } else {
                    "550 5.1.1 unknown\r\n"
                };
                stream.write_all(reply.as_bytes()).await.unwrap();
            } else if line == "DATA" {
                stream.write_all(b"354 go ahead\r\n").await.unwrap();
                loop {
                    let body = read_line_async(&mut stream).await;
                    if body == ".\r\n" {
                        break;
                    }
                }
                stream.write_all(b"250 2.0.0 done\r\n").await.unwrap();
            } else if line == "RSET" {
                stream.write_all(b"250 2.0.0 Ok\r\n").await.unwrap();
            } else if line == "QUIT" {
                stream.write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else if line.is_empty() {
                break;
            }
        }
    }

    #[tokio::test]
    async fn port_465_uses_implicit_tls_and_signs_in() {
        // Needs the real port number; skipped where 465 cannot be bound.
        let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:465") else {
            eprintln!("skipped: cannot bind 127.0.0.1:465");
            return;
        };
        listener.set_nonblocking(true).unwrap();
        let (server_config, client_config) = tls_configs();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls = tokio_rustls::TlsAcceptor::from(server_config)
                    .accept(stream)
                    .await
                    .unwrap();
                tls.write_all(b"220 fake.test ESMTP\r\n").await.unwrap();
                tls_session(tls, vec!["alice@example.test".into()]).await;
            });
        });
        let client = SmtpClient::new(
            "mail.example.test",
            Some(client_config),
            SmtpClientLimits {
                connect_timeout: Duration::from_secs(2),
                io_timeout: Duration::from_secs(2),
                ..SmtpClientLimits::default()
            },
        )
        .unwrap();
        let auth = crate::smtp_routes::SmtpAuth::new("user", "secret");
        let delivery = client
            .deliver_domain_via(
                &plan("mx.test", 10, "127.0.0.1"),
                TlsPolicy::Required,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
                465,
                Some(&auth),
                Instant::now() + Duration::from_secs(60),
            )
            .await;
        assert_eq!(
            delivery.statuses[0].outcome,
            RecipientOutcome::Delivered,
            "{:?}",
            delivery.statuses
        );
    }

    #[tokio::test]
    async fn probe_requires_starttls_and_reports_connect_failures() {
        let (server_config, client_config) = tls_configs();
        let server = spawn_tls_server(server_config, vec!["probe@example.test".into()]);
        let client = SmtpClient::new(
            "mx.test",
            Some(client_config.clone()),
            SmtpClientLimits::default(),
        )
        .unwrap();
        // The EHLO name equals the target host: no loop guard for the probe.
        let status = client
            .probe(
                "mx.test",
                server.address,
                "a@example.test",
                "probe@example.test",
                b"Subject: x\r\n\r\nx\r\n",
            )
            .await
            .unwrap();
        assert_eq!(status.outcome, RecipientOutcome::Delivered);

        let plain = spawn_server(vec!["probe@example.test".into()], 250, false, 1);
        let client =
            SmtpClient::new("mx.test", Some(client_config), SmtpClientLimits::default()).unwrap();
        let refused = client
            .probe(
                "mx.test",
                plain.address,
                "a@example.test",
                "probe@example.test",
                b"x\r\n",
            )
            .await;
        assert_eq!(refused, Err("5.7.10 STARTTLS not advertised".to_owned()));

        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let unreachable = client
            .probe(
                "mx.test",
                closed,
                "a@example.test",
                "probe@example.test",
                b"x\r\n",
            )
            .await;
        assert!(unreachable.unwrap_err().starts_with("4.4.1 connect"));
    }

    #[tokio::test]
    async fn starttls_upgrade_delivers_with_injected_trust() {
        let (server_config, client_config) = tls_configs();
        let server = spawn_tls_server(server_config, vec!["alice@example.test".into()]);
        let client = SmtpClient::new(
            "mail.example.test",
            Some(client_config),
            SmtpClientLimits {
                port: server.address.port(),
                connect_timeout: Duration::from_secs(2),
                io_timeout: Duration::from_secs(2),
                ..SmtpClientLimits::default()
            },
        )
        .unwrap();
        let delivery = client
            .deliver_domain(
                &plan("mx.test", 10, "127.0.0.1"),
                TlsPolicy::Required,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(
            delivery.target.as_deref(),
            Some("mx.test"),
            "{:?}",
            delivery.statuses
        );
        assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Delivered);
    }

    fn tls_client(port: u16) -> SmtpClient {
        SmtpClient::new(
            "mail.example.test",
            Some(tls_configs().1),
            SmtpClientLimits {
                port,
                connect_timeout: Duration::from_secs(2),
                io_timeout: Duration::from_secs(2),
                ..SmtpClientLimits::default()
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn untrusted_certificate_still_encrypts_under_opportunistic_only() {
        // The client trusts another certificate than the one the server has.
        let server = spawn_tls_server(tls_configs().0, vec!["alice@example.test".into()]);
        let client = tls_client(server.address.port())
            .with_pool(PoolPolicy::default())
            .unwrap();
        let domain = plan("mx.test", 10, "127.0.0.1");
        let recipients = ["alice@example.test".to_owned()];
        let send = |tls| {
            client.deliver_domain(
                &domain,
                tls,
                false,
                "sender@example.org",
                &recipients,
                b"Subject: x\r\n\r\nbody\r\n",
            )
        };
        let required = send(TlsPolicy::Required).await;
        assert_eq!(required.statuses[0].outcome, RecipientOutcome::Deferred);
        assert_eq!(
            required.statuses[0].status.as_deref(),
            Some("4.7.0 STARTTLS handshake failed")
        );
        // The server only ever speaks SMTP inside TLS, so this was encrypted.
        let opportunistic = send(TlsPolicy::Opportunistic).await;
        assert_eq!(
            opportunistic.statuses[0].outcome,
            RecipientOutcome::Delivered,
            "{:?}",
            opportunistic.statuses
        );
        // The unverified session is pooled where `Required` never looks.
        assert_eq!(client.idle_connections().await, 1);
        let required = send(TlsPolicy::Required).await;
        assert_eq!(required.statuses[0].outcome, RecipientOutcome::Deferred);
        assert_eq!(client.idle_connections().await, 1);
    }

    /// One plain session (no STARTTLS) that waits `final_delay` before it
    /// answers the final dot.
    fn spawn_slow_final_reply(final_delay: Duration) -> FakeServer {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"220 fake.test ESMTP\r\n").await.unwrap();
                loop {
                    let line = read_line_async(&mut stream).await;
                    let reply: &[u8] = match line.trim_end() {
                        "" => break,
                        "DATA" => b"354 go ahead\r\n",
                        "QUIT" => b"221 bye\r\n",
                        other if other.starts_with("EHLO") => b"250 fake.test\r\n",
                        _ => b"250 ok\r\n",
                    };
                    stream.write_all(reply).await.unwrap();
                    if line.trim_end() == "DATA" {
                        while read_line_async(&mut stream).await != ".\r\n" {}
                        tokio::time::sleep(final_delay).await;
                        stream.write_all(b"250 2.0.0 queued\r\n").await.unwrap();
                    }
                }
            });
        });
        FakeServer { address }
    }

    #[tokio::test]
    async fn the_deadline_never_cuts_off_the_reply_to_the_final_dot() {
        let server = spawn_slow_final_reply(Duration::from_millis(600));
        let client = tls_client(server.address.port());
        let domain = plan("mx.test", 10, "127.0.0.1");
        let recipients = ["alice@example.test".to_owned()];
        let send = |deadline| {
            client.deliver_domain_via(
                &domain,
                TlsPolicy::None,
                false,
                "sender@example.org",
                &recipients,
                b"Subject: x\r\n\r\nbody\r\n",
                server.address.port(),
                None,
                deadline,
            )
        };
        // The dot goes out well before the deadline; the 250 comes after it.
        let accepted = send(Instant::now() + Duration::from_millis(300)).await;
        assert_eq!(
            accepted.statuses[0].outcome,
            RecipientOutcome::Delivered,
            "{:?}",
            accepted.statuses
        );
        // A deadline already over starts nothing.
        let late = send(Instant::now()).await;
        assert_eq!(late.statuses[0].outcome, RecipientOutcome::Deferred);
        assert_eq!(late.statuses[0].status.as_deref(), Some(DEADLINE_STATUS));
    }

    #[tokio::test]
    async fn starttls_stripped_on_the_unverified_retry_is_not_pooled_as_tls() {
        // First session: STARTTLS with a certificate the client does not
        // trust. Second: no STARTTLS at all, as if stripped on the way.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let config = tls_configs().0;
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                for session in 0..2 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    stream.write_all(b"220 fake.test ESMTP\r\n").await.unwrap();
                    read_line_async(&mut stream).await;
                    if session == 0 {
                        stream
                            .write_all(b"250-fake.test\r\n250 STARTTLS\r\n")
                            .await
                            .unwrap();
                        read_line_async(&mut stream).await;
                        stream.write_all(b"220 ready\r\n").await.unwrap();
                        let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
                        let _ = acceptor.accept(stream).await;
                    } else {
                        stream.write_all(b"250 fake.test\r\n").await.unwrap();
                        tls_session(stream, vec!["alice@example.test".into()]).await;
                    }
                }
            });
        });
        let client = tls_client(address.port())
            .with_pool(PoolPolicy::default())
            .unwrap();
        let delivery = client
            .deliver_domain(
                &plan("mx.test", 10, "127.0.0.1"),
                TlsPolicy::Opportunistic,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        // TLS retries are not used up: the TLS schedule applies, no cleartext.
        assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Deferred);
        assert!(
            delivery.statuses[0]
                .status
                .as_deref()
                .unwrap()
                .starts_with(TLS_DEFERRAL_STATUS),
            "{:?}",
            delivery.statuses
        );
        assert_eq!(client.idle_connections().await, 0);
        assert_eq!(
            pool_mode_key("h:25:opportunistic:", Starttls::Skip),
            "h:25:opportunistic:-cleartext"
        );
        assert_eq!(pooled_modes(TlsPolicy::Required), &[Starttls::Verified]);
    }

    #[tokio::test]
    async fn over_budget_jobs_still_bounce_known_failures_and_rotate_domains() {
        let resolver = FakeResolver::default()
            .a("loop.test", &["127.0.0.1"])
            .mx("null.test", &[(0, ".")])
            .mx("ok.test", &[(10, "mx.ok.test")])
            .a("mx.ok.test", &["192.0.2.1"]);
        let job = QueueJob::new(
            "job",
            "sender@example.org",
            ["a@loop.test", "b@null.test", "c@ok.test"]
                .iter()
                .map(|address| RecipientState::new(*address).unwrap())
                .collect(),
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        let statuses = deliver_job_within(
            &tls_client(25),
            &resolver,
            &job,
            OutboundLimits::default(),
            TlsPolicy::None,
            Duration::ZERO,
        )
        .await;
        assert_eq!(statuses[0].outcome, RecipientOutcome::Failed);
        assert_eq!(statuses[1].outcome, RecipientOutcome::Failed);
        assert_eq!(statuses[2].outcome, RecipientOutcome::Deferred);
        assert_eq!(
            statuses[2].status.as_deref(),
            Some("4.4.1 delivery not attempted")
        );

        let domains: Vec<DomainPlan> = ["a.test", "b.test", "c.test"]
            .iter()
            .map(|domain| DomainPlan {
                domain: (*domain).into(),
                ..plan("mx.test", 10, "192.0.2.1")
            })
            .collect();
        let first = |attempts| attempt_order(&domains, attempts)[0].domain.clone();
        assert_eq!(
            (first(0), first(1), first(2), first(3)),
            (
                "a.test".into(),
                "b.test".into(),
                "c.test".into(),
                "a.test".into()
            )
        );
    }

    /// `dead` hosts with `each` loopback addresses nothing listens on, then
    /// one host that works.
    async fn deliver_past_dead_hosts(dead: u8, each: u8) -> RecipientOutcome {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let mut domain = plan("up.test", 90, "127.0.0.1");
        for host in (1..=dead).rev() {
            domain.targets.insert(
                0,
                OutboundTarget {
                    host: format!("mx{host}.test"),
                    preference: u16::from(host),
                    implicit: false,
                    addresses: (1..=each)
                        .map(|last| IpAddr::from([127, 0, host, last + 1]))
                        .collect(),
                },
            );
        }
        let delivery = tls_client(server.address.port())
            .deliver_domain(
                &domain,
                TlsPolicy::None,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        delivery.statuses[0].outcome
    }

    #[tokio::test]
    async fn one_attempt_tries_a_bounded_number_of_addresses() {
        // Three dead hosts use up the five tries before the fourth host.
        assert_eq!(
            deliver_past_dead_hosts(3, 2).await,
            RecipientOutcome::Deferred
        );
    }

    #[tokio::test]
    async fn dead_mx_hosts_with_many_addresses_do_not_hide_a_backup_mx() {
        assert_eq!(
            deliver_past_dead_hosts(2, 4).await,
            RecipientOutcome::Delivered
        );
    }

    #[tokio::test]
    async fn a_recipient_without_a_domain_fails_alone() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let resolver = FakeResolver::default().a("example.test", &["127.0.0.1"]);
        let mut job = QueueJob::new(
            "job",
            "sender@example.org",
            vec![
                RecipientState::new("alice@example.test").unwrap(),
                RecipientState::new("bob@example.test").unwrap(),
            ],
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        // As a job spooled before RCPT refused such a domain.
        job.recipients[1].address = "bob@.".into();
        let statuses = deliver_job(
            &client(server.address.port()),
            &resolver,
            &job,
            OutboundLimits {
                allow_local_targets: true,
                ..OutboundLimits::default()
            },
            TlsPolicy::None,
        )
        .await;
        assert_eq!(statuses[0].outcome, RecipientOutcome::Delivered);
        assert_eq!(statuses[1].outcome, RecipientOutcome::Failed);
        assert_eq!(
            statuses[1].status.as_deref(),
            Some("5.1.2 bad recipient domain")
        );
    }

    #[tokio::test]
    async fn opportunistic_delivers_cleartext_at_once_without_advertised_starttls() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, false, 1);
        let delivery = tls_client(server.address.port())
            .deliver_domain(
                &plan("mx.test", 10, "127.0.0.1"),
                TlsPolicy::Opportunistic,
                false,
                "sender@example.org",
                &["alice@example.test".into()],
                b"Subject: x\r\n\r\nbody\r\n",
            )
            .await;
        assert_eq!(
            delivery.statuses[0].outcome,
            RecipientOutcome::Delivered,
            "{:?}",
            delivery.statuses
        );
    }

    #[tokio::test]
    async fn refused_starttls_defers_on_the_tls_schedule_then_falls_back_to_cleartext() {
        use crate::queue_spool::{QueueSpool, TLS_RETRY_DELAYS_SECS};
        use crate::queue_worker::{WorkerLimits, deliver_via_smtp, run_cycle};
        // Seven refused attempts, then STARTTLS once more plus the cleartext retry.
        let server = spawn_server(vec!["alice@example.test".into()], 250, true, 9);
        let client = tls_client(server.address.port());
        let resolver = FakeResolver::default()
            .mx("example.test", &[(10, "mx.example.test")])
            .a("mx.example.test", &["127.0.0.1"]);
        let limits = OutboundLimits {
            allow_local_targets: true,
            ..OutboundLimits::default()
        };
        // Fewer attempts than TLS retries: TLS deferrals must not exhaust them.
        let policy = QueuePolicy {
            max_attempts: 3,
            ..QueuePolicy::default()
        };
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let job = QueueJob::new(
            "job",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            policy,
        )
        .unwrap();
        spool.publish(&job).unwrap();
        let cycle = |now: u64| {
            run_cycle(&spool, policy, WorkerLimits::default(), now, None, |job| {
                let job = job.clone();
                let (client, resolver) = (&client, &resolver);
                async move {
                    Ok(
                        deliver_via_smtp(client, resolver, &job, limits, TlsPolicy::Opportunistic)
                            .await,
                    )
                }
            })
        };
        let mut now = 0;
        for (index, delay) in TLS_RETRY_DELAYS_SECS.iter().enumerate() {
            let summary = cycle(now).await.unwrap();
            assert_eq!(summary.deferred, 1, "{summary:?}");
            // Reloaded from disk: the count survives a restart.
            let job = spool.load("job").unwrap();
            assert_eq!(job.recipients[0].outcome, RecipientOutcome::Deferred);
            assert_eq!(
                job.recipients[0].status.as_deref(),
                Some("4.7.0 STARTTLS failed: refused 454")
            );
            assert_eq!(job.recipients[0].tls_failures, index as u32 + 1);
            assert_eq!(job.next_attempt_at, now + delay);
            assert_eq!(job.attempts, 0);
            now = job.next_attempt_at;
        }
        let summary = cycle(now).await.unwrap();
        assert_eq!(summary.delivered, 1, "{summary:?}");
        assert!(!spool.contains("job"));
    }

    #[tokio::test]
    async fn required_tls_never_falls_back_to_cleartext() {
        let server = spawn_server(vec!["alice@example.test".into()], 250, true, 2);
        let client = tls_client(server.address.port());
        for fallback in [false, true] {
            let delivery = client
                .deliver_domain(
                    &plan("mx.test", 10, "127.0.0.1"),
                    TlsPolicy::Required,
                    fallback,
                    "sender@example.org",
                    &["alice@example.test".into()],
                    b"Subject: x\r\n\r\nbody\r\n",
                )
                .await;
            assert_eq!(delivery.statuses[0].outcome, RecipientOutcome::Deferred);
            assert_eq!(
                delivery.statuses[0].status.as_deref(),
                Some("4.7.0 STARTTLS refused 454")
            );
        }
    }

    #[tokio::test]
    async fn malformed_final_reply_drops_stream_instead_of_pooling() {
        let client =
            SmtpClient::new("mail.example.test", None, SmtpClientLimits::default()).unwrap();
        let (mut cli, mut srv) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // MAIL FROM
            let _ = srv.read(&mut buf).await.unwrap();
            srv.write_all(b"250 ok\r\n").await.unwrap();
            // RCPT TO
            let _ = srv.read(&mut buf).await.unwrap();
            srv.write_all(b"250 ok\r\n").await.unwrap();
            // DATA
            let _ = srv.read(&mut buf).await.unwrap();
            srv.write_all(b"354 go\r\n").await.unwrap();
            // Body + final dot, then malformed reply.
            let _ = srv.read(&mut buf).await.unwrap();
            srv.write_all(b"GARBAGE\r\n").await.unwrap();
        });
        let (statuses, reusable) = client
            .transaction(
                &mut cli,
                "a@example.org",
                &["b@example.test".into()],
                b"Subject: x\r\n\r\nhi\r\n",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(statuses[0].outcome, RecipientOutcome::Deferred);
        assert!(!reusable);
    }
}
