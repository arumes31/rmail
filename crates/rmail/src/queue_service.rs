//! Live outbound queue service.
//!
//! Runs the bounded queue cycle against a real `UdpTcpResolver` and
//! `SmtpClient`, with explicit environment configuration:
//!
//! ```text
//! OUTBOUND_QUEUE_ENABLED=true          (default false)
//! OUTBOUND_DNS_SERVER=1.1.1.1          (required; bare IP uses port 53)
//! OUTBOUND_TLS=none|opportunistic|required   (default opportunistic)
//! OUTBOUND_SMTP_PORT=25
//! QUEUE_POLL_SECS=30
//! OUTBOUND_MAX_JOBS=32
//! OUTBOUND_CONNECT_TIMEOUT_SECS=10
//! OUTBOUND_IO_TIMEOUT_SECS=30
//! OUTBOUND_POOL=on|off                 (default on)
//! OUTBOUND_DSN=on|off                  (default on)
//! OUTBOUND_POSTMASTER=postmaster@host
//! ```
//!
//! No vendor DNS or trust default is used: the service is disabled unless
//! explicitly enabled and a DNS server is supplied. TLS uses the webpki root
//! set when not `none`.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

use crate::dns::{DnsResolver, ResolverConfig, UdpTcpResolver};
use crate::outbound::{OutboundLimits, TlsPolicy};
use crate::outbound_smtp::{PoolPolicy, SmtpClient, SmtpClientLimits};
use crate::queue_dsn::DsnPolicy;
use crate::queue_spool::{QueuePolicy, QueueSpool};
use crate::queue_worker::{CycleSummary, WorkerError, WorkerLimits, deliver_via_smtp, run_cycle};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueServiceConfig {
    pub poll_interval: Duration,
    pub queue_policy: QueuePolicy,
    pub worker_limits: WorkerLimits,
    pub outbound_limits: OutboundLimits,
    pub tls: TlsPolicy,
    pub dsn: Option<DsnPolicy>,
}

impl QueueServiceConfig {
    pub fn validate(&self) -> Result<(), ServiceConfigError> {
        if self.poll_interval < Duration::from_secs(1)
            || self.poll_interval > Duration::from_secs(3_600)
        {
            return Err(ServiceConfigError::Invalid("QUEUE_POLL_SECS"));
        }
        self.queue_policy
            .validate()
            .map_err(|_| ServiceConfigError::Invalid("QUEUE_POLICY"))?;
        self.worker_limits
            .validate()
            .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_MAX_JOBS"))?;
        self.outbound_limits
            .validate()
            .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_LIMITS"))?;
        if let Some(dsn) = &self.dsn {
            dsn.validate()
                .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_DSN"))?;
        }
        Ok(())
    }
}

pub struct QueueService {
    spool: QueueSpool,
    resolver: Arc<dyn DnsResolver>,
    client: SmtpClient,
    config: QueueServiceConfig,
}

impl QueueService {
    pub fn new(
        spool: QueueSpool,
        resolver: Arc<dyn DnsResolver>,
        client: SmtpClient,
        config: QueueServiceConfig,
    ) -> Result<Self, ServiceConfigError> {
        config.validate()?;
        Ok(Self {
            spool,
            resolver,
            client,
            config,
        })
    }

    /// Build from the environment; returns `None` unless
    /// `OUTBOUND_QUEUE_ENABLED=true`.
    pub fn from_env(
        queue_root: &Path,
        ehlo_name: &str,
    ) -> Result<Option<Self>, ServiceConfigError> {
        Self::from_lookup(queue_root, ehlo_name, |key| std::env::var(key).ok())
    }

    fn from_lookup<F>(
        queue_root: &Path,
        ehlo_name: &str,
        lookup: F,
    ) -> Result<Option<Self>, ServiceConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let enabled = match lookup("OUTBOUND_QUEUE_ENABLED").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(ServiceConfigError::Invalid("OUTBOUND_QUEUE_ENABLED")),
        };
        if !enabled {
            return Ok(None);
        }
        let dns_value = lookup("OUTBOUND_DNS_SERVER")
            .ok_or(ServiceConfigError::Missing("OUTBOUND_DNS_SERVER"))?;
        let dns_server = parse_dns_server(&dns_value)
            .ok_or(ServiceConfigError::Invalid("OUTBOUND_DNS_SERVER"))?;
        let tls = match lookup("OUTBOUND_TLS").as_deref() {
            None | Some("opportunistic") => TlsPolicy::Opportunistic,
            Some("none") => TlsPolicy::None,
            Some("required") => TlsPolicy::Required,
            Some(_) => return Err(ServiceConfigError::Invalid("OUTBOUND_TLS")),
        };
        let smtp_port = number(&lookup, "OUTBOUND_SMTP_PORT", 25, 1, 65_535)? as u16;
        let poll_interval = Duration::from_secs(number(&lookup, "QUEUE_POLL_SECS", 30, 1, 3_600)?);
        let max_jobs = number(&lookup, "OUTBOUND_MAX_JOBS", 32, 1, 10_000)? as usize;
        let connect_timeout =
            Duration::from_secs(number(&lookup, "OUTBOUND_CONNECT_TIMEOUT_SECS", 10, 1, 60)?);
        let io_timeout =
            Duration::from_secs(number(&lookup, "OUTBOUND_IO_TIMEOUT_SECS", 30, 1, 300)?);
        let pool = match lookup("OUTBOUND_POOL").as_deref() {
            None | Some("on") => true,
            Some("off") => false,
            Some(_) => return Err(ServiceConfigError::Invalid("OUTBOUND_POOL")),
        };
        let dsn_enabled = match lookup("OUTBOUND_DSN").as_deref() {
            None | Some("on") => true,
            Some("off") => false,
            Some(_) => return Err(ServiceConfigError::Invalid("OUTBOUND_DSN")),
        };

        let client_limits = SmtpClientLimits {
            port: smtp_port,
            connect_timeout,
            io_timeout,
            ..SmtpClientLimits::default()
        };
        client_limits
            .validate()
            .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_SMTP_PORT"))?;
        let tls_config = if tls == TlsPolicy::None {
            None
        } else {
            Some(SmtpClient::webpki_tls().map_err(|_| ServiceConfigError::Client)?)
        };
        let mut client = SmtpClient::new(ehlo_name, tls_config, client_limits)
            .map_err(|_| ServiceConfigError::Invalid("MAIL_HOSTNAME"))?;
        if pool {
            client = client
                .with_pool(PoolPolicy::default())
                .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_POOL"))?;
        }
        let dsn = if dsn_enabled {
            let postmaster =
                lookup("OUTBOUND_POSTMASTER").unwrap_or_else(|| format!("postmaster@{ehlo_name}"));
            let policy = DsnPolicy::new(ehlo_name, postmaster);
            policy
                .validate()
                .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_POSTMASTER"))?;
            Some(policy)
        } else {
            None
        };
        let config = QueueServiceConfig {
            poll_interval,
            queue_policy: QueuePolicy::default(),
            worker_limits: WorkerLimits {
                max_jobs_per_cycle: max_jobs,
            },
            outbound_limits: OutboundLimits::default(),
            tls,
            dsn,
        };
        config.validate()?;
        let spool = QueueSpool::create(queue_root).map_err(|_| ServiceConfigError::Queue)?;
        let resolver = UdpTcpResolver::new(ResolverConfig {
            server: dns_server,
            ..ResolverConfig::default()
        })
        .map_err(|_| ServiceConfigError::Dns)?;
        Ok(Some(Self {
            spool,
            resolver: Arc::new(resolver),
            client,
            config,
        }))
    }

    pub fn config(&self) -> &QueueServiceConfig {
        &self.config
    }

    pub fn spool(&self) -> &QueueSpool {
        &self.spool
    }

    pub async fn idle_connections(&self) -> usize {
        self.client.idle_connections().await
    }

    /// One worker cycle with an explicit timestamp (deterministic for tests).
    pub async fn run_once(&self, now: u64) -> Result<CycleSummary, WorkerError> {
        let client = self.client.clone();
        let resolver = self.resolver.clone();
        let outbound_limits = self.config.outbound_limits;
        let tls = self.config.tls;
        run_cycle(
            &self.spool,
            self.config.queue_policy,
            self.config.worker_limits,
            now,
            self.config.dsn.as_ref(),
            move |job| {
                let job = job.clone();
                let client = client.clone();
                let resolver = resolver.clone();
                async move {
                    Ok(
                        deliver_via_smtp(&client, resolver.as_ref(), &job, outbound_limits, tls)
                            .await,
                    )
                }
            },
        )
        .await
    }

    /// Poll until `stop` fires. Cycle failures are logged and retried on the
    /// next interval; configuration errors were rejected at construction.
    pub async fn serve(self, mut stop: watch::Receiver<bool>) -> Result<(), &'static str> {
        loop {
            if *stop.borrow() {
                break;
            }
            let now = unix_now();
            match self.run_once(now).await {
                Ok(summary) => {
                    if summary.attempted > 0 || summary.dsns_enqueued > 0 {
                        eprintln!(
                            "queue cycle: listed={} attempted={} delivered={} deferred={} failed={} skipped={} dsns={} duplicates={}",
                            summary.listed,
                            summary.attempted,
                            summary.delivered,
                            summary.deferred,
                            summary.failed,
                            summary.skipped,
                            summary.dsns_enqueued,
                            summary.dsn_duplicates,
                        );
                    }
                }
                Err(error) => eprintln!("queue cycle failed: {error}"),
            }
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(self.config.poll_interval) => {}
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceConfigError {
    Missing(&'static str),
    Invalid(&'static str),
    Dns,
    Client,
    Queue,
}

impl fmt::Display for ServiceConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(field) => write!(formatter, "{field} is required"),
            Self::Invalid(field) => write!(formatter, "{field} is invalid"),
            Self::Dns => formatter.write_str("invalid DNS resolver configuration"),
            Self::Client => formatter.write_str("invalid outbound SMTP client configuration"),
            Self::Queue => formatter.write_str("cannot open the queue spool"),
        }
    }
}

impl std::error::Error for ServiceConfigError {}

fn parse_dns_server(value: &str) -> Option<SocketAddr> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return (address.port() != 0).then_some(address);
    }
    value
        .parse::<IpAddr>()
        .ok()
        .map(|address| SocketAddr::new(address, 53))
}

fn number<F>(
    lookup: &F,
    field: &'static str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, ServiceConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(value) = lookup(field) else {
        return Ok(default);
    };
    let parsed: u64 = value
        .parse()
        .map_err(|_| ServiceConfigError::Invalid(field))?;
    if !(min..=max).contains(&parsed) {
        return Err(ServiceConfigError::Invalid(field));
    }
    Ok(parsed)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{MemoryResolver, Record, RecordType};
    use crate::queue_spool::{QueueJob, RecipientState};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn spawn_smtp(accepted: &[&str]) -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let accepted: Vec<String> = accepted.iter().map(|value| (*value).to_owned()).collect();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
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
                        write
                            .write_all(b"250-fake.test\r\n250-8BITMIME\r\n250 SIZE 10485760\r\n")
                            .await
                            .unwrap();
                    } else if line.starts_with("MAIL FROM:") {
                        write.write_all(b"250 2.1.0 Ok\r\n").await.unwrap();
                    } else if let Some(rest) = line.strip_prefix("RCPT TO:<") {
                        let recipient = rest.trim_end_matches('>');
                        let reply = if accepted.iter().any(|known| known == recipient) {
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
                            if body == ".\r\n" {
                                break;
                            }
                        }
                        write.write_all(b"250 2.0.0 done\r\n").await.unwrap();
                    } else if line == "QUIT" {
                        write.write_all(b"221 bye\r\n").await.unwrap();
                        break;
                    } else {
                        write.write_all(b"500 unknown\r\n").await.unwrap();
                    }
                }
            });
        });
        address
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

    fn resolver() -> MemoryResolver {
        let mut resolver = MemoryResolver::new();
        resolver
            .insert(
                "example.test",
                RecordType::Mx,
                vec![Record::Mx {
                    preference: 10,
                    exchange: "mx.example.test".into(),
                }],
            )
            .unwrap();
        resolver
            .insert(
                "mx.example.test",
                RecordType::A,
                vec![Record::A("127.0.0.1".parse().unwrap())],
            )
            .unwrap();
        resolver
    }

    fn config() -> QueueServiceConfig {
        QueueServiceConfig {
            poll_interval: Duration::from_secs(1),
            queue_policy: QueuePolicy::default(),
            worker_limits: WorkerLimits::default(),
            outbound_limits: OutboundLimits {
                allow_local_targets: true,
                ..OutboundLimits::default()
            },
            tls: TlsPolicy::None,
            dsn: None,
        }
    }

    #[tokio::test]
    async fn publishes_delivers_through_smtp_and_persists_the_outcome() {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let job = QueueJob::new(
            "job-1",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: x\r\n\r\nbody\r\n".to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        spool.publish(&job).unwrap();
        let server = spawn_smtp(&["alice@example.test"]);
        let service =
            QueueService::new(spool, Arc::new(resolver()), client(server.port()), config())
                .unwrap();
        let summary = service.run_once(0).await.unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(summary.delivered, 1);
        assert_eq!(summary.failed, 0);
        // Delivered jobs are removed from the spool.
        assert!(service.spool().load("job-1").is_err());

        let summary = service.run_once(1).await.unwrap();
        assert_eq!(summary.attempted, 0);
        assert_eq!(summary.delivered, 0);
    }

    #[tokio::test]
    async fn environment_parsing_is_explicit_and_disabled_by_default() {
        let root = tempfile::tempdir().unwrap();
        let disabled =
            QueueService::from_lookup(root.path(), "mail.example.test", |_| None).unwrap();
        assert!(disabled.is_none());

        let values = BTreeMap::from([
            ("OUTBOUND_QUEUE_ENABLED", "true"),
            ("OUTBOUND_DNS_SERVER", "127.0.0.1:5353"),
            ("OUTBOUND_TLS", "none"),
            ("OUTBOUND_POOL", "off"),
            ("OUTBOUND_DSN", "off"),
        ]);
        let service = QueueService::from_lookup(root.path(), "mail.example.test", |key| {
            values.get(key).map(|value| (*value).to_owned())
        })
        .unwrap()
        .unwrap();
        assert_eq!(service.config().tls, TlsPolicy::None);
        assert!(service.config().dsn.is_none());
        assert_eq!(service.idle_connections().await, 0);

        for (field, value) in [
            ("OUTBOUND_QUEUE_ENABLED", "yes"),
            ("OUTBOUND_DNS_SERVER", "not-an-ip"),
            ("OUTBOUND_TLS", "sometimes"),
            ("OUTBOUND_MAX_JOBS", "0"),
            ("OUTBOUND_POOL", "maybe"),
            ("OUTBOUND_DSN", "perhaps"),
        ] {
            let mut values = values.clone();
            values.insert(field, value);
            assert!(
                QueueService::from_lookup(root.path(), "mail.example.test", |key| {
                    values.get(key).map(|value| (*value).to_owned())
                })
                .is_err(),
                "{field}={value}"
            );
        }
    }
}
