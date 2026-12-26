//! Live outbound queue service.
//!
//! Runs the bounded queue cycle against the `OUTBOUND_DNS_SERVER` resolvers (with failover) and
//! `SmtpClient`, with explicit environment configuration:
//!
//! ```text
//! OUTBOUND_QUEUE_ENABLED=true          (default false)
//! OUTBOUND_DNS_SERVER=10.0.0.53,9.9.9.9   (required; comma-separated, bare IP uses port 53)
//! OUTBOUND_DNS_FALLBACK=off            (default on: 1.1.1.1 is tried last)
//! OUTBOUND_TLS=none|opportunistic|required   (default opportunistic)
//! OUTBOUND_SMTP_PORT=25
//! QUEUE_POLL_SECS=30
//! OUTBOUND_MAX_JOBS=32
//! OUTBOUND_CONNECT_TIMEOUT_SECS=10
//! OUTBOUND_IO_TIMEOUT_SECS=30
//! OUTBOUND_POOL=on|off                 (default on)
//! OUTBOUND_DSN=on|off                  (default on)
//! OUTBOUND_POSTMASTER=postmaster@host
//! OUTBOUND_MTA_STS=on|off              (default on; off when OUTBOUND_TLS=none)
//! OUTBOUND_BIND_V4=192.0.2.10          (source address; default: any)
//! OUTBOUND_BIND_V6=2001:db8::10        (source address; default: any)
//! OUTBOUND_IPV6=on|off                 (default on; off skips AAAA targets)
//! OUTBOUND_ALLOW_PRIVATE_MX=on|off     (default off; on delivers to MX hosts in private networks)
//! QUEUE_EXPIRY_SECS=432000             (3600..2592000; bounce after this)
//! QUEUE_MAX_RETRY_SECS=14400           (300..86400; backoff cap)
//! ```
//!
//! No vendor DNS or trust default is used: the service is disabled unless
//! explicitly enabled and a DNS server is supplied. TLS uses the webpki root
//! set when not `none`. MTA-STS (RFC 8461, [`crate::mta_sts`]) makes domains
//! with an `enforce` policy get certificate-verified TLS to a policy MX only.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, watch};

use crate::dns::DnsResolver;
use crate::lmtp::{DeliveryResult, RecipientSink};
use crate::lmtp_server::LocalDelivery;
use crate::mx::RecipientDirectory;
use crate::outbound::{OutboundLimits, TlsPolicy};
use crate::outbound_smtp::{PoolPolicy, SmtpClient, SmtpClientLimits};
use crate::queue_dsn::DsnPolicy;
use crate::queue_spool::{QueueJob, QueuePolicy, QueueSpool, RecipientOutcome};
use crate::queue_worker::{
    CycleSummary, Lane, RecipientResult, Slots, WorkerError, WorkerLimits, deliver_via_smtp,
    run_lane,
};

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
    /// Defaults for a local-delivery-only queue (no outbound SMTP settings).
    pub fn local(hostname: &str) -> Self {
        Self {
            poll_interval: Duration::from_secs(30),
            queue_policy: QueuePolicy::default(),
            worker_limits: WorkerLimits {
                max_jobs_per_cycle: 32,
            },
            outbound_limits: OutboundLimits::default(),
            tls: TlsPolicy::Opportunistic,
            dsn: Some(DsnPolicy::new(hostname, format!("postmaster@{hostname}"))),
        }
    }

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

/// Recipients in a local domain go to the Maildir instead of outbound SMTP.
#[derive(Clone)]
pub struct LocalRoute {
    pub directory: Arc<dyn RecipientDirectory>,
    pub delivery: Arc<LocalDelivery>,
}

impl LocalRoute {
    /// Blocking: deliver the local recipients among `pending`; returns their
    /// results and the indexes that must go out over SMTP.
    fn deliver(&self, job: &QueueJob, pending: &[usize]) -> (Vec<RecipientResult>, Vec<usize>) {
        let mut results = Vec::new();
        let mut remote = Vec::new();
        let mut sink = self
            .delivery
            .sink()
            .ok()
            .map(|sink| sink.with_directory(self.directory.clone()));
        if let Some(sink) = sink.as_mut() {
            sink.set_sender(Some(job.sender.as_str()).filter(|sender| *sender != "<>"));
        }
        // A scheduled send (owned by the mailbox that submitted it) books its
        // resources now, not at submission: cancelled before its time, it
        // booked nothing (see `crate::resources`).
        // First attempt only: a retry would send the resource's REPLY again.
        if let (Some(owner), Some(root), Some(queue), 0) = (
            &job.owner,
            self.delivery.dav_root(),
            self.delivery.forwarder(),
            job.attempts,
        ) {
            let local: Vec<String> = pending
                .iter()
                .map(|&i| job.recipients[i].address.clone())
                .collect();
            let directory = &self.directory;
            let bookings = crate::resources::book_submitted(
                root,
                owner,
                |a| matches!(directory.may_send_as(a, owner), Ok(true)),
                &local,
                |a| matches!(directory.is_resource(a), Ok(true)),
                &job.payload,
                crate::util::unix_now(),
            );
            for booking in bookings {
                // The REPLY comes from the resource, queued as on an immediate
                // send: the organiser may be a forward-only address.
                let to = [booking.organizer];
                if queue
                    .publish(Some(&booking.resource), &to, &booking.reply)
                    .is_err()
                {
                    eprintln!("queue: reply of resource {} not queued", booking.resource);
                }
            }
        }
        for &index in pending {
            let address = &job.recipients[index].address;
            let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
            let deferred = |status: &str| RecipientResult {
                index,
                target: None,
                outcome: RecipientOutcome::Deferred,
                status: Some(status.to_owned()),
            };
            match self.directory.is_local_domain(domain) {
                Ok(false) => remote.push(index),
                Err(_) => results.push(deferred("4.3.0 recipient directory unavailable")),
                Ok(true) => match sink.as_mut() {
                    None => results.push(deferred("4.3.0 local delivery unavailable")),
                    Some(sink) => results.push(match self.deliver_existing(sink, address, job) {
                        DeliveryResult::Delivered => RecipientResult {
                            index,
                            target: None,
                            outcome: RecipientOutcome::Delivered,
                            status: Some("2.0.0 delivered".to_owned()),
                        },
                        DeliveryResult::Failed(failure) => RecipientResult {
                            index,
                            target: None,
                            outcome: if failure.code / 100 == 4 {
                                RecipientOutcome::Deferred
                            } else {
                                RecipientOutcome::Failed
                            },
                            status: Some(sanitize_status(&failure.status, &failure.text)),
                        },
                    }),
                },
            }
        }
        (results, remote)
    }

    /// Deliver unless the mailbox was deleted after the job was accepted:
    /// bounce instead of recreating its Maildir for a later same-address account.
    /// Mail from outside had its forwards resolved at RCPT; mail from our own
    /// users arrives here with the address they wrote.
    fn deliver_existing(
        &self,
        sink: &mut crate::maildir_sink::MaildirSink,
        address: &str,
        job: &QueueJob,
    ) -> DeliveryResult {
        if !sink.is_alias(address) {
            match self.directory.route_queued(address) {
                // RCPT refuses a disabled mailbox, but not a list it is on. The
                // outside sender may be forged, so store that copy, not bounce
                // it; the mailbox's filter may forward, so skip it.
                Ok(crate::mx::Route::Rejected(failure))
                    if failure.status == "5.2.1" && !self.is_local(&job.sender) =>
                {
                    return sink.deliver_unfiltered(address, &job.payload);
                }
                Ok(crate::mx::Route::Rejected(failure)) => {
                    return DeliveryResult::Failed(failure);
                }
                Err(_) => {
                    return DeliveryResult::Failed(crate::lmtp::Failure::temporary(
                        "4.3.0",
                        "Recipient directory unavailable",
                    ));
                }
                // No mailbox of its own: a Maildir here would never be read.
                Ok(crate::mx::Route::Deliver(mut targets)) if !lists(&targets, address) => {
                    // An address this mail also goes to directly gets one copy.
                    targets.retain(|target| {
                        !(job.recipients.iter().any(|r| {
                            r.outcome != RecipientOutcome::Failed
                                && r.address.eq_ignore_ascii_case(target)
                        }) && self.is_final(target))
                    });
                    if targets.is_empty() {
                        return DeliveryResult::Delivered;
                    }
                    return sink.forward(address, targets, &job.payload);
                }
                Ok(_) => {}
            }
        }
        sink.deliver(address, &job.payload)
    }

    /// Whether mail for `address` stays there instead of being forwarded.
    fn is_final(&self, address: &str) -> bool {
        match self.directory.route_queued(address) {
            Ok(crate::mx::Route::Deliver(targets)) => lists(&targets, address),
            Ok(_) => true,
            Err(_) => false,
        }
    }

    fn is_local(&self, address: &str) -> bool {
        address
            .rsplit_once('@')
            .is_some_and(|(_, domain)| matches!(self.directory.is_local_domain(domain), Ok(true)))
    }
}

fn lists(addresses: &[String], address: &str) -> bool {
    addresses.iter().any(|a| a.eq_ignore_ascii_case(address))
}

#[derive(Clone)]
struct Outbound {
    resolver: Arc<dyn DnsResolver>,
    client: SmtpClient,
}

pub struct QueueService {
    spool: QueueSpool,
    outbound: Option<Outbound>,
    local: Option<LocalRoute>,
    wake: Arc<Notify>,
    stats: Option<crate::stats::StatsRecorder>,
    trace: Option<crate::message_trace::Tracer>,
    /// Instances sharing the spool deliver one at a time; `None` always runs.
    instance_lock: Option<crate::instance_lock::InstanceLock>,
    config: QueueServiceConfig,
}

fn sanitize_status(status: &str, text: &str) -> String {
    let raw = format!("{status} {text}");
    let clean: String = raw
        .bytes()
        .map(|b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                ' '
            }
        })
        .take(crate::queue_spool::MAX_STATUS_BYTES)
        .collect();
    clean.trim().to_owned()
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
            outbound: Some(Outbound { resolver, client }),
            local: None,
            wake: Arc::new(Notify::new()),
            stats: None,
            trace: None,
            instance_lock: None,
            config,
        })
    }

    /// Local delivery only: remote recipients stay deferred until outbound
    /// SMTP is configured (and expire through the normal queue policy).
    pub fn local_only(
        spool: QueueSpool,
        config: QueueServiceConfig,
        local: LocalRoute,
    ) -> Result<Self, ServiceConfigError> {
        config.validate()?;
        Ok(Self {
            spool,
            outbound: None,
            local: Some(local),
            wake: Arc::new(Notify::new()),
            stats: None,
            trace: None,
            instance_lock: None,
            config,
        })
    }

    /// Count delivered, deferred and bounced jobs per cycle.
    pub fn with_stats(mut self, stats: crate::stats::StatsRecorder) -> Self {
        self.stats = Some(stats);
        self
    }

    /// Record each delivery attempt's per-recipient result in the trace.
    pub fn with_trace(mut self, trace: Option<crate::message_trace::Tracer>) -> Self {
        self.trace = trace;
        self
    }

    /// [`Self::serve`] runs a cycle only while holding this lock.
    pub fn with_instance_lock(mut self, lock: crate::instance_lock::InstanceLock) -> Self {
        self.instance_lock = Some(lock);
        self
    }

    pub fn with_local(mut self, local: LocalRoute) -> Self {
        self.local = Some(local);
        self
    }

    /// DSNs for mail forwarded with our SRS sender go to the original sender.
    pub fn with_dsn_srs(mut self, srs: Option<crate::mx::SrsRewriter>) -> Self {
        self.config.dsn = self.config.dsn.take().map(|dsn| dsn.with_srs(srs));
        self
    }

    /// DSNs to senders outside our domains carry no original headers
    /// (backscatter). A lookup error counts as not hosted.
    pub fn with_dsn_local_domains(
        mut self,
        directory: Option<Arc<dyn RecipientDirectory>>,
    ) -> Self {
        let check = directory.map(|directory| -> crate::queue_dsn::LocalDomainCheck {
            Arc::new(move |domain| directory.is_local_domain(domain).unwrap_or(false))
        });
        self.config.dsn = self
            .config
            .dsn
            .take()
            .map(|dsn| dsn.with_local_domains(check));
        self
    }

    /// Notify to run a cycle now instead of waiting for the poll interval.
    pub fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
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
        let resolver = crate::dns::outbound_resolver(&lookup)
            .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_DNS_SERVER"))?
            .ok_or(ServiceConfigError::Missing("OUTBOUND_DNS_SERVER"))?;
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
        let mta_sts = match lookup("OUTBOUND_MTA_STS").as_deref() {
            None | Some("on") => tls != TlsPolicy::None,
            Some("off") => false,
            Some(_) => return Err(ServiceConfigError::Invalid("OUTBOUND_MTA_STS")),
        };
        let source = crate::outbound_smtp::SourceAddresses {
            v4: parse_optional(&lookup, "OUTBOUND_BIND_V4")?,
            v6: parse_optional(&lookup, "OUTBOUND_BIND_V6")?,
            ipv6: match lookup("OUTBOUND_IPV6").as_deref() {
                None | Some("on") => true,
                Some("off") => false,
                Some(_) => return Err(ServiceConfigError::Invalid("OUTBOUND_IPV6")),
            },
        };
        let queue_policy = configured_policy(&lookup)?;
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
            .map_err(|_| ServiceConfigError::Invalid("MAIL_HOSTNAME"))?
            .with_source(source);
        if pool {
            client = client
                .with_pool(PoolPolicy::default())
                .map_err(|_| ServiceConfigError::Invalid("OUTBOUND_POOL"))?;
        }
        let dsn = if dsn_enabled {
            // Empty counts as unset (compose passes `${OUTBOUND_POSTMASTER:-}`).
            let postmaster = lookup("OUTBOUND_POSTMASTER")
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| format!("postmaster@{ehlo_name}"));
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
            queue_policy,
            worker_limits: WorkerLimits {
                max_jobs_per_cycle: max_jobs,
            },
            outbound_limits: OutboundLimits {
                allow_private_targets: match lookup("OUTBOUND_ALLOW_PRIVATE_MX").as_deref() {
                    None | Some("" | "off") => false,
                    Some("on") => true,
                    Some(_) => {
                        return Err(ServiceConfigError::Invalid("OUTBOUND_ALLOW_PRIVATE_MX"));
                    }
                },
                ..OutboundLimits::default()
            },
            tls,
            dsn,
        };
        config.validate()?;
        let spool = QueueSpool::create(queue_root).map_err(|_| ServiceConfigError::Queue)?;
        if mta_sts {
            let source = crate::mta_sts::HttpsPolicySource::new(resolver.clone())
                .map_err(|_| ServiceConfigError::Client)?;
            // Beside `jobs/`, so the policies outlive a restart.
            let cache = crate::mta_sts::MtaSts::new(Arc::new(source))
                .with_cache_file(spool.root().join("mta-sts-cache"));
            client = client.with_mta_sts(Arc::new(cache));
        }
        Ok(Some(Self {
            spool,
            outbound: Some(Outbound { resolver, client }),
            local: None,
            wake: Arc::new(Notify::new()),
            stats: None,
            trace: None,
            instance_lock: None,
            config,
        }))
    }

    /// Relay routes for outbound delivery (no effect without outbound).
    pub fn with_smtp_routes(
        mut self,
        routes: Arc<std::sync::RwLock<crate::smtp_routes::SmtpRoutes>>,
    ) -> Self {
        if let Some(outbound) = &mut self.outbound {
            outbound.client.set_routes(routes);
        }
        self
    }

    pub fn config(&self) -> &QueueServiceConfig {
        &self.config
    }

    pub fn spool(&self) -> &QueueSpool {
        &self.spool
    }

    /// One worker cycle with an explicit timestamp (deterministic for tests).
    pub async fn run_once(&self, now: u64) -> Result<CycleSummary, WorkerError> {
        self.run_lane_once(now, Lane::All, &Slots::default()).await
    }

    async fn run_lane_once(
        &self,
        now: u64,
        lane: Lane,
        slots: &Slots,
    ) -> Result<CycleSummary, WorkerError> {
        let trace = self.trace.clone();
        let outbound = self.outbound.clone();
        let local = self.local.clone();
        let outbound_limits = self.config.outbound_limits;
        let tls = self.config.tls;
        run_lane(
            &self.spool,
            self.config.queue_policy,
            self.config.worker_limits,
            now,
            self.config.dsn.as_ref(),
            lane,
            slots,
            move |job| {
                let job = job.clone();
                let outbound = outbound.clone();
                let local = local.clone();
                let trace = trace.clone();
                async move {
                    let results =
                        deliver_split(job.clone(), local, outbound, outbound_limits, tls).await;
                    if let Some(trace) = &trace {
                        trace_results(trace, &job, &results);
                    }
                    Ok(results)
                }
            },
        )
        .await
    }

    /// Poll until `stop` fires. Cycle failures are logged and retried on the
    /// next interval; configuration errors were rejected at construction.
    ///
    /// First attempts and retries run in two loops side by side, so new mail,
    /// inbound included, never waits behind retries.
    pub async fn serve(mut self, stop: watch::Receiver<bool>) -> Result<(), &'static str> {
        let lock = tokio::sync::Mutex::new(self.instance_lock.take());
        // `wake` wakes one waiter: the fresh lane takes it and passes it on.
        let retry_wake = Notify::new();
        tokio::join!(
            self.serve_lane(
                Lane::Fresh,
                &lock,
                &self.wake,
                Some(&retry_wake),
                stop.clone()
            ),
            self.serve_lane(Lane::Retries, &lock, &retry_wake, None, stop),
        );
        Ok(())
    }

    async fn serve_lane(
        &self,
        lane: Lane,
        lock: &tokio::sync::Mutex<Option<crate::instance_lock::InstanceLock>>,
        wake: &Notify,
        pass_on: Option<&Notify>,
        mut stop: watch::Receiver<bool>,
    ) {
        use futures_util::{FutureExt as _, StreamExt as _};
        // A wake or poll asks for one more cycle beside those still running:
        // it takes the jobs that became due meanwhile, so they do not wait
        // for a delivery that stalls (up to 30 minutes) in an earlier cycle.
        // It starts once no cycle of this loop is listing the spool, so
        // wakes during a listing cost one more listing, not one each.
        let slots = Slots::default();
        let mut cycles = futures_util::stream::FuturesUnordered::new();
        let mut poll = tokio::time::interval(self.config.poll_interval);
        let mut rerun = false;
        while !*stop.borrow() {
            let mut start = false;
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                Some(cycle) = cycles.next(), if !cycles.is_empty() => self.account(cycle),
                _ = poll.tick() => rerun = true,
                () = wake.notified() => {
                    if let Some(pass_on) = pass_on {
                        pass_on.notify_one();
                    }
                    rerun = true;
                }
                () = slots.listing_idle(), if rerun => start = true,
            }
            if !start {
                continue;
            }
            rerun = false;
            // The lock is a database round trip: the deliveries in flight
            // keep moving meanwhile.
            let acquire = async {
                match lock.lock().await.as_mut() {
                    Some(lock) => lock.acquire().await,
                    None => true,
                }
            };
            tokio::pin!(acquire);
            let leader = loop {
                tokio::select! {
                    leader = &mut acquire => break leader,
                    Some(cycle) = cycles.next(), if !cycles.is_empty() => self.account(cycle),
                }
            };
            // Not the leader: another instance works the shared spool.
            if leader {
                // Boxed: keeps the huge cycle type out of this future.
                cycles.push(
                    self.run_lane_once(crate::util::unix_now(), lane, &slots)
                        .boxed(),
                );
            }
        }
        // As before, a stop lets the deliveries in flight finish.
        while let Some(cycle) = cycles.next().await {
            self.account(cycle);
        }
    }

    /// Count and log one finished cycle.
    fn account(&self, cycle: Result<CycleSummary, WorkerError>) {
        match cycle {
            Ok(summary) => {
                if let Some(stats) = &self.stats {
                    use crate::stats::Counter;
                    stats.add(Counter::Delivered, summary.delivered as u64);
                    stats.add(Counter::Deferred, summary.deferred as u64);
                    stats.add(Counter::Bounced, summary.failed as u64);
                }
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
    }
}

/// Deliver only the still-pending recipients (a retry never re-sends to one
/// already delivered): local domains to the Maildir, the rest over SMTP.
async fn deliver_split(
    job: QueueJob,
    local: Option<LocalRoute>,
    outbound: Option<Outbound>,
    limits: OutboundLimits,
    tls: TlsPolicy,
) -> Vec<RecipientResult> {
    let pending: Vec<usize> = job
        .recipients
        .iter()
        .enumerate()
        .filter(|(_, recipient)| recipient.outcome.is_open())
        .map(|(index, _)| index)
        .collect();
    let deferred = |index: usize, status: &str| RecipientResult {
        index,
        target: None,
        outcome: RecipientOutcome::Deferred,
        status: Some(status.to_owned()),
    };
    let job = Arc::new(job);
    let (mut results, remote) = match local {
        Some(route) => {
            let (blocking_job, indexes) = (job.clone(), pending.clone());
            match tokio::task::spawn_blocking(move || route.deliver(&blocking_job, &indexes)).await
            {
                Ok(split) => split,
                Err(_) => (
                    pending
                        .iter()
                        .map(|&index| deferred(index, "4.3.0 local delivery failed"))
                        .collect(),
                    Vec::new(),
                ),
            }
        }
        None => (Vec::new(), pending),
    };
    if remote.is_empty() {
        return results;
    }
    let Some(outbound) = outbound else {
        results.extend(
            remote
                .iter()
                .map(|&index| deferred(index, "4.4.1 outbound delivery is disabled")),
        );
        return results;
    };
    let mut subset = (*job).clone();
    subset.recipients = remote
        .iter()
        .map(|&index| job.recipients[index].clone())
        .collect();
    for result in deliver_via_smtp(
        &outbound.client,
        outbound.resolver.as_ref(),
        &subset,
        limits,
        tls,
    )
    .await
    {
        results.push(RecipientResult {
            index: remote[result.index],
            ..result
        });
    }
    results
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

fn parse_optional<F, T: std::str::FromStr>(
    lookup: &F,
    field: &'static str,
) -> Result<Option<T>, ServiceConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(field)
        .map(|value| {
            value
                .parse()
                .map_err(|_| ServiceConfigError::Invalid(field))
        })
        .transpose()
}

/// The queue policy the worker of this process runs with, for everything
/// that publishes to the spool: a job's expiry is set when it is published.
pub fn policy_from_env() -> Result<QueuePolicy, ServiceConfigError> {
    policy_from_lookup(|key| std::env::var(key).ok())
}

fn policy_from_lookup<F>(lookup: F) -> Result<QueuePolicy, ServiceConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    // Without the outbound queue the local-only worker runs the default.
    if lookup("OUTBOUND_QUEUE_ENABLED").as_deref() != Some("true") {
        return Ok(QueuePolicy::default());
    }
    configured_policy(&lookup)
}

/// `QUEUE_EXPIRY_SECS` and `QUEUE_MAX_RETRY_SECS`.
fn configured_policy<F>(lookup: &F) -> Result<QueuePolicy, ServiceConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    queue_policy(
        number(
            lookup,
            "QUEUE_EXPIRY_SECS",
            QueuePolicy::default().expiry_secs,
            3_600,
            crate::queue_spool::MAX_EXPIRY_SECS,
        )?,
        number(
            lookup,
            "QUEUE_MAX_RETRY_SECS",
            QueuePolicy::default().max_retry_secs,
            QueuePolicy::default().base_retry_secs,
            crate::queue_spool::MAX_RETRY_SECS,
        )?,
    )
    .ok_or(ServiceConfigError::Invalid("QUEUE_MAX_RETRY_SECS"))
}

/// Default policy with the given expiry and backoff cap, and enough attempts
/// that the expiry (not the attempt count) ends a deferred job; `None` when
/// that would need more than `MAX_ATTEMPTS`.
fn queue_policy(expiry_secs: u64, max_retry_secs: u64) -> Option<QueuePolicy> {
    let mut policy = QueuePolicy {
        expiry_secs,
        max_retry_secs,
        ..QueuePolicy::default()
    };
    let (mut attempts, mut spanned) = (0u32, 0u64);
    while spanned < expiry_secs {
        attempts += 1;
        spanned = spanned.saturating_add(policy.retry_delay(attempts));
    }
    policy.max_attempts = policy.max_attempts.max(attempts + 1);
    (policy.max_attempts <= crate::queue_spool::MAX_ATTEMPTS).then_some(policy)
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

/// One trace event per outcome group of a delivery attempt.
fn trace_results(
    trace: &crate::message_trace::Tracer,
    job: &QueueJob,
    results: &[RecipientResult],
) {
    for (outcome, event) in [
        (RecipientOutcome::Delivered, "delivered"),
        (RecipientOutcome::Deferred, "deferred"),
        (RecipientOutcome::Failed, "bounced"),
    ] {
        let group: Vec<&RecipientResult> =
            results.iter().filter(|r| r.outcome == outcome).collect();
        if group.is_empty() {
            continue;
        }
        let recipients: Vec<String> = group
            .iter()
            .filter_map(|r| {
                job.recipients
                    .get(r.index)
                    .map(|state| state.address.clone())
            })
            .collect();
        // shortcut: one event per outcome names the first answering host; a
        // group spread over several MX hosts shows only that one.
        let detail = group
            .iter()
            .find_map(|r| {
                r.status.as_ref().map(|status| match &r.target {
                    Some(host) => format!("{status} (via {host})"),
                    None => status.clone(),
                })
            })
            .unwrap_or_default();
        trace.record(crate::message_trace::Event::about(
            crate::message_trace::Direction::Delivery,
            event,
            Some(job.sender.as_str()),
            &recipients,
            &job.payload,
            &detail,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{MemoryResolver, Record, RecordType};
    use crate::queue_spool::{QueueJob, RecipientState};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn spawn_smtp(accepted: &[&str]) -> std::net::SocketAddr {
        spawn_smtp_on(
            std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            accepted,
        )
    }

    fn spawn_smtp_on(listener: std::net::TcpListener, accepted: &[&str]) -> std::net::SocketAddr {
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
    async fn a_stalled_first_attempt_does_not_delay_mail_published_afterwards() {
        // The outbound port is one for all hosts: a tarpit (accepts, never
        // greets) on 127.0.0.2 and a working server on 127.0.0.1 share it.
        // The port free on 127.0.0.2 may be taken on 127.0.0.1: try again.
        let (tarpit, good) = loop {
            let tarpit = TcpListener::bind("127.0.0.2:0").await.unwrap();
            let port = tarpit.local_addr().unwrap().port();
            if let Ok(good) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                break (tarpit, good);
            }
        };
        let port = tarpit.local_addr().unwrap().port();
        spawn_smtp_on(good, &["alice@example.test"]);
        let mut resolver = resolver();
        resolver
            .insert(
                "tarpit.test",
                RecordType::A,
                vec![Record::A("127.0.0.2".parse().unwrap())],
            )
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let job = |id: &str, to: &str| {
            QueueJob::new(
                id,
                "sender@example.org",
                vec![RecipientState::new(to).unwrap()],
                b"Subject: x\r\n\r\nbody\r\n".to_vec(),
                crate::util::unix_now(),
                QueuePolicy::default(),
            )
            .unwrap()
        };
        spool.publish(&job("stalled", "bob@tarpit.test")).unwrap();
        let limits = SmtpClientLimits {
            port,
            io_timeout: Duration::from_secs(20),
            ..SmtpClientLimits::default()
        };
        let client = SmtpClient::new("mail.example.test", None, limits).unwrap();
        let config = QueueServiceConfig {
            poll_interval: Duration::from_secs(60),
            ..config()
        };
        let service = QueueService::new(spool.clone(), Arc::new(resolver), client, config).unwrap();
        let wake = service.wake();
        let (_stop, stopped) = watch::channel(false);
        let serving = tokio::spawn(service.serve(stopped));
        // The first attempt is in flight once the tarpit has its connection.
        let _held = tarpit.accept().await.unwrap();
        spool.publish(&job("later", "alice@example.test")).unwrap();
        wake.notify_one();
        let delivered = async {
            while spool.contains("later") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), delivered)
            .await
            .expect("mail published during a stalled first attempt waits for it");
        assert_eq!(spool.load("stalled").unwrap().attempts, 0);
        serving.abort();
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

    struct LocalDomain;
    impl RecipientDirectory for LocalDomain {
        fn route(&self, address: &str) -> Result<crate::mx::Route, crate::mx::LookupError> {
            Ok(match address {
                "gone@local.test" => crate::mx::Route::Rejected(crate::lmtp::Failure::permanent(
                    "5.1.1",
                    "No such user here",
                )),
                _ => crate::mx::Route::Deliver(vec![address.to_owned()]),
            })
        }
        fn is_local_domain(&self, domain: &str) -> Result<bool, crate::mx::LookupError> {
            Ok(domain == "local.test")
        }
    }

    fn delivered_files(root: &Path) -> usize {
        let mut count = 0;
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.parent().is_some_and(|p| p.ends_with("new")) {
                    count += 1;
                }
            }
        }
        count
    }

    #[tokio::test]
    async fn local_route_delivers_to_maildir_and_never_resends_delivered_recipients() {
        let root = tempfile::tempdir().unwrap();
        let mail = root.path().join("mail");
        std::fs::create_dir(&mail).unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let mut job = QueueJob::new(
            "job-local",
            "sender@example.org",
            vec![
                RecipientState::new("bob@local.test").unwrap(),
                RecipientState::new("alice@example.test").unwrap(),
                RecipientState::new("done@example.test").unwrap(),
            ],
            b"Subject: x

body
"
            .to_vec(),
            0,
            QueuePolicy::default(),
        )
        .unwrap();
        // Delivered in an earlier attempt; the fake server would now reject it.
        job.record_outcome(2, RecipientOutcome::Delivered, None)
            .unwrap();
        spool.publish(&job).unwrap();
        let server = spawn_smtp(&["alice@example.test"]);
        let local = LocalRoute {
            directory: Arc::new(LocalDomain),
            delivery: Arc::new(LocalDelivery::open(mail.clone(), None, None, None, None).unwrap()),
        };
        let service =
            QueueService::new(spool, Arc::new(resolver()), client(server.port()), config())
                .unwrap()
                .with_local(local.clone());
        let summary = service.run_once(0).await.unwrap();
        assert_eq!((summary.attempted, summary.delivered), (1, 1));
        assert!(service.spool().load("job-local").is_err());
        assert_eq!(delivered_files(&mail), 1);

        // Without outbound SMTP, remote recipients wait instead of failing.
        let spool = QueueSpool::create(root.path().join("queue2")).unwrap();
        let mut remote = job.clone();
        remote.id = "job-remote".into();
        remote.recipients.truncate(2);
        remote.recipients[0].outcome = RecipientOutcome::Pending;
        spool.publish(&remote).unwrap();
        let service = QueueService::local_only(spool, config(), local.clone()).unwrap();
        let summary = service.run_once(0).await.unwrap();
        assert_eq!((summary.delivered, summary.deferred), (0, 1));
        let saved = service.spool().load("job-remote").unwrap();
        assert_eq!(saved.recipients[0].outcome, RecipientOutcome::Delivered);
        assert_eq!(saved.recipients[1].outcome, RecipientOutcome::Deferred);
        assert_eq!(delivered_files(&mail), 2);

        // A mailbox deleted after acceptance bounces; its Maildir is not recreated.
        let spool = QueueSpool::create(root.path().join("queue3")).unwrap();
        let mut gone = job.clone();
        gone.id = "job-gone".into();
        gone.recipients = vec![RecipientState::new("gone@local.test").unwrap()];
        spool.publish(&gone).unwrap();
        let service = QueueService::local_only(spool, config(), local).unwrap();
        let summary = service.run_once(0).await.unwrap();
        assert_eq!(summary.failed, 1);
        assert!(!mail.join("local.test").join("gone").exists());
        assert_eq!(delivered_files(&mail), 2);
    }

    #[tokio::test]
    async fn own_mail_to_a_forward_only_address_reaches_its_target() {
        struct Forwards;
        impl RecipientDirectory for Forwards {
            fn route(&self, address: &str) -> Result<crate::mx::Route, crate::mx::LookupError> {
                let refused = |status: &str| {
                    let failure = crate::lmtp::Failure::permanent(status, "refused");
                    Ok(crate::mx::Route::Rejected(failure))
                };
                let targets = match address {
                    "team@local.test" | "ann+tag@local.test" => vec!["ann@local.test"],
                    "both@local.test" => vec!["both@local.test", "them@example.org"],
                    "partner@local.test" => vec!["them@example.org"],
                    "ping@local.test" => vec!["pong@local.test"],
                    "pong@local.test" => vec!["ping@local.test"],
                    "off@local.test" => return refused("5.2.1"),
                    "staff@local.test" | "them@example.org" => return refused("5.7.1"),
                    own => vec![own],
                };
                Ok(crate::mx::Route::Deliver(
                    targets.into_iter().map(str::to_owned).collect(),
                ))
            }
            fn route_queued(
                &self,
                address: &str,
            ) -> Result<crate::mx::Route, crate::mx::LookupError> {
                self.route(match address {
                    "staff@local.test" => "team@local.test",
                    other => other,
                })
            }
            fn is_local_domain(&self, domain: &str) -> Result<bool, crate::mx::LookupError> {
                Ok(domain == "local.test")
            }
        }
        let srs = crate::mx::SrsRewriter::new(
            crate::srs::Srs::new("secret-one-for-tests").unwrap(),
            "srs.test",
        );
        const OWN: &str = "app@local.test";
        const OUTSIDE: &str = "sender@example.net";
        type Case = (
            &'static str,
            &'static [&'static str],
            Option<&'static str>,
            usize,
            usize,
        );
        // Sender; written to; the only mailbox with a copy; bounces; mail that
        // waits, as an outside target does: this service has no outbound SMTP.
        let cases: [Case; 12] = [
            (OWN, &["team"], Some("ann"), 0, 0),
            (OWN, &["ann+tag"], Some("ann"), 0, 0),
            // For internal mail only.
            (OWN, &["staff"], Some("ann"), 0, 0),
            (OWN, &["partner"], None, 0, 1),
            // Also written to directly: one copy.
            (OWN, &["team", "ann"], Some("ann"), 0, 0),
            (OWN, &["partner", "them@example.org"], None, 0, 1),
            // The direct copy failed in an earlier attempt: only that one bounces.
            (OWN, &["team", "!ann"], Some("ann"), 1, 0),
            // The copy for its other target has its own job.
            (OUTSIDE, &["both"], Some("both"), 0, 0),
            // Disabled, with a filter that forwards.
            (OWN, &["off"], None, 1, 0),
            (OUTSIDE, &["off"], Some("off"), 0, 0),
            // These two forward to each other.
            (OWN, &["ping"], None, 1, 0),
            (OWN, &["ping", "pong"], None, 2, 0),
        ];
        for (sender, to, inbox, bounces, waiting) in cases {
            let root = tempfile::tempdir().unwrap();
            let mail = root.path().join("mail");
            std::fs::create_dir(&mail).unwrap();
            let sieve = root.path().join("sieve");
            std::fs::create_dir(&sieve).unwrap();
            std::fs::write(
                sieve.join("off@local.test.sieve"),
                "redirect \"them@example.org\";",
            )
            .unwrap();
            let spool = QueueSpool::create(root.path().join("queue")).unwrap();
            let forwarder =
                crate::alias_forward::QueueForwarder::new(spool.clone(), QueuePolicy::default())
                    .unwrap();
            let local = LocalRoute {
                directory: Arc::new(Forwards),
                delivery: Arc::new(
                    LocalDelivery::open(
                        mail.clone(),
                        None,
                        Some(Arc::new(forwarder)),
                        Some(sieve),
                        None,
                    )
                    .unwrap()
                    .with_srs(Some(srs.clone())),
                ),
            };
            let now = crate::util::unix_now();
            let mut job = QueueJob::new(
                "own",
                sender,
                to.iter()
                    .map(|name| match name.trim_start_matches('!') {
                        address if address.contains('@') => address.to_owned(),
                        name => format!("{name}@local.test"),
                    })
                    .map(|address| RecipientState::new(address).unwrap())
                    .collect(),
                // Ann's mailbox was passed before: a forward still reaches it.
                b"Delivered-To: ann@local.test\r\nSubject: x\r\n\r\nbody\r\n".to_vec(),
                now,
                QueuePolicy::default(),
            )
            .unwrap();
            for (recipient, name) in job.recipients.iter_mut().zip(to) {
                if name.starts_with('!') {
                    recipient.outcome = RecipientOutcome::Failed;
                }
            }
            spool.publish(&job).unwrap();
            let service = QueueService::local_only(spool, config(), local).unwrap();
            let mut failed = 0;
            for round in 0..4 {
                failed += service.run_once(now + round * 60).await.unwrap().failed;
                // Only an outside target gets the SRS sender.
                for (_, job) in service.spool().list(10).unwrap().jobs {
                    let outside = job.recipients[0].address == "them@example.org";
                    assert_eq!(job.sender.starts_with("SRS0="), outside, "{to:?}");
                }
            }
            assert_eq!(failed, bounces, "{to:?}");
            // Without a DSN policy a failed job stays in the spool too.
            let left = service.spool().list(10).unwrap().jobs.len();
            assert_eq!(left, bounces + waiting, "{to:?}");
            // No other mailbox was created: nobody would read it.
            let found: Vec<_> = std::fs::read_dir(mail.join("local.test"))
                .into_iter()
                .flatten()
                .map(|entry| entry.unwrap())
                .map(|entry| (entry.file_name(), delivered_files(&entry.path())))
                .collect();
            let expected: Vec<(std::ffi::OsString, usize)> =
                inbox.into_iter().map(|name| (name.into(), 1)).collect();
            assert_eq!(found, expected, "{to:?}");
        }
    }

    #[tokio::test]
    async fn a_released_scheduled_send_books_the_resource_as_its_owner() {
        struct Rooms;
        impl RecipientDirectory for Rooms {
            fn route(&self, address: &str) -> Result<crate::mx::Route, crate::mx::LookupError> {
                Ok(crate::mx::Route::Deliver(vec![
                    address.replace("boss@", "ann@"),
                ]))
            }
            fn may_send_as(&self, sender: &str, _: &str) -> Result<bool, crate::mx::LookupError> {
                Ok(sender == "boss@local.test")
            }
            fn is_local_domain(&self, domain: &str) -> Result<bool, crate::mx::LookupError> {
                Ok(domain == "local.test")
            }
            fn is_resource(&self, address: &str) -> Result<bool, crate::mx::LookupError> {
                Ok(address == "room@local.test")
            }
        }
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:q1\r\n\
DTSTAMP:20261020T000000Z\r\nDTSTART:20991102T090000Z\r\nDTEND:20991102T100000Z\r\n\
ORGANIZER:mailto:ann@local.test\r\nATTENDEE:mailto:room@local.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let to = ["room@local.test".to_owned()];
        for (id, owner, organizer, books) in [
            ("plain", None, "ann@local.test", false),
            ("held", Some("ann@local.test"), "ann@local.test", true),
            // The organiser is a forward-only address of the owner.
            ("alias", Some("ann@local.test"), "boss@local.test", true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let (mail, dav) = (root.path().join("mail"), root.path().join("dav"));
            std::fs::create_dir(&mail).unwrap();
            let spool = QueueSpool::create(root.path().join("queue")).unwrap();
            let forwarder =
                crate::alias_forward::QueueForwarder::new(spool.clone(), QueuePolicy::default())
                    .unwrap();
            let local = LocalRoute {
                directory: Arc::new(Rooms),
                delivery: Arc::new(
                    LocalDelivery::open(mail.clone(), None, Some(Arc::new(forwarder)), None, None)
                        .unwrap()
                        .with_dav_root(dav.clone()),
                ),
            };
            let ics = ics.replace("ann@local.test", organizer);
            let mut job = QueueJob::new(
                id,
                "ann@local.test",
                vec![RecipientState::new("room@local.test").unwrap()],
                crate::itip::compose(organizer, &to, crate::itip::Method::Request, &ics, 0),
                0,
                QueuePolicy::default(),
            )
            .unwrap();
            job.owner = owner.map(str::to_owned);
            spool.publish(&job).unwrap();
            let service = QueueService::local_only(spool, config(), local).unwrap();
            assert_eq!(service.run_once(0).await.unwrap().delivered, 1);
            // A job without owner was submitted directly: it booked there.
            let calendar = dav.join("room@local.test/calendars/default");
            let booked = crate::pim::files(&calendar, ".ics").unwrap_or_default();
            assert_eq!(booked.len(), usize::from(books), "{id}");
            // The queued REPLY reaches the organiser's inbox, forwarded for the alias.
            for round in 1..=2 {
                let later = crate::util::unix_now() + round * 60;
                service.run_once(later).await.unwrap();
            }
            assert_eq!(
                delivered_files(&mail),
                1 + usize::from(books),
                "the room has the invitation: {id}"
            );
            assert_eq!(mail.join("local.test/ann").exists(), books, "{id}");
        }
    }

    #[tokio::test]
    async fn ipv6_dns_servers_are_accepted_bare_and_with_a_port() {
        for server in [
            "2001:db8::53",
            "[2001:db8::53]:5353",
            "10.0.0.53, 2001:db8::53",
        ] {
            let root = tempfile::tempdir().unwrap();
            let values = BTreeMap::from([
                ("OUTBOUND_QUEUE_ENABLED", "true"),
                ("OUTBOUND_DNS_SERVER", server),
                ("OUTBOUND_POOL", "off"),
            ]);
            let service = QueueService::from_lookup(root.path(), "mail.example.test", |key| {
                values.get(key).map(|value| (*value).to_owned())
            });
            assert!(matches!(service, Ok(Some(_))), "{server}");
        }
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
        assert_eq!(service.config().queue_policy, QueuePolicy::default());

        let mut tuned = values.clone();
        tuned.extend([
            ("QUEUE_EXPIRY_SECS", "864000"),
            ("QUEUE_MAX_RETRY_SECS", "28800"),
            ("OUTBOUND_BIND_V4", "192.0.2.10"),
            ("OUTBOUND_BIND_V6", "2001:db8::10"),
            ("OUTBOUND_IPV6", "off"),
            ("OUTBOUND_ALLOW_PRIVATE_MX", "on"),
        ]);
        assert!(!service.config().outbound_limits.allow_private_targets);
        let service = QueueService::from_lookup(root.path(), "mail.example.test", |key| {
            tuned.get(key).map(|value| (*value).to_owned())
        })
        .unwrap()
        .unwrap();
        assert!(service.config().outbound_limits.allow_private_targets);
        let policy = service.config().queue_policy;
        // Publishers outside the service get the same policy.
        let lookup = |key: &str| tuned.get(key).map(|value| (*value).to_owned());
        assert_eq!(policy_from_lookup(lookup), Ok(policy));
        assert_eq!(
            policy_from_lookup(|key| lookup(key).filter(|_| key != "OUTBOUND_QUEUE_ENABLED")),
            Ok(QueuePolicy::default())
        );
        assert_eq!(
            (policy.expiry_secs, policy.max_retry_secs),
            (864_000, 28_800)
        );
        // Attempts never end a job before its expiry.
        let spanned: u64 = (1..policy.max_attempts)
            .map(|n| policy.retry_delay(n))
            .sum();
        assert!(spanned >= policy.expiry_secs, "{policy:?}");

        for (field, value) in [
            ("OUTBOUND_QUEUE_ENABLED", "yes"),
            ("OUTBOUND_DNS_SERVER", "not-an-ip"),
            ("OUTBOUND_TLS", "sometimes"),
            ("OUTBOUND_MAX_JOBS", "0"),
            ("OUTBOUND_POOL", "maybe"),
            ("OUTBOUND_DSN", "perhaps"),
            ("OUTBOUND_BIND_V4", "2001:db8::1"),
            ("OUTBOUND_BIND_V6", "192.0.2.1"),
            ("OUTBOUND_IPV6", "no"),
            ("OUTBOUND_ALLOW_PRIVATE_MX", "yes"),
            ("QUEUE_EXPIRY_SECS", "60"),
            ("QUEUE_MAX_RETRY_SECS", "100"),
            // A 300 s backoff cap cannot span the 5-day expiry in 100 attempts.
            ("QUEUE_MAX_RETRY_SECS", "300"),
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
