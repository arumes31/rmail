//! Bounded durable-queue retry worker cycle.
//!
//! One cycle lists the spool, runs every due job through an injected async
//! delivery callback, records per-recipient outcomes, reschedules temporary
//! failures and persists each job atomically. It owns no SMTP client and no
//! outbound MX logic; the caller supplies delivery.
//!
//! Delivery is at-least-once: the callback runs before the updated job is
//! saved, so a crash in between can redeliver. Duplicate suppression belongs to
//! the downstream delivery layer.

use futures_util::StreamExt as _;
use std::future::Future;

use crate::queue_dsn::{DsnError, DsnPolicy, DsnSummary, enqueue_delay_dsns, enqueue_dsns};
use crate::queue_spool::{
    QueueError, QueueJob, QueuePolicy, QueueSpool, QueueState, RecipientOutcome, RecipientState,
};

pub const MAX_JOBS_PER_CYCLE: usize = 10_000;
/// Hop limit (Postfix `hopcount_limit` default): a message carrying more
/// `Received:` fields is looping and bounces with 5.4.6.
pub const MAX_RECEIVED_HOPS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerLimits {
    pub max_jobs_per_cycle: usize,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            max_jobs_per_cycle: 32,
        }
    }
}

impl WorkerLimits {
    pub fn validate(self) -> Result<(), QueueError> {
        if !(1..=MAX_JOBS_PER_CYCLE).contains(&self.max_jobs_per_cycle) {
            return Err(QueueError::InvalidJob);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientResult {
    pub index: usize,
    /// The MX or relay host that answered, for the message trace.
    pub target: Option<String>,
    pub outcome: RecipientOutcome,
    pub status: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CycleSummary {
    pub listed: usize,
    /// Jobs that were due and handed to the delivery callback.
    pub attempted: usize,
    pub delivered: usize,
    pub deferred: usize,
    pub failed: usize,
    /// Jobs whose next attempt is still in the future or that are terminal.
    pub skipped: usize,
    /// More jobs existed than the per-cycle bound.
    pub truncated: bool,
    pub dsns_enqueued: usize,
    pub dsn_duplicates: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerError {
    Queue(QueueError),
    Dsn(DsnError),
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Queue(error) => write!(formatter, "queue worker: {error}"),
            Self::Dsn(error) => write!(formatter, "queue worker: {error}"),
        }
    }
}

impl std::error::Error for WorkerError {}

impl From<QueueError> for WorkerError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

impl From<DsnError> for WorkerError {
    fn from(error: DsnError) -> Self {
        Self::Dsn(error)
    }
}

/// Which jobs a cycle works. The two halves are disjoint whatever the time,
/// so one loop per lane never claims the other's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    All,
    /// Jobs never attempted: new mail must not wait behind slow retries.
    Fresh,
    /// Every other job.
    Retries,
}

impl Lane {
    fn takes(self, job: &QueueJob) -> bool {
        let fresh = job.attempts == 0
            && job
                .recipients
                .iter()
                .all(|recipient| recipient.outcome == RecipientOutcome::Pending);
        match self {
            Self::All => true,
            Self::Fresh => fresh,
            Self::Retries => !fresh,
        }
    }
}

/// What the overlapping cycles of one loop share: the ids being worked, so
/// no job is delivered by two of them, the delivery slots, and the turn to
/// list the spool (one listing at a time).
pub struct Slots {
    claimed: Claimed,
    deliveries: std::sync::Arc<tokio::sync::Semaphore>,
    listing: std::sync::Arc<tokio::sync::Mutex<()>>,
}

type Claimed = std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>;

impl Default for Slots {
    fn default() -> Self {
        Self {
            claimed: Default::default(),
            deliveries: std::sync::Arc::new(tokio::sync::Semaphore::new(DELIVERY_CONCURRENCY)),
            listing: Default::default(),
        }
    }
}

impl Slots {
    /// Resolves once no cycle is listing the spool.
    pub async fn listing_idle(&self) {
        drop(self.listing.lock().await);
    }

    fn claimed(&self) -> std::collections::HashSet<String> {
        self.claimed
            .lock()
            .map(|claimed| claimed.clone())
            .unwrap_or_default()
    }

    fn claim(&self, id: String) -> Option<Claim> {
        let fresh = self.claimed.lock().ok()?.insert(id.clone());
        fresh.then(|| Claim {
            claimed: self.claimed.clone(),
            id,
        })
    }
}

/// One claimed job id, free again when dropped. Owned (no borrow of the
/// [`Slots`]), so the cycle's future stays `Send` for any lifetime.
struct Claim {
    claimed: Claimed,
    id: String,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Ok(mut claimed) = self.claimed.lock() {
            claimed.remove(&self.id);
        }
    }
}

/// Run one due-job cycle. The callback returns one [`RecipientResult`] per
/// recipient it resolved; an `Err` is treated as a temporary failure and the
/// job is rescheduled. With `dsn`, terminal failures also enqueue one DSN per
/// undelivered recipient (idempotent through the spool).
pub async fn run_cycle<F, Fut>(
    spool: &QueueSpool,
    policy: QueuePolicy,
    limits: WorkerLimits,
    now: u64,
    dsn: Option<&DsnPolicy>,
    deliver: F,
) -> Result<CycleSummary, WorkerError>
where
    F: FnMut(&QueueJob) -> Fut,
    Fut: Future<Output = Result<Vec<RecipientResult>, ()>>,
{
    let slots = Slots::default();
    run_lane(spool, policy, limits, now, dsn, Lane::All, &slots, deliver).await
}

/// [`run_cycle`] for the jobs of one [`Lane`]. Cycles that share `slots` may
/// overlap: a later one takes the jobs that became due meanwhile, so they do
/// not wait until the slowest delivery of an earlier cycle has ended.
#[allow(clippy::too_many_arguments)]
pub async fn run_lane<F, Fut>(
    spool: &QueueSpool,
    policy: QueuePolicy,
    limits: WorkerLimits,
    now: u64,
    dsn: Option<&DsnPolicy>,
    lane: Lane,
    slots: &Slots,
    mut deliver: F,
) -> Result<CycleSummary, WorkerError>
where
    F: FnMut(&QueueJob) -> Fut,
    Fut: Future<Output = Result<Vec<RecipientResult>, ()>>,
{
    policy.validate()?;
    limits.validate()?;
    let started = std::time::Instant::now();
    // Without DSNs, failed jobs stay in the spool for the admin view until
    // FAILED_RETENTION_SECS after expiry; keep them out of the bounded window
    // (except when due for removal) so they cannot starve pending jobs.
    // Deferred jobs that are not due yet stay out of the window too, or a few
    // dozen deferrals to one dead domain would starve every newer job.
    // Listing reads the spool directory and job files; keep it off the
    // async workers. Only heads are listed: a full job is loaded just before
    // it is used, so a cycle holds a few payloads, not every due one.
    let listing_turn = slots.listing.clone().lock_owned().await;
    let listing = {
        let spool = spool.clone();
        let with_dsn = dsn.is_some();
        // Taken before the spool is read: a job in flight in an overlapping
        // cycle is left to it, and does not fill the bounded window either.
        let claimed = slots.claimed();
        tokio::task::spawn_blocking(move || {
            spool.list_heads(limits.max_jobs_per_cycle, |job| {
                if !lane.takes(job) || claimed.contains(&job.id) {
                    return false;
                }
                match job.state(now, policy) {
                    QueueState::Pending | QueueState::Deferred => is_due(job, now, policy),
                    QueueState::Delivered => true,
                    QueueState::Failed => with_dsn || failed_retention_over(job, now),
                }
            })
        })
        .await
        .map_err(|_| QueueError::Io)??
    };
    let mut summary = CycleSummary {
        listed: listing.jobs.len(),
        truncated: listing.truncated,
        ..CycleSummary::default()
    };
    let mut due = Vec::new();
    for (_, head) in listing.jobs {
        let state = head.state(now, policy);
        if !is_due(&head, now, policy) {
            summary.skipped += 1;
            if state == QueueState::Delivered {
                // Leftover from a crash between save and remove.
                remove_job_async(spool, &head.id).await;
            } else if state == QueueState::Failed
                && let Some(dsn) = dsn
            {
                // One job whose DSN cannot be built must not stop the cycle
                // for every other job; it stays and is retried next cycle.
                let Some(job) = load_job(spool.clone(), head.id).await else {
                    continue;
                };
                match publish_dsns(spool, &job, now, policy, dsn, false).await {
                    Ok(generated) => {
                        summary.dsns_enqueued += generated.enqueued;
                        summary.dsn_duplicates += generated.duplicates;
                        remove_job_async(spool, &job.id).await;
                    }
                    Err(error) => eprintln!("rmail: DSN for job {} failed: {error}", job.id),
                }
            } else if state == QueueState::Failed && failed_retention_over(&head, now) {
                remove_job_async(spool, &head.id).await;
            }
            continue;
        }
        match slots.claim(head.id) {
            Some(claim) => due.push(claim),
            // An overlapping cycle is on it.
            None => summary.skipped += 1,
        }
    }
    drop(listing_turn);
    // A few deliveries at once, each result saved as soon as it is in: a slow
    // or blackholed domain holds one slot, not the rest of the cycle. When
    // every slot is held by a stalled delivery the loop is full; that is
    // accepted.
    let finished = futures_util::stream::iter(due)
        .then(|claim| {
            let (spool, deliveries) = (spool.clone(), slots.deliveries.clone());
            async move {
                // The slot first: a job waiting for one holds no payload.
                let permit = deliveries.acquire_owned().await.ok()?;
                let job = load_job(spool, claim.id.clone()).await?;
                // The head listed may be older than the job (saved by another
                // cycle or changed by an admin while it waited for the slot).
                let now = now.saturating_add(started.elapsed().as_secs());
                (lane.takes(&job) && is_due(&job, now, policy)).then_some((job, (claim, permit)))
            }
        })
        .filter_map(std::future::ready)
        .map(|(job, slot)| {
            let attempt = (received_hops(&job.payload) <= MAX_RECEIVED_HOPS).then(|| deliver(&job));
            async move {
                let result = match attempt {
                    Some(attempt) => attempt.await,
                    None => Ok(loop_results(&job)),
                };
                (job, result, slot)
            }
        })
        .buffer_unordered(DELIVERY_CONCURRENCY);
    let mut finished = std::pin::pin!(finished);
    // Spool write failures (disk full, ...) are per job: logged, and the job is
    // retried next cycle, without cancelling the deliveries still in flight.
    // `_slot` frees the job id and the delivery slot once the result is saved.
    while let Some((mut job, result, _slot)) = finished.next().await {
        // The time this attempt ended, not when the cycle began: after a slow
        // delivery the retry delay would otherwise already be over.
        let now = now.saturating_add(started.elapsed().as_secs());
        summary.attempted += 1;
        match result {
            Ok(results) => {
                apply_results(&mut job, &results)?;
                if job.all_delivered() {
                    // Terminal jobs leave the spool: the listing is bounded, so
                    // retained jobs would eventually starve new ones. Nothing
                    // is left to record, so no rewrite that could fail first.
                    let removed = {
                        let spool = spool.clone();
                        let id = job.id.clone();
                        tokio::task::spawn_blocking(move || {
                            spool.remove(&id).is_ok() || !spool.contains(&id)
                        })
                        .await
                        .unwrap_or(false)
                    };
                    if !removed {
                        // Record the outcomes instead: the next cycle then
                        // removes it as delivered rather than sending it again.
                        if let Err(error) = save_unless_deleted_async(spool, &job).await {
                            eprintln!("rmail: delivered queue job {} kept: {error}", job.id);
                        }
                    }
                    summary.delivered += 1;
                    continue;
                }
            }
            Err(()) => {
                // Temporary failure: keep recorded outcomes and reschedule.
            }
        }
        let scheduled = job.schedule_next(now, policy)?;
        // One "delayed" warning per job once it has waited DELAY_DSN_SECS;
        // the flag is saved with the job, so a delivered warning is not resent.
        if scheduled
            && !job.delay_warned
            && now >= job.created_at.saturating_add(DELAY_DSN_SECS)
            && let Some(dsn) = dsn
        {
            match publish_dsns(spool, &job, now, policy, dsn, true).await {
                Ok(generated) => {
                    job.delay_warned = true;
                    summary.dsns_enqueued += generated.enqueued;
                    summary.dsn_duplicates += generated.duplicates;
                }
                Err(error) => eprintln!("rmail: delay DSN for job {} failed: {error}", job.id),
            }
        }
        match save_unless_deleted_async(spool, &job).await {
            Ok(true) => {}
            Ok(false) => {
                summary.skipped += 1;
                continue;
            }
            Err(error) => {
                eprintln!("rmail: queue job {} not saved: {error}", job.id);
                summary.skipped += 1;
                continue;
            }
        }
        if job.all_delivered() {
            remove_job_async(spool, &job.id).await;
            summary.delivered += 1;
        } else if scheduled {
            summary.deferred += 1;
            // A recipient that failed for good bounces now, not when the
            // slowest one ends (up to the queue expiry). Its failure is on
            // disk first, so a lost save cannot retry what was bounced;
            // reported, it leaves the job. At-least-once: a crash or failed
            // save after the publish can bounce it a second time.
            let failed = |recipient: &RecipientState| recipient.outcome == RecipientOutcome::Failed;
            if job.recipients.iter().any(failed)
                && let Some(dsn) = dsn
            {
                match publish_dsns(spool, &job, now, policy, dsn, false).await {
                    Ok(generated) => {
                        summary.dsns_enqueued += generated.enqueued;
                        summary.dsn_duplicates += generated.duplicates;
                        job.recipients.retain(|recipient| !failed(recipient));
                        if let Err(error) = save_unless_deleted_async(spool, &job).await {
                            eprintln!("rmail: queue job {} not saved: {error}", job.id);
                        }
                    }
                    Err(error) => eprintln!("rmail: DSN for job {} failed: {error}", job.id),
                }
            }
        } else {
            summary.failed += 1;
            if let Some(dsn) = dsn {
                match publish_dsns(spool, &job, now, policy, dsn, false).await {
                    Ok(generated) => {
                        summary.dsns_enqueued += generated.enqueued;
                        summary.dsn_duplicates += generated.duplicates;
                        remove_job_async(spool, &job.id).await;
                    }
                    Err(error) => eprintln!("rmail: DSN for job {} failed: {error}", job.id),
                }
            }
        }
    }
    Ok(summary)
}

/// A job to deliver now: still open, its next attempt reached, not held.
fn is_due(job: &QueueJob, now: u64, policy: QueuePolicy) -> bool {
    matches!(
        job.state(now, policy),
        QueueState::Pending | QueueState::Deferred
    ) && job.next_attempt_at <= now
        && !job.held(now)
}

/// Deliveries run concurrently within one cycle.
const DELIVERY_CONCURRENCY: usize = 4;

/// A job still deferred this long after it was queued gets one "delayed" DSN.
pub const DELAY_DSN_SECS: u64 = 4 * 60 * 60;

/// Build and publish DSNs off the async workers: the policy's hosted-domain
/// check may be a blocking directory lookup.
async fn publish_dsns(
    spool: &QueueSpool,
    job: &QueueJob,
    now: u64,
    policy: QueuePolicy,
    dsn: &DsnPolicy,
    delayed: bool,
) -> Result<DsnSummary, DsnError> {
    let (spool, job, dsn) = (spool.clone(), job.clone(), dsn.clone());
    tokio::task::spawn_blocking(move || {
        if delayed {
            enqueue_delay_dsns(&spool, &job, now, policy, &dsn)
        } else {
            enqueue_dsns(&spool, &job, now, policy, &dsn)
        }
    })
    .await
    .unwrap_or(Err(DsnError::Queue(QueueError::Io)))
}

/// Save a job unless an admin deleted it while it was being delivered: that
/// save is refused on purpose and must not abort the rest of the cycle.
async fn save_unless_deleted_async(spool: &QueueSpool, job: &QueueJob) -> Result<bool, QueueError> {
    let spool = spool.clone();
    let job = job.clone();
    tokio::task::spawn_blocking(move || match spool.save(&job) {
        Ok(()) => Ok(true),
        Err(_) if !spool.contains(&job.id) => Ok(false),
        Err(error) => Err(error),
    })
    .await
    .unwrap_or(Err(QueueError::Io))
}

/// The full job `id`, read off the async workers. `None` (logged unless an
/// admin deleted it meanwhile) skips it this cycle.
async fn load_job(spool: QueueSpool, id: String) -> Option<QueueJob> {
    let reader = spool.clone();
    let lookup = id.clone();
    match tokio::task::spawn_blocking(move || reader.load(&lookup)).await {
        Ok(Ok(job)) => Some(job),
        _ => {
            if spool.contains(&id) {
                eprintln!("rmail: queue job {id} could not be read");
            }
            None
        }
    }
}

/// Remove a finished job. Already gone (an admin delete) is fine; any other
/// failure is logged and retried next cycle without stopping this one.
async fn remove_job_async(spool: &QueueSpool, id: &str) {
    let spool = spool.clone();
    let id = id.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        if spool.remove(&id).is_err() && spool.contains(&id) {
            eprintln!("rmail: queue job {id} could not be removed");
        }
    })
    .await;
}

/// How long a failed job stays visible (without DSNs) after its expiry.
pub const FAILED_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;

fn failed_retention_over(job: &QueueJob, now: u64) -> bool {
    now >= job.expires_at.saturating_add(FAILED_RETENTION_SECS)
}

/// Count top-level `Received:` header fields (folded continuations and the
/// body, including embedded messages, are not counted).
pub fn received_hops(message: &[u8]) -> usize {
    message
        .split(|&byte| byte == b'\n')
        .take_while(|line| !line.is_empty() && *line != b"\r")
        .filter(|line| {
            line.get(..9)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"received:"))
                || line
                    .get(..13)
                    .is_some_and(|name| name.eq_ignore_ascii_case(b"delivered-to:"))
        })
        .count()
}

/// Permanently fail every still-open recipient of a looping message.
fn loop_results(job: &QueueJob) -> Vec<RecipientResult> {
    job.recipients
        .iter()
        .enumerate()
        .filter(|(_, recipient)| recipient.outcome.is_open())
        .map(|(index, _)| RecipientResult {
            index,
            target: None,
            outcome: RecipientOutcome::Failed,
            status: Some("5.4.6 routing loop detected".to_owned()),
        })
        .collect()
}

fn apply_results(job: &mut QueueJob, results: &[RecipientResult]) -> Result<(), QueueError> {
    let mut seen = vec![false; job.recipients.len()];
    for result in results {
        if result.index >= job.recipients.len() || seen[result.index] {
            return Err(QueueError::InvalidJob);
        }
        seen[result.index] = true;
        job.record_outcome(result.index, result.outcome, result.status.as_deref())?;
    }
    Ok(())
}

/// Map outbound SMTP statuses back onto job recipient indexes, preserving the
/// job's recipient order. A missing status is a temporary failure.
pub fn recipient_results_from_statuses(
    job: &QueueJob,
    statuses: &[crate::outbound::RecipientStatus],
) -> Vec<RecipientResult> {
    job.recipients
        .iter()
        .enumerate()
        .map(|(index, recipient)| {
            let status = statuses
                .iter()
                .find(|status| status.address.eq_ignore_ascii_case(&recipient.address));
            RecipientResult {
                index,
                target: status.and_then(|status| status.target.clone()),
                outcome: status
                    .map(|status| status.outcome)
                    .unwrap_or(RecipientOutcome::Deferred),
                status: Some(
                    status
                        .and_then(|status| status.status.clone())
                        .unwrap_or_else(|| "4.4.1 delivery not attempted".to_owned()),
                ),
            }
        })
        .collect()
}

/// Delivery adapter for [`run_cycle`]: plan the job's domains and hand each to
/// the outbound SMTP client. The caller owns the client/resolver; a worker
/// closure can clone the job and wrap this in an async block.
pub async fn deliver_via_smtp(
    client: &crate::outbound_smtp::SmtpClient,
    resolver: &dyn crate::dns::DnsResolver,
    job: &QueueJob,
    limits: crate::outbound::OutboundLimits,
    tls: crate::outbound::TlsPolicy,
) -> Vec<RecipientResult> {
    let statuses = crate::outbound_smtp::deliver_job(client, resolver, job, limits, tls).await;
    recipient_results_from_statuses(job, &statuses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue_spool::{QueuePolicy, QueueSpool, RecipientState};
    use std::cell::RefCell;
    use std::rc::Rc;

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    fn make_spool() -> (tempfile::TempDir, QueueSpool) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        (root, spool)
    }

    fn job(id: &str) -> QueueJob {
        QueueJob::new(
            id,
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            format!("Subject: {id}\r\n\r\nbody\r\n").into_bytes(),
            0,
            policy(),
        )
        .unwrap()
    }

    fn limits() -> WorkerLimits {
        WorkerLimits {
            max_jobs_per_cycle: 10,
        }
    }

    #[tokio::test]
    async fn retry_is_scheduled_from_the_end_of_a_slow_attempt() {
        let (_root, spool) = make_spool();
        spool.publish(&job("slow")).unwrap();
        run_cycle(&spool, policy(), limits(), 0, None, |_| async {
            tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
            Err(())
        })
        .await
        .unwrap();
        // Cycle start (0) plus the first retry delay would be exactly 10.
        assert!(spool.load("slow").unwrap().next_attempt_at > policy().retry_delay(1));
    }

    #[tokio::test]
    async fn first_attempts_do_not_wait_behind_a_stalled_retry() {
        let (_root, spool) = make_spool();
        let mut retried = job("retried");
        retried.attempts = 1;
        spool.publish(&retried).unwrap();
        spool.publish(&job("fresh")).unwrap();
        let fresh_done = &tokio::sync::Notify::new();
        let delivered = || {
            Ok(vec![RecipientResult {
                index: 0,
                target: None,
                outcome: RecipientOutcome::Delivered,
                status: None,
            }])
        };
        // The retry stalls until the first attempt of the other job is over.
        let slots = (Slots::default(), Slots::default());
        let retries = run_lane(
            &spool,
            policy(),
            limits(),
            0,
            None,
            Lane::Retries,
            &slots.0,
            |job| {
                assert_eq!(job.id, "retried");
                async move {
                    fresh_done.notified().await;
                    delivered()
                }
            },
        );
        let fresh = run_lane(
            &spool,
            policy(),
            limits(),
            0,
            None,
            Lane::Fresh,
            &slots.1,
            |job| {
                assert_eq!(job.id, "fresh");
                fresh_done.notify_one();
                async move { delivered() }
            },
        );
        let (retries, fresh) = tokio::join!(retries, fresh);
        // Each lane took exactly its own job.
        assert_eq!(
            (retries.unwrap().attempted, fresh.unwrap().attempted),
            (1, 1)
        );
        assert!(spool.list(10).unwrap().jobs.is_empty());
    }

    #[tokio::test]
    async fn an_overlapping_cycle_takes_only_the_job_published_meanwhile() {
        let (_root, spool) = make_spool();
        spool.publish(&job("stalled")).unwrap();
        let slots = Slots::default();
        let release = &tokio::sync::Notify::new();
        let cycle = |expected: &'static str, stall: bool| {
            run_lane(
                &spool,
                policy(),
                limits(),
                0,
                None,
                Lane::Fresh,
                &slots,
                move |job| {
                    assert_eq!(job.id, expected);
                    async move {
                        if stall {
                            release.notified().await;
                        }
                        Err(())
                    }
                },
            )
        };
        let mut first = std::pin::pin!(cycle("stalled", true));
        // Run the first cycle up to its stalled delivery.
        while !slots.claimed().contains("stalled") {
            tokio::select! {
                _ = &mut first => panic!("the first cycle must stall"),
                () = tokio::task::yield_now() => {}
            }
        }
        spool.publish(&job("later")).unwrap();
        let second = tokio::select! {
            _ = &mut first => panic!("the first cycle must stall"),
            second = cycle("later", false) => second.unwrap(),
        };
        assert_eq!((second.attempted, second.deferred), (1, 1));
        release.notify_one();
        assert_eq!(first.await.unwrap().attempted, 1);
        assert!(slots.claimed().is_empty());
    }

    #[tokio::test]
    async fn a_job_rescheduled_after_the_listing_is_not_delivered() {
        let (_root, spool) = make_spool();
        spool.publish(&job("a-first")).unwrap();
        spool.publish(&job("b-second")).unwrap();
        let summary = run_cycle(&spool, policy(), limits(), 0, None, |job| {
            assert_eq!(job.id, "a-first");
            // As an overlapping cycle would: b-second was tried and deferred
            // after this cycle listed it, before this cycle loads it.
            let mut second = spool.load("b-second").unwrap();
            second.schedule_next(0, policy()).unwrap();
            spool.save(&second).unwrap();
            async { Err(()) }
        })
        .await
        .unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(spool.load("b-second").unwrap().attempts, 1);
    }

    #[tokio::test]
    async fn claimed_jobs_do_not_fill_the_listing_window() {
        let (_root, spool) = make_spool();
        spool.publish(&job("a-stalled")).unwrap();
        let slots = Slots::default();
        let one = WorkerLimits {
            max_jobs_per_cycle: 1,
        };
        let release = &tokio::sync::Notify::new();
        let cycle = |stall: bool| {
            run_lane(
                &spool,
                policy(),
                one,
                0,
                None,
                Lane::Fresh,
                &slots,
                move |_| async move {
                    if stall {
                        release.notified().await;
                    }
                    Err(())
                },
            )
        };
        let mut first = std::pin::pin!(cycle(true));
        while !slots.claimed().contains("a-stalled") {
            tokio::select! {
                _ = &mut first => panic!("the first cycle must stall"),
                () = tokio::task::yield_now() => {}
            }
        }
        // Sorted behind the claimed job, in a window of one.
        spool.publish(&job("b-later")).unwrap();
        let second = tokio::select! {
            _ = &mut first => panic!("the first cycle must stall"),
            second = cycle(false) => second.unwrap(),
        };
        assert_eq!(second.attempted, 1);
        assert_eq!(spool.load("b-later").unwrap().attempts, 1);
        release.notify_one();
        first.await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_recipient_bounces_at_once_and_only_once() {
        let (_root, spool) = make_spool();
        let mut mixed = job("mixed");
        mixed
            .recipients
            .push(RecipientState::new("bob@example.test").unwrap());
        spool.publish(&mixed).unwrap();
        let dsn = DsnPolicy::new("mail.example.test", "postmaster@example.org");
        let dsn_ids = || -> Vec<String> {
            let jobs = spool.list(10).unwrap().jobs;
            let ids = jobs.into_iter().map(|(_, job)| job.id);
            ids.filter(|id| id.starts_with("dsn-")).collect()
        };
        // alice is refused for good, bob is deferred.
        let summary = run_cycle(&spool, policy(), limits(), 0, Some(&dsn), |_| async {
            Ok(vec![
                RecipientResult {
                    index: 0,
                    target: None,
                    outcome: RecipientOutcome::Failed,
                    status: Some("550 5.1.1 unknown".to_owned()),
                },
                RecipientResult {
                    index: 1,
                    target: None,
                    outcome: RecipientOutcome::Deferred,
                    status: Some("4.4.1 connect failed".to_owned()),
                },
            ])
        })
        .await
        .unwrap();
        assert_eq!((summary.deferred, summary.dsns_enqueued), (1, 1));
        let first = dsn_ids();
        assert_eq!(first.len(), 1);
        let left = spool.load("mixed").unwrap();
        assert_eq!(left.recipients.len(), 1);
        assert_eq!(left.recipients[0].address, "bob@example.test");

        // The job ends (expired): only bob is reported, under another id.
        let mut expired = left;
        expired.expires_at = 50;
        spool.save(&expired).unwrap();
        run_cycle(&spool, policy(), limits(), 60, Some(&dsn), |job| {
            let dsn_job = job.id.starts_with("dsn-");
            assert!(dsn_job, "{} must not be attempted", job.id);
            async { Err(()) }
        })
        .await
        .unwrap();
        let ids = dsn_ids();
        assert_eq!(ids.len(), 2);
        let bob = ids.iter().find(|id| !first.contains(id)).unwrap();
        let report = String::from_utf8(spool.load(bob).unwrap().payload).unwrap();
        assert!(report.contains("Final-Recipient: rfc822; bob@example.test\r\n"));
        assert!(!report.contains("alice@example.test"), "{report}");
    }

    #[test]
    fn delivered_to_lines_count_as_hops() {
        let message = b"Delivered-To: a@x.test\r\nReceived: from x\r\nDELIVERED-TO: b@x.test\r\n\r\nDelivered-To: body\r\n";
        assert_eq!(received_hops(message), 3);
    }

    #[tokio::test]
    async fn long_deferred_jobs_get_one_delay_dsn() {
        let (_root, spool) = make_spool();
        let policy = QueuePolicy::default();
        let queued = QueueJob::new(
            "slow",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: s\r\n\r\nbody\r\n".to_vec(),
            0,
            policy,
        )
        .unwrap();
        spool.publish(&queued).unwrap();
        let dsn = DsnPolicy::new("mail.example.test", "postmaster@example.org");
        let defer = |_: &QueueJob| async {
            Ok(vec![RecipientResult {
                index: 0,
                target: None,
                outcome: RecipientOutcome::Deferred,
                status: Some("4.4.1 connect failed".to_owned()),
            }])
        };
        // Before the threshold: no warning.
        let early = run_cycle(&spool, policy, limits(), 60, Some(&dsn), defer)
            .await
            .unwrap();
        assert_eq!(early.dsns_enqueued, 0);
        for now in [DELAY_DSN_SECS, DELAY_DSN_SECS * 2] {
            let mut job = spool.load("slow").unwrap();
            job.next_attempt_at = now;
            spool.save(&job).unwrap();
            run_cycle(&spool, policy, limits(), now, Some(&dsn), defer)
                .await
                .unwrap();
        }
        assert!(spool.load("slow").unwrap().delay_warned);
        let warnings: Vec<_> = spool
            .list(10)
            .unwrap()
            .jobs
            .into_iter()
            .filter(|(_, job)| job.id.starts_with("delay-"))
            .collect();
        assert_eq!(warnings.len(), 1);
    }

    #[tokio::test]
    async fn a_failed_spool_write_neither_aborts_the_cycle_nor_resends_a_delivered_job() {
        let (_root, spool) = make_spool();
        let mut big = job("a-big");
        // Larger than a listing head: delivery must see the whole message.
        big.payload.resize(200 * 1024, b'x');
        spool.publish(&big).unwrap();
        spool.publish(&job("b-deferred")).unwrap();
        let tmp = spool.root().join("tmp");
        let summary = run_cycle(&spool, policy(), limits(), 0, None, |job| {
            // Every rewrite now fails (as on a full disk); removal still works.
            let _ = std::fs::remove_dir_all(&tmp);
            let delivered = job.id == "a-big";
            if delivered {
                assert_eq!(job.payload.len(), 200 * 1024);
            }
            async move {
                Ok(vec![RecipientResult {
                    index: 0,
                    target: None,
                    outcome: if delivered {
                        RecipientOutcome::Delivered
                    } else {
                        RecipientOutcome::Deferred
                    },
                    status: None,
                }])
            }
        })
        .await
        .unwrap();
        assert_eq!(summary.attempted, 2);
        assert_eq!(summary.delivered, 1);
        assert!(!spool.contains("a-big"));
        // The deferred job's save failed: it stays as it was, retried later.
        assert_eq!(spool.load("b-deferred").unwrap().attempts, 0);
    }

    #[tokio::test]
    async fn scheduled_jobs_wait_for_their_time_even_when_retried() {
        let (_root, spool) = make_spool();
        let mut later = QueueJob::new(
            "later",
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"Subject: later\r\n\r\nbody\r\n".to_vec(),
            1_000,
            policy(),
        )
        .unwrap();
        later.owner = Some("sender@example.org".into());
        // As an admin "retry now" would leave it: due, but not yet sent.
        later.next_attempt_at = 0;
        spool.publish(&later).unwrap();
        let attempted = Rc::new(RefCell::new(Vec::new()));
        for now in [0, 999, 1_000] {
            let seen = attempted.clone();
            run_cycle(&spool, policy(), limits(), now, None, move |job| {
                seen.borrow_mut().push((now, job.id.clone()));
                async { Err(()) }
            })
            .await
            .unwrap();
        }
        assert_eq!(*attempted.borrow(), vec![(1_000, "later".to_owned())]);
    }

    #[tokio::test]
    async fn deferred_jobs_not_due_never_fill_the_window() {
        let (_root, spool) = make_spool();
        for n in 0..10 {
            let mut deferred = job(&format!("a-deferred-{n:02}"));
            deferred.next_attempt_at = 1_000;
            spool.publish(&deferred).unwrap();
        }
        spool.publish(&job("z-new")).unwrap();
        let attempted = Rc::new(RefCell::new(Vec::new()));
        let seen = attempted.clone();
        run_cycle(&spool, policy(), limits(), 0, None, move |job| {
            seen.borrow_mut().push(job.id.clone());
            async { Err(()) }
        })
        .await
        .unwrap();
        assert_eq!(*attempted.borrow(), vec!["z-new".to_owned()]);
    }

    #[tokio::test]
    async fn delivers_due_jobs_and_reschedules_or_fails_others() {
        let (_root, spool) = make_spool();
        let delivered = job("a-delivered");
        spool.publish(&delivered).unwrap();
        let retryable = job("b-retryable");
        spool.publish(&retryable).unwrap();
        let hard_failure = job("c-hard");
        spool.publish(&hard_failure).unwrap();
        let not_due = {
            let mut job = job("d-not-due");
            job.next_attempt_at = 1_000;
            job
        };
        spool.publish(&not_due).unwrap();

        let calls = Rc::new(RefCell::new(Vec::new()));
        let seen_calls = calls.clone();
        let summary = run_cycle(&spool, policy(), limits(), 0, None, move |job| {
            let id = job.id.clone();
            let calls = seen_calls.clone();
            async move {
                calls.borrow_mut().push(id.clone());
                Ok(match id.as_str() {
                    "a-delivered" => vec![RecipientResult {
                        index: 0,
                        target: None,
                        outcome: RecipientOutcome::Delivered,
                        status: Some("2.0.0 ok".to_owned()),
                    }],
                    "b-retryable" => vec![RecipientResult {
                        index: 0,
                        target: None,
                        outcome: RecipientOutcome::Deferred,
                        status: Some("4.2.0 mailbox full".to_owned()),
                    }],
                    _ => vec![RecipientResult {
                        index: 0,
                        target: None,
                        outcome: RecipientOutcome::Failed,
                        status: Some("5.1.1 unknown".to_owned()),
                    }],
                })
            }
        })
        .await
        .unwrap();

        // The not-due job stays out of the window entirely.
        assert_eq!(summary.listed, 3);
        assert_eq!(summary.attempted, 3);
        assert_eq!(summary.delivered, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.deferred, 1);
        assert_eq!(summary.skipped, 0);
        assert_eq!(&*calls.borrow(), &["a-delivered", "b-retryable", "c-hard"]);

        // Delivered jobs leave the spool so they cannot starve the bounded listing.
        assert_eq!(spool.load("a-delivered"), Err(QueueError::Io));

        let retryable = spool.load("b-retryable").unwrap();
        assert_eq!(retryable.state(0, policy()), QueueState::Deferred);
        assert_eq!(retryable.attempts, 1);
        assert_eq!(retryable.next_attempt_at, 10);

        let failed = spool.load("c-hard").unwrap();
        assert_eq!(failed.state(0, policy()), QueueState::Failed);
        assert_eq!(failed.attempts, 0);

        let not_due = spool.load("d-not-due").unwrap();
        assert_eq!(not_due.attempts, 0);
        assert!(not_due.recipients[0].status.is_none());
    }

    #[tokio::test]
    async fn callback_errors_are_temporary_and_invalid_reports_abort() {
        let (_root, spool) = make_spool();
        spool.publish(&job("err")).unwrap();
        let summary = run_cycle(&spool, policy(), limits(), 0, None, |_| async { Err(()) })
            .await
            .unwrap();
        assert_eq!(summary.deferred, 1);
        let loaded = spool.load("err").unwrap();
        assert_eq!(loaded.attempts, 1);
        assert_eq!(loaded.next_attempt_at, 10);
        assert_eq!(loaded.state(0, policy()), QueueState::Deferred);

        let mut bad = job("bad");
        bad.recipients
            .push(RecipientState::new("bob@example.test").unwrap());
        spool.publish(&bad).unwrap();
        let error = run_cycle(&spool, policy(), limits(), 10, None, |_| async {
            Ok(vec![
                RecipientResult {
                    index: 0,
                    target: None,
                    outcome: RecipientOutcome::Delivered,
                    status: None,
                },
                RecipientResult {
                    index: 0,
                    target: None,
                    outcome: RecipientOutcome::Delivered,
                    status: None,
                },
            ])
        })
        .await
        .unwrap_err();
        assert_eq!(error, WorkerError::Queue(QueueError::InvalidJob));
        assert_eq!(spool.load("bad").unwrap().attempts, 0);
    }

    #[tokio::test]
    async fn cycle_bounds_and_expired_jobs_are_respected() {
        let (_root, spool) = make_spool();
        for id in ["a", "b", "c"] {
            spool.publish(&job(id)).unwrap();
        }
        let summary = run_cycle(
            &spool,
            policy(),
            WorkerLimits {
                max_jobs_per_cycle: 2,
            },
            0,
            None,
            |_| async {
                Ok(vec![RecipientResult {
                    index: 0,
                    target: None,
                    outcome: RecipientOutcome::Delivered,
                    status: None,
                }])
            },
        )
        .await
        .unwrap();
        assert_eq!(summary.listed, 2);
        assert!(summary.truncated);
        assert_eq!(summary.delivered, 2);

        let (_root2, spool2) = make_spool();
        let mut expired = job("expired");
        expired.expires_at = 0;
        spool2.publish(&expired).unwrap();
        let summary = run_cycle(&spool2, policy(), limits(), 0, None, |_| async {
            panic!("expired job must not be delivered")
        })
        .await
        .unwrap();
        // Without DSNs a failed job is retained but kept out of the window.
        assert_eq!(summary.attempted, 0);
        assert_eq!(summary.listed, 0);
        assert_eq!(spool2.load("expired").unwrap().attempts, 0);

        assert_eq!(
            WorkerLimits {
                max_jobs_per_cycle: 0
            }
            .validate(),
            Err(QueueError::InvalidJob)
        );
        assert_eq!(
            run_cycle(
                &spool,
                policy(),
                WorkerLimits {
                    max_jobs_per_cycle: 0
                },
                0,
                None,
                |_| async { Ok(Vec::new()) }
            )
            .await,
            Err(WorkerError::Queue(QueueError::InvalidJob))
        );
    }
    #[tokio::test]
    async fn retained_failed_jobs_do_not_starve_pending_ones() {
        let (_root, spool) = make_spool();
        for id in ["a-failed", "b-failed", "c-failed"] {
            let mut failed = job(id);
            failed.expires_at = 0;
            spool.publish(&failed).unwrap();
        }
        spool.publish(&job("z-pending")).unwrap();
        let summary = run_cycle(
            &spool,
            policy(),
            WorkerLimits {
                max_jobs_per_cycle: 1,
            },
            1,
            None,
            |_| async {
                Ok(vec![RecipientResult {
                    index: 0,
                    target: None,
                    outcome: RecipientOutcome::Delivered,
                    status: None,
                }])
            },
        )
        .await
        .unwrap();
        assert_eq!(summary.attempted, 1);
        assert_eq!(summary.delivered, 1);
        assert!(spool.load("z-pending").is_err());
        // Failed jobs stay visible to the admin listing.
        assert_eq!(spool.list(10).unwrap().jobs.len(), 3);

        // After the retention window they are removed, without DSNs too.
        let summary = run_cycle(
            &spool,
            policy(),
            WorkerLimits {
                max_jobs_per_cycle: 1,
            },
            FAILED_RETENTION_SECS,
            None,
            |_| async { Err(()) },
        )
        .await
        .unwrap();
        assert_eq!(summary.attempted, 0);
        assert_eq!(spool.list(10).unwrap().jobs.len(), 2);
    }

    #[tokio::test]
    async fn messages_over_the_hop_limit_fail_as_routing_loops() {
        let (_root, spool) = make_spool();
        let payload = |hops: usize| {
            let mut payload = Vec::new();
            for hop in 0..hops {
                payload
                    .extend_from_slice(format!("RECEIVED: from h{hop}\r\n\tby x\r\n").as_bytes());
            }
            // Body lines (e.g. an embedded message) are not hops.
            payload.extend_from_slice(b"Subject: x\r\n\r\nReceived: body line\r\n");
            payload
        };
        let mut looping = job("loop");
        looping.payload = payload(MAX_RECEIVED_HOPS + 1);
        assert_eq!(received_hops(&looping.payload), MAX_RECEIVED_HOPS + 1);
        spool.publish(&looping).unwrap();
        let mut at_limit = job("at-limit");
        at_limit.payload = payload(MAX_RECEIVED_HOPS);
        assert_eq!(received_hops(&at_limit.payload), MAX_RECEIVED_HOPS);
        spool.publish(&at_limit).unwrap();

        let summary = run_cycle(&spool, policy(), limits(), 0, None, |job| {
            assert_eq!(job.id, "at-limit", "looping job must not be delivered");
            async {
                Ok(vec![RecipientResult {
                    index: 0,
                    target: None,
                    outcome: RecipientOutcome::Delivered,
                    status: None,
                }])
            }
        })
        .await
        .unwrap();
        assert_eq!(summary.delivered, 1);
        assert_eq!(summary.failed, 1);
        let failed = spool.load("loop").unwrap();
        assert_eq!(failed.recipients[0].outcome, RecipientOutcome::Failed);
        assert_eq!(
            failed.recipients[0].status.as_deref(),
            Some("5.4.6 routing loop detected")
        );
    }

    #[test]
    fn smtp_statuses_map_to_recipient_results() {
        use crate::outbound::RecipientStatus;
        let job = QueueJob::new(
            "map",
            "sender@example.org",
            vec![
                RecipientState::new("alice@example.test").unwrap(),
                RecipientState::new("bob@example.test").unwrap(),
            ],
            b"x".to_vec(),
            0,
            policy(),
        )
        .unwrap();
        let statuses = vec![
            RecipientStatus {
                address: "bob@example.test".into(),
                target: None,
                outcome: RecipientOutcome::Failed,
                status: Some("550 5.1.1 unknown".into()),
            },
            RecipientStatus {
                address: "alice@example.test".into(),
                target: None,
                outcome: RecipientOutcome::Delivered,
                status: Some("2.0.0 ok".into()),
            },
        ];
        let results = recipient_results_from_statuses(&job, &statuses);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].index, 0);
        assert_eq!(results[0].outcome, RecipientOutcome::Delivered);
        assert_eq!(results[0].status.as_deref(), Some("2.0.0 ok"));
        assert_eq!(results[1].index, 1);
        assert_eq!(results[1].outcome, RecipientOutcome::Failed);
        assert_eq!(results[1].status.as_deref(), Some("550 5.1.1 unknown"));

        let missing = recipient_results_from_statuses(&job, &[]);
        assert!(
            missing
                .iter()
                .all(|result| result.outcome == RecipientOutcome::Deferred)
        );
    }
}

#[cfg(test)]
mod dsn_tests {
    use super::*;
    use crate::queue_dsn::DsnPolicy;
    use crate::queue_spool::{QueuePolicy, QueueSpool, RecipientState};

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    fn make_spool() -> (tempfile::TempDir, QueueSpool) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        (root, spool)
    }

    fn job(id: &str) -> QueueJob {
        QueueJob::new(
            id,
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            format!("Subject: {id}\r\n\r\nbody\r\n").into_bytes(),
            0,
            policy(),
        )
        .unwrap()
    }

    fn limits() -> WorkerLimits {
        WorkerLimits {
            max_jobs_per_cycle: 10,
        }
    }

    #[tokio::test]
    async fn terminal_failures_enqueue_dsns_and_expired_jobs_still_bounce() {
        let (_root, spool) = make_spool();
        spool.publish(&job("failed")).unwrap();
        let dsn = DsnPolicy::new("mail.example.test", "postmaster@example.org");
        let summary = run_cycle(&spool, policy(), limits(), 0, Some(&dsn), |_| async {
            Ok(vec![RecipientResult {
                index: 0,
                target: None,
                outcome: RecipientOutcome::Failed,
                status: Some("550 5.1.1 unknown".to_owned()),
            }])
        })
        .await
        .unwrap();
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.dsns_enqueued, 1);
        assert_eq!(summary.dsn_duplicates, 0);
        let listing = spool.list(10).unwrap();
        // The bounced original is removed once its DSN is queued.
        assert_eq!(listing.jobs.len(), 1);
        let dsn_job = listing
            .jobs
            .iter()
            .find(|(_, job)| job.id.starts_with("dsn-failed-"))
            .map(|(_, job)| job)
            .unwrap();
        assert_eq!(dsn_job.sender, "<>");
        assert_eq!(dsn_job.recipients[0].address, "sender@example.org");
        assert!(
            String::from_utf8(dsn_job.payload.clone())
                .unwrap()
                .contains("Final-Recipient: rfc822; alice@example.test\r\n")
        );

        // The next cycle only sees the due DSN job, which the callback defers.
        let summary = run_cycle(&spool, policy(), limits(), 1, Some(&dsn), |_| async {
            Ok(vec![RecipientResult {
                index: 0,
                target: None,
                outcome: RecipientOutcome::Deferred,
                status: Some("4.4.1".to_owned()),
            }])
        })
        .await
        .unwrap();
        assert_eq!(summary.dsns_enqueued, 0);
        assert_eq!(summary.dsn_duplicates, 0);
        assert_eq!(summary.deferred, 1);
        assert_eq!(spool.list(10).unwrap().jobs.len(), 1);

        // Expiry without a delivery attempt still produces a bounce.
        let (_root2, spool2) = make_spool();
        let mut expired = job("expired");
        expired.expires_at = 0;
        spool2.publish(&expired).unwrap();
        let summary = run_cycle(&spool2, policy(), limits(), 10, Some(&dsn), |_| async {
            panic!("expired job must not be delivered")
        })
        .await
        .unwrap();
        assert_eq!(summary.attempted, 0);
        assert_eq!(summary.skipped, 1);
        assert_eq!(summary.dsns_enqueued, 1);
        assert_eq!(spool2.list(10).unwrap().jobs.len(), 1);
    }
}
