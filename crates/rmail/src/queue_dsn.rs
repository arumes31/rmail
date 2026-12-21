//! Bounce/DSN generation for terminal queue jobs.
//!
//! A failed job yields one RFC 3464 report per undelivered recipient; a job
//! still being retried yields one per recipient that already failed for good,
//! so that bounce does not wait for the slowest recipient. Reports
//! are addressed to the original envelope sender, use the failed recipient in
//! `Final-Recipient`, carry only the original headers, and are published as new
//! `queue_spool` jobs with the configured postmaster as envelope sender.
//!
//! No SMTP transaction is opened here; `queue_worker` later delivers the DSN
//! jobs through its injected callback.

use crate::bounce::{
    BounceAction, BounceContext, BounceError, BounceLimits, BounceTemplate, render,
};
use crate::queue_spool::{
    QueueError, QueueJob, QueuePolicy, QueueSpool, QueueState, RecipientOutcome, RecipientState,
};

pub const MAX_ORIGINAL_HEADERS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsnPolicy {
    /// Hostname used as `Reporting-MTA` and in the MAILER-DAEMON address.
    pub reporting_mta: String,
    /// Postmaster mailbox (validated configuration). DSN jobs themselves use
    /// the null reverse-path `<>` (RFC 5321 4.5.5) so they can never bounce.
    pub postmaster: String,
    /// Header lines copied from the original message (0 disables copying).
    pub max_original_headers: usize,
    pub bounce_limits: BounceLimits,
    /// Our SRS rewriter: a DSN for forwarded mail goes to the original sender
    /// behind our SRS address, not back to that address.
    pub srs: DsnSrs,
    /// Hosted-domain check for the DSN's return address: a DSN to any other
    /// domain carries only the DSN fields, never the original headers
    /// (backscatter to forged senders). `None` copies them for everyone.
    pub local_domains: DsnLocalDomains,
}

/// Predicate type of [`DsnLocalDomains`]: is this domain hosted here?
pub type LocalDomainCheck = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Optional hosted-domain predicate of a [`DsnPolicy`] (compared and printed
/// by presence only).
#[derive(Clone, Default)]
pub struct DsnLocalDomains(pub Option<LocalDomainCheck>);

impl std::fmt::Debug for DsnLocalDomains {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "DsnLocalDomains({})", self.0.is_some())
    }
}

impl PartialEq for DsnLocalDomains {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_some() == other.0.is_some()
    }
}

impl Eq for DsnLocalDomains {}

/// Optional SRS rewriter of a [`DsnPolicy`] (compared and printed by
/// presence only).
#[derive(Clone, Default)]
pub struct DsnSrs(pub Option<crate::mx::SrsRewriter>);

impl std::fmt::Debug for DsnSrs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "DsnSrs({})", self.0.is_some())
    }
}

impl PartialEq for DsnSrs {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_some() == other.0.is_some()
    }
}

impl Eq for DsnSrs {}

impl DsnPolicy {
    pub fn new(reporting_mta: impl Into<String>, postmaster: impl Into<String>) -> Self {
        Self {
            reporting_mta: reporting_mta.into(),
            postmaster: postmaster.into(),
            max_original_headers: 32,
            bounce_limits: BounceLimits::default(),
            srs: DsnSrs::default(),
            local_domains: DsnLocalDomains::default(),
        }
    }

    pub fn with_srs(mut self, srs: Option<crate::mx::SrsRewriter>) -> Self {
        self.srs = DsnSrs(srs);
        self
    }

    /// The predicate may block (directory lookup): DSNs are built on a
    /// blocking thread by the queue worker.
    pub fn with_local_domains(mut self, check: Option<LocalDomainCheck>) -> Self {
        self.local_domains = DsnLocalDomains(check);
        self
    }

    fn hosted(&self, address: &str) -> bool {
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        self.local_domains
            .0
            .as_ref()
            .is_none_or(|check| check(domain))
    }

    /// Where the DSN for `sender` goes: the sender itself, or the original
    /// address behind one of our SRS addresses. `None` for an SRS address
    /// of ours that does not verify (forged or expired): nobody to tell.
    fn return_to(&self, sender: &str) -> Option<String> {
        match self.srs.0.as_ref().and_then(|srs| srs.reverse(sender)) {
            Some(Ok(original)) => Some(original),
            Some(Err(())) => None,
            None => Some(sender.to_owned()),
        }
    }

    pub fn validate(&self) -> Result<(), DsnError> {
        if self.reporting_mta.is_empty()
            || self.reporting_mta.len() > 253
            || self.max_original_headers > MAX_ORIGINAL_HEADERS
            || !valid_mailbox(&self.postmaster)
        {
            return Err(DsnError::InvalidPolicy);
        }
        self.bounce_limits
            .validate()
            .map_err(|_| DsnError::InvalidPolicy)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsnSummary {
    pub generated: usize,
    pub enqueued: usize,
    /// Existing DSN job ids that were left untouched.
    pub duplicates: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsnError {
    InvalidPolicy,
    Render,
    Queue(QueueError),
}

impl std::fmt::Display for DsnError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid DSN policy",
            Self::Render => "DSN rendering failed",
            Self::Queue(error) => match error {
                QueueError::InvalidPolicy => "invalid queue policy",
                QueueError::InvalidId => "invalid DSN job id",
                QueueError::InvalidAddress => "invalid DSN address",
                QueueError::InvalidStatus => "invalid DSN status",
                QueueError::InvalidJob => "invalid DSN job",
                QueueError::TooManyRecipients => "too many DSN recipients",
                QueueError::TooLarge => "DSN exceeds the size limit",
                QueueError::Corrupt => "corrupt queue job",
                QueueError::Conflict => "DSN job already exists",
                QueueError::InvalidRoot => "invalid queue root",
                QueueError::Io => "queue I/O failed",
            },
        })
    }
}

impl std::error::Error for DsnError {}

impl From<QueueError> for DsnError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

/// Render one DSN per undelivered recipient of a terminal (`Failed`) job, or
/// per already failed recipient of a job that is still being retried.
pub fn build_dsns(
    job: &QueueJob,
    now: u64,
    queue_policy: QueuePolicy,
    dsn: &DsnPolicy,
) -> Result<Vec<Vec<u8>>, DsnError> {
    Ok(failure_reports(job, now, queue_policy, dsn)?
        .into_iter()
        .map(|(_, report)| report)
        .collect())
}

fn failure_reports<'a>(
    job: &'a QueueJob,
    now: u64,
    queue_policy: QueuePolicy,
    dsn: &DsnPolicy,
) -> Result<Vec<(&'a str, Vec<u8>)>, DsnError> {
    dsn.validate()?;
    let terminal = job.state(now, queue_policy) == QueueState::Failed;
    reports(job, now, dsn, BounceAction::Failed, terminal)
}

/// Render one "delayed" DSN (RFC 3464 `Action: delayed`, not final) per
/// still-open recipient of a job that keeps being retried.
pub fn build_delay_dsns(
    job: &QueueJob,
    now: u64,
    dsn: &DsnPolicy,
) -> Result<Vec<Vec<u8>>, DsnError> {
    Ok(delay_reports(job, now, dsn)?
        .into_iter()
        .map(|(_, report)| report)
        .collect())
}

fn delay_reports<'a>(
    job: &'a QueueJob,
    now: u64,
    dsn: &DsnPolicy,
) -> Result<Vec<(&'a str, Vec<u8>)>, DsnError> {
    dsn.validate()?;
    reports(job, now, dsn, BounceAction::Delayed, false)
}

/// Each report with the recipient it is about. `terminal`: the job has ended,
/// so its still-open recipients are reported as expired.
fn reports<'a>(
    job: &'a QueueJob,
    now: u64,
    dsn: &DsnPolicy,
    action: BounceAction,
    terminal: bool,
) -> Result<Vec<(&'a str, Vec<u8>)>, DsnError> {
    if job.sender == "<>" {
        // A null reverse-path must not receive a bounce (RFC 5321).
        return Ok(Vec::new());
    }
    let Some(return_to) = dsn.return_to(&job.sender) else {
        return Ok(Vec::new());
    };
    // A "still retrying" note is only worth it for our own users; a forged
    // foreign sender would get backscatter for mail it never sent.
    if action == BounceAction::Delayed && !dsn.hosted(&return_to) {
        return Ok(Vec::new());
    }
    let headers = if dsn.hosted(&return_to) {
        original_headers(job, dsn.max_original_headers)
    } else {
        Vec::new()
    };
    let template = match action {
        BounceAction::Failed => BounceTemplate::default(),
        BounceAction::Delayed => BounceTemplate {
            subject: "Delayed Mail (still being retried)".into(),
            body: concat!(
                "This is the mail system at {reporting_mta}.\n\n",
                "Your message to {recipient} has not been delivered yet.\n",
                "It is still queued and will be retried; you do not need to resend it.\n",
                "Status: {status}\n",
                "Diagnostic: {diagnostic}\n"
            )
            .into(),
        },
    };
    let date = rfc5322_date(now);
    let mut reports = Vec::new();
    for recipient in &job.recipients {
        let (status, diagnostic) = match action {
            BounceAction::Delayed if recipient.outcome.is_open() => (
                "4.4.7".to_owned(),
                recipient
                    .status
                    .clone()
                    .unwrap_or_else(|| "delivery delayed".to_owned()),
            ),
            BounceAction::Delayed => continue,
            BounceAction::Failed if recipient.outcome == RecipientOutcome::Delivered => continue,
            BounceAction::Failed if recipient.outcome != RecipientOutcome::Failed && !terminal => {
                continue;
            }
            BounceAction::Failed if recipient.outcome != RecipientOutcome::Failed => {
                ("4.4.7".to_owned(), "delivery time expired".to_owned())
            }
            BounceAction::Failed => (
                enhanced_status(recipient.status.as_deref()),
                recipient
                    .status
                    .clone()
                    .unwrap_or_else(|| "delivery failed".to_owned()),
            ),
        };
        let context = BounceContext {
            recipient: &recipient.address,
            return_to: &return_to,
            sender: Some(&return_to),
            reporting_mta: &dsn.reporting_mta,
            remote_mta: None,
            date: &date,
            status: &status,
            diagnostic: &diagnostic,
            action,
            original_headers: &headers,
        };
        // Unfolded original headers can exceed the renderer's per-field/total
        // limits or contain tabs; a render error would abort every worker cycle,
        // so fall back to a report without the original headers.
        let report = render(&context, &template, dsn.bounce_limits)
            .or_else(|error| match error {
                BounceError::InvalidLimits => Err(error),
                _ => render(
                    &BounceContext {
                        original_headers: &[],
                        ..context.clone()
                    },
                    &template,
                    dsn.bounce_limits,
                ),
            })
            .map_err(|error| match error {
                BounceError::InvalidLimits => DsnError::InvalidPolicy,
                _ => DsnError::Render,
            })?;
        reports.push((recipient.address.as_str(), report));
    }
    Ok(reports)
}

/// Generate and publish DSN jobs. Existing ids are reported as duplicates and
/// never overwritten, making a repeated call idempotent.
pub fn enqueue_dsns(
    spool: &QueueSpool,
    job: &QueueJob,
    now: u64,
    queue_policy: QueuePolicy,
    dsn: &DsnPolicy,
) -> Result<DsnSummary, DsnError> {
    let reports = failure_reports(job, now, queue_policy, dsn)?;
    publish(spool, job, reports, "dsn", now, queue_policy, dsn)
}

/// Publish the "delayed" DSNs of `job` (ids `delay-...`, idempotent).
pub fn enqueue_delay_dsns(
    spool: &QueueSpool,
    job: &QueueJob,
    now: u64,
    queue_policy: QueuePolicy,
    dsn: &DsnPolicy,
) -> Result<DsnSummary, DsnError> {
    let reports = delay_reports(job, now, dsn)?;
    publish(spool, job, reports, "delay", now, queue_policy, dsn)
}

fn publish(
    spool: &QueueSpool,
    job: &QueueJob,
    reports: Vec<(&str, Vec<u8>)>,
    kind: &str,
    now: u64,
    queue_policy: QueuePolicy,
    dsn: &DsnPolicy,
) -> Result<DsnSummary, DsnError> {
    let mut summary = DsnSummary {
        generated: reports.len(),
        enqueued: 0,
        duplicates: 0,
    };
    for (about, report) in reports {
        let id = dsn_job_id(kind, &job.id, about);
        // Our own SRS senders were reversed to the original sender above. A
        // sender the queue cannot take as a recipient has its DSN dropped
        // rather than failing (and blocking) the queue worker.
        let Some(recipient) = dsn
            .return_to(&job.sender)
            .and_then(|address| RecipientState::new(address).ok())
        else {
            eprintln!(
                "rmail: DSN for job {} dropped: sender is not deliverable",
                job.id
            );
            continue;
        };
        // Null reverse-path: a failed DSN must not generate another DSN.
        let dsn_job = QueueJob::new(id, "<>", vec![recipient], report, now, queue_policy)?;
        match spool.publish(&dsn_job) {
            Ok(_) => summary.enqueued += 1,
            Err(QueueError::Conflict) => summary.duplicates += 1,
            Err(error) => return Err(DsnError::Queue(error)),
        }
    }
    Ok(summary)
}

/// Keyed on the reported recipient, not its position: recipients already
/// reported leave the job, and a later DSN must not take an earlier one's id.
fn dsn_job_id(kind: &str, job_id: &str, recipient: &str) -> String {
    use sha2::Digest as _;
    let prefix: String = job_id.chars().take(64).collect();
    let mut hasher = sha2::Sha256::new();
    hasher.update(job_id.as_bytes());
    hasher.update([0]);
    hasher.update(recipient.to_ascii_lowercase().as_bytes());
    let key = crate::util::hex(&hasher.finalize()[..8]);
    format!("{kind}-{prefix}-{key}")
}

fn original_headers(job: &QueueJob, max_headers: usize) -> Vec<(String, String)> {
    // Unfolded, names in their original case, at most `max_headers` fields.
    // Any line that is not a header quotes none; `render` checks each field
    // and drops them all if one is unsafe.
    let Ok(head) = std::str::from_utf8(crate::mime::split(&job.payload).0) else {
        return Vec::new();
    };
    if max_headers == 0 || head.len() > 64 * 1024 {
        return Vec::new();
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.split("\r\n") {
        if line.starts_with([' ', '\t']) {
            let Some((_, value)) = headers.last_mut() else {
                return Vec::new();
            };
            value.push(' ');
            value.push_str(line.trim_start_matches([' ', '\t']));
        } else if let Some((name, value)) = line.split_once(':') {
            if headers.len() == max_headers {
                // Real mail often has more fields: quote the first ones.
                break;
            }
            headers.push((
                name.to_owned(),
                value.trim_start_matches([' ', '\t']).to_owned(),
            ));
        } else {
            return Vec::new();
        }
    }
    headers
}

fn enhanced_status(status: Option<&str>) -> String {
    if let Some(status) = status {
        for token in status.split_whitespace() {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 3
                && parts.iter().all(|part| {
                    !part.is_empty()
                        && part.len() <= 3
                        && part.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                return token.to_owned();
            }
        }
    }
    "5.0.0".to_owned()
}

fn valid_mailbox(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 320
        && value.contains('@')
        && !value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        && !value.contains(['<', '>'])
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// RFC 5322 date without an optional weekday, in UTC.
pub(crate) fn rfc5322_date(now: u64) -> String {
    let days = (now / 86_400) as i64;
    let rem = now % 86_400;
    let (year, month, day) = crate::util::civil_from_days(days);
    format!(
        "{day:02} {} {year:04} {:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue_spool::RecipientState;

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    fn failed_job() -> QueueJob {
        let mut job = QueueJob::new(
            "job-1",
            "sender@example.org",
            vec![
                RecipientState::new("alice@example.test").unwrap(),
                RecipientState::new("bob@example.test").unwrap(),
            ],
            b"Subject: original\r\nMessage-ID: <id@example.org>\r\n\r\nbody\r\n".to_vec(),
            0,
            policy(),
        )
        .unwrap();
        job.record_outcome(0, RecipientOutcome::Delivered, Some("2.0.0 ok"))
            .unwrap();
        job.record_outcome(1, RecipientOutcome::Failed, Some("550 5.1.1 unknown user"))
            .unwrap();
        job.attempts = 3;
        job
    }

    fn dsn() -> DsnPolicy {
        DsnPolicy::new("mail.example.test", "postmaster@example.org")
    }

    #[test]
    fn original_headers_unfold_and_keep_the_name_case() {
        let mut job = failed_job();
        job.payload = b"X-Mixed-Case: one\r\n\ttwo\r\nSubject: s\r\n\r\nbody\r\n".to_vec();
        assert_eq!(
            original_headers(&job, 8),
            [
                ("X-Mixed-Case".to_owned(), "one two".to_owned()),
                ("Subject".to_owned(), "s".to_owned())
            ]
        );
        assert_eq!(
            original_headers(&job, 1),
            [("X-Mixed-Case".to_owned(), "one two".to_owned())]
        );
        job.payload = b" folded first\r\nSubject: s\r\n\r\n".to_vec();
        assert!(original_headers(&job, 8).is_empty());
    }

    #[test]
    fn renders_one_report_per_undelivered_recipient() {
        let reports = build_dsns(&failed_job(), 1_700_000_000, policy(), &dsn()).unwrap();
        assert_eq!(reports.len(), 1);
        let report = String::from_utf8(reports.into_iter().next().unwrap()).unwrap();
        assert!(report.contains("To: <sender@example.org>\r\n"), "{report}");
        assert!(
            report.contains("Final-Recipient: rfc822; bob@example.test\r\n"),
            "{report}"
        );
        assert!(report.contains("Status: 5.1.1\r\n"), "{report}");
        assert!(
            report.contains("Diagnostic-Code: smtp; 550 5.1.1 unknown user\r\n"),
            "{report}"
        );
        assert!(
            report.contains("Content-Type: text/rfc822-headers\r\n\r\nSubject: original\r\n"),
            "{report}"
        );
        assert!(!report.contains("alice@example.test"), "{report}");
        assert!(report.contains("Date: 14 Nov 2023 22:13:20 +0000\r\n"));
    }

    #[test]
    fn expired_jobs_report_pending_recipients_as_delivery_expired() {
        let mut job = failed_job();
        job.recipients[1].outcome = RecipientOutcome::Pending;
        job.recipients[1].status = None;
        job.expires_at = 0;
        let reports = build_dsns(&job, 10, policy(), &dsn()).unwrap();
        assert_eq!(reports.len(), 1);
        let report = String::from_utf8(reports.into_iter().next().unwrap()).unwrap();
        assert!(report.contains("Status: 4.4.7\r\n"), "{report}");
        assert!(
            report.contains("Diagnostic-Code: smtp; delivery time expired\r\n"),
            "{report}"
        );
    }

    #[test]
    fn delivered_or_still_open_recipients_produce_no_report() {
        let mut delivered = failed_job();
        delivered
            .record_outcome(1, RecipientOutcome::Delivered, Some("2.0.0 ok"))
            .unwrap();
        assert!(
            build_dsns(&delivered, 0, policy(), &dsn())
                .unwrap()
                .is_empty()
        );

        let mut pending = failed_job();
        pending.attempts = 0;
        pending.recipients[1].outcome = RecipientOutcome::Pending;
        pending.recipients[1].status = None;
        assert!(
            build_dsns(&pending, 0, policy(), &dsn())
                .unwrap()
                .is_empty()
        );

        // A job still being retried reports the recipient that failed for
        // good now, and the one still open only when the job ends.
        let mut mixed = failed_job();
        mixed.attempts = 1;
        mixed.recipients[0].outcome = RecipientOutcome::Deferred;
        let reports = build_dsns(&mixed, 0, policy(), &dsn()).unwrap();
        assert_eq!(reports.len(), 1);
        let report = String::from_utf8(reports[0].clone()).unwrap();
        assert!(report.contains("Final-Recipient: rfc822; bob@example.test\r\n"));
        assert_ne!(
            dsn_job_id("dsn", "job-1", "alice@example.test"),
            dsn_job_id("dsn", "job-1", "bob@example.test")
        );

        let mut missing_status = failed_job();
        missing_status.recipients[1].status = None;
        let report = String::from_utf8(
            build_dsns(&missing_status, 0, policy(), &dsn())
                .unwrap()
                .remove(0),
        )
        .unwrap();
        assert!(report.contains("Status: 5.0.0\r\n"), "{report}");
        assert!(
            report.contains("Diagnostic-Code: smtp; delivery failed\r\n"),
            "{report}"
        );
    }

    #[test]
    fn null_sender_produces_no_report() {
        let mut job = failed_job();
        job.sender = "<>".into();
        assert!(build_dsns(&job, 0, policy(), &dsn()).unwrap().is_empty());
    }

    #[test]
    fn unrenderable_original_headers_fall_back_to_a_report_without_them() {
        let mut job = failed_job();
        job.payload = b"Subject: tab\there\r\n\r\nbody\r\n".to_vec();
        let reports = build_dsns(&job, 0, policy(), &dsn()).unwrap();
        assert_eq!(reports.len(), 1);
        let report = String::from_utf8(reports.into_iter().next().unwrap()).unwrap();
        assert!(!report.contains("text/rfc822-headers"), "{report}");
        assert!(report.contains("Final-Recipient: rfc822; bob@example.test\r\n"));
    }

    #[test]
    fn malformed_original_headers_are_omitted_not_fatal() {
        let mut job = failed_job();
        job.payload = b"not a header block".to_vec();
        let reports = build_dsns(&job, 0, policy(), &dsn()).unwrap();
        assert_eq!(reports.len(), 1);
        let report = String::from_utf8(reports.into_iter().next().unwrap()).unwrap();
        assert!(!report.contains("text/rfc822-headers"), "{report}");
        assert!(report.contains("Final-Recipient: rfc822; bob@example.test\r\n"));
    }

    #[test]
    fn enqueue_publishes_pending_dsn_jobs_and_is_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let job = failed_job();
        let first = enqueue_dsns(&spool, &job, 1_700_000_000, policy(), &dsn()).unwrap();
        assert_eq!(
            first,
            DsnSummary {
                generated: 1,
                enqueued: 1,
                duplicates: 0
            }
        );
        let listing = spool.list(10).unwrap();
        assert_eq!(listing.jobs.len(), 1);
        let (_, dsn_job) = &listing.jobs[0];
        assert_eq!(dsn_job.sender, "<>");
        assert!(
            build_dsns(dsn_job, u64::MAX, policy(), &dsn())
                .unwrap()
                .is_empty()
        );
        assert_eq!(dsn_job.recipients[0].address, "sender@example.org");
        assert_eq!(dsn_job.state(1_700_000_000, policy()), QueueState::Pending);
        assert!(dsn_job.id.starts_with("dsn-job-1-"));

        let second = enqueue_dsns(&spool, &job, 1_700_000_001, policy(), &dsn()).unwrap();
        assert_eq!(
            second,
            DsnSummary {
                generated: 1,
                enqueued: 0,
                duplicates: 1
            }
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 1);
    }

    #[test]
    fn dsns_for_our_srs_senders_go_to_the_original_sender() {
        let srs = crate::mx::SrsRewriter::new(
            crate::srs::Srs::new("secret-one-for-tests").unwrap(),
            "mx.example.test",
        );
        let dsn_policy = dsn().with_srs(Some(srs.clone()));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let mut job = failed_job();
        job.sender = srs.forward("user@example.org").unwrap();
        let summary = enqueue_dsns(&spool, &job, now, policy(), &dsn_policy).unwrap();
        assert_eq!(summary.enqueued, 1);
        let listing = spool.list(10).unwrap();
        let (_, dsn_job) = &listing.jobs[0];
        assert_eq!(dsn_job.recipients[0].address, "user@example.org");
        let report = String::from_utf8_lossy(&dsn_job.payload).into_owned();
        assert!(report.contains("To: <user@example.org>\r\n"), "{report}");

        // A forged address of ours that does not verify: nobody to tell.
        let mut forged = failed_job();
        forged.sender = "SRS0=AAAA=AA=example.org=user@mx.example.test".into();
        assert!(
            build_dsns(&forged, now, policy(), &dsn_policy)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn foreign_srs_sender_with_slash_gets_its_dsn() {
        // A foreign SRS hash (base64) has `/` in the local part.
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let mut job = failed_job();
        job.sender = "SRS0=ab/c=XY=example.org=user@mx.example.test".into();
        let summary = enqueue_dsns(&spool, &job, 1_700_000_000, policy(), &dsn()).unwrap();
        assert_eq!(summary.generated, 1);
        assert_eq!(summary.enqueued, 1);
        let jobs = spool.list(10).unwrap().jobs;
        assert_eq!(jobs[0].1.recipients[0].address, job.sender);
    }

    #[test]
    fn dsns_to_foreign_domains_carry_no_original_headers() {
        let hosted = |domain: &str| domain == "example.org";
        let local = dsn().with_local_domains(Some(std::sync::Arc::new(hosted)));
        let report = String::from_utf8(
            build_dsns(&failed_job(), 0, policy(), &local)
                .unwrap()
                .remove(0),
        )
        .unwrap();
        assert!(report.contains("text/rfc822-headers"), "{report}");

        let mut forged = failed_job();
        forged.sender = "victim@elsewhere.example".into();
        let report =
            String::from_utf8(build_dsns(&forged, 0, policy(), &local).unwrap().remove(0)).unwrap();
        assert!(!report.contains("text/rfc822-headers"), "{report}");
        assert!(!report.contains("Subject: original"), "{report}");
        assert!(report.contains("Final-Recipient: rfc822; bob@example.test\r\n"));
    }

    #[test]
    fn delay_dsns_report_open_recipients_once_per_id() {
        let mut job = failed_job();
        job.recipients[1].outcome = RecipientOutcome::Deferred;
        job.recipients[1].status = Some("451 4.4.1 try later".into());
        job.attempts = 1;
        let reports = build_delay_dsns(&job, 0, &dsn()).unwrap();
        assert_eq!(reports.len(), 1);
        let report = String::from_utf8(reports[0].clone()).unwrap();
        assert!(report.contains("Action: delayed\r\n"), "{report}");
        assert!(report.contains("Status: 4.4.7\r\n"), "{report}");
        assert!(report.contains("Final-Recipient: rfc822; bob@example.test\r\n"));
        assert!(!report.contains("X-Failed-Recipients"), "{report}");
        assert!(report.contains("Subject: Delayed Mail"), "{report}");

        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let first = enqueue_delay_dsns(&spool, &job, 0, policy(), &dsn()).unwrap();
        assert_eq!(first.enqueued, 1);
        let listing = spool.list(10).unwrap();
        assert!(listing.jobs[0].1.id.starts_with("delay-job-1-"));
        assert_eq!(listing.jobs[0].1.sender, "<>");

        // Hosted return addresses only; final DSNs still go to foreign senders.
        let local =
            dsn().with_local_domains(Some(std::sync::Arc::new(|d: &str| d == "example.org")));
        assert_eq!(build_delay_dsns(&job, 0, &local).unwrap().len(), 1);
        job.sender = "someone@elsewhere.example".into();
        assert!(build_delay_dsns(&job, 0, &local).unwrap().is_empty());
        job.recipients[1].outcome = RecipientOutcome::Failed;
        assert!(!build_dsns(&job, 0, policy(), &local).unwrap().is_empty());

        job.sender = "<>".into();
        assert!(build_delay_dsns(&job, 0, &dsn()).unwrap().is_empty());
    }

    #[test]
    fn policy_and_queue_errors_are_reported() {
        for bad in [
            DsnPolicy {
                reporting_mta: String::new(),
                ..dsn()
            },
            DsnPolicy {
                postmaster: "no-at".into(),
                ..dsn()
            },
            DsnPolicy {
                max_original_headers: MAX_ORIGINAL_HEADERS + 1,
                ..dsn()
            },
            DsnPolicy {
                bounce_limits: BounceLimits {
                    max_message_bytes: 1,
                    ..BounceLimits::default()
                },
                ..dsn()
            },
        ] {
            assert_eq!(bad.validate(), Err(DsnError::InvalidPolicy));
            assert_eq!(
                build_dsns(&failed_job(), 0, policy(), &bad),
                Err(DsnError::InvalidPolicy)
            );
        }
        // The renderer rejects an invalid reporting hostname.
        let bad_host = DsnPolicy::new("bad host", "postmaster@example.org");
        assert_eq!(
            build_dsns(&failed_job(), 0, policy(), &bad_host),
            Err(DsnError::Render)
        );
    }

    #[test]
    fn dsn_job_id_hashes_full_job_id_and_lowercased_recipient() {
        let a = format!("{}-one", "x".repeat(95));
        let b = format!("{}-two", "x".repeat(95));
        assert_ne!(
            dsn_job_id("dsn", &a, "Alice@Example.test"),
            dsn_job_id("dsn", &b, "alice@example.test")
        );
        assert_eq!(
            dsn_job_id("dsn", &a, "Alice@Example.test"),
            dsn_job_id("dsn", &a, "alice@example.test")
        );
    }
}
