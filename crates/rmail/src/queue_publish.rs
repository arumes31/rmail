//! Bounded acceptance publisher seam.
//!
//! Turns a validated SMTP acceptance context into one durable [`QueueJob`] and
//! publishes it atomically through [`QueueSpool`]. Recipients are validated and
//! de-duplicated case-insensitively, the envelope sender may be the null
//! reverse-path `<>`, and a repeated publication with the same id is reported
//! as `AlreadyExists` only when the content is identical (otherwise it is a
//! conflict, never an overwrite).
//!
//! No SMTP dialogue or final-250 decision happens here; the acceptance path
//! calls this seam once it has accepted responsibility.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::queue_spool::{
    MAX_RECIPIENTS, QueueError, QueueJob, QueuePolicy, QueueSpool, RecipientState,
};

static JOB_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    InvalidPolicy,
    InvalidJobId,
    InvalidSender,
    InvalidRecipient,
    NoRecipients,
    TooManyRecipients,
    Conflict,
    Queue(QueueError),
}

impl fmt::Display for PublishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "invalid queue policy",
            Self::InvalidJobId => "invalid queue job id",
            Self::InvalidSender => "invalid envelope sender",
            Self::InvalidRecipient => "invalid envelope recipient",
            Self::NoRecipients => "no envelope recipients",
            Self::TooManyRecipients => "too many envelope recipients",
            Self::Conflict => "queue job id already exists with different content",
            Self::Queue(error) => match error {
                QueueError::InvalidPolicy => "invalid queue policy",
                QueueError::InvalidId => "invalid queue job id",
                QueueError::InvalidAddress => "invalid queue address",
                QueueError::InvalidStatus => "invalid queue status",
                QueueError::InvalidJob => "invalid queue job",
                QueueError::TooManyRecipients => "too many queue recipients",
                QueueError::TooLarge => "queue job exceeds the size limit",
                QueueError::Corrupt => "corrupt queue job",
                QueueError::Conflict => "queue job conflict",
                QueueError::InvalidRoot => "invalid queue root",
                QueueError::Io => "queue I/O failed",
            },
        })
    }
}

impl std::error::Error for PublishError {}

pub struct AcceptanceContext<'a> {
    /// Stable idempotency key for this acceptance (for example a spool id
    /// generated once per SMTP transaction).
    pub job_id: &'a str,
    /// Envelope sender, or `<>` for the null reverse-path.
    pub envelope_from: &'a str,
    pub recipients: &'a [String],
    pub payload: &'a [u8],
    pub received_at: u64,
    /// Submitting mailbox of a scheduled send ([`QueueJob::owner`]).
    pub owner: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Published {
        id: String,
        recipients: usize,
    },
    /// The same id and identical content were already published.
    AlreadyExists {
        id: String,
    },
}

/// Validate, build and atomically publish one accepted message.
pub fn publish(
    spool: &QueueSpool,
    context: &AcceptanceContext<'_>,
    policy: QueuePolicy,
) -> Result<PublishOutcome, PublishError> {
    policy.validate().map_err(|_| PublishError::InvalidPolicy)?;
    if context.recipients.is_empty() {
        return Err(PublishError::NoRecipients);
    }
    if context.recipients.len() > MAX_RECIPIENTS {
        return Err(PublishError::TooManyRecipients);
    }
    let mut unique = Vec::new();
    let mut seen = BTreeSet::new();
    for address in context.recipients {
        let recipient =
            RecipientState::new(address.clone()).map_err(|_| PublishError::InvalidRecipient)?;
        let key = address.trim().to_ascii_lowercase();
        if seen.insert(key) {
            unique.push(recipient);
        }
    }
    if unique.is_empty() {
        return Err(PublishError::NoRecipients);
    }
    let mut job = QueueJob::new(
        context.job_id,
        context.envelope_from,
        unique,
        context.payload.to_vec(),
        context.received_at,
        policy,
    )
    .map_err(|error| match error {
        QueueError::InvalidId => PublishError::InvalidJobId,
        QueueError::InvalidAddress => PublishError::InvalidSender,
        QueueError::TooManyRecipients => PublishError::TooManyRecipients,
        other => PublishError::Queue(other),
    })?;
    job.owner = context.owner.map(str::to_owned);
    match spool.publish(&job) {
        Ok(_) => Ok(PublishOutcome::Published {
            id: job.id.clone(),
            recipients: job.recipients.len(),
        }),
        Err(QueueError::Conflict) => {
            let existing = spool.load(context.job_id).map_err(PublishError::Queue)?;
            if identical(&existing, &job) {
                Ok(PublishOutcome::AlreadyExists { id: job.id.clone() })
            } else {
                Err(PublishError::Conflict)
            }
        }
        Err(error) => Err(PublishError::Queue(error)),
    }
}

fn identical(a: &QueueJob, b: &QueueJob) -> bool {
    a.sender == b.sender
        && a.payload == b.payload
        && normalized_recipients(a) == normalized_recipients(b)
}

fn normalized_recipients(job: &QueueJob) -> Vec<String> {
    let mut recipients: Vec<String> = job
        .recipients
        .iter()
        .map(|recipient| recipient.address.trim().to_ascii_lowercase())
        .collect();
    recipients.sort_unstable();
    recipients
}

/// A unique, filename-safe id for one acceptance. Callers that need retry
/// idempotency should generate the id before the acceptance decision and reuse
/// it for every publication attempt.
pub fn generate_job_id(now: SystemTime) -> String {
    let duration = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let counter = JOB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nonce = crate::util::random_hex(4).unwrap_or_default();
    format!(
        "{}.{}.{}.{}.{}",
        duration.as_secs(),
        duration.subsec_nanos(),
        std::process::id(),
        counter,
        nonce
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue_spool::{QueueState, RecipientOutcome};
    use std::time::Duration;

    fn spool() -> (tempfile::TempDir, QueueSpool) {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        (root, spool)
    }

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    fn context<'a>(
        id: &'a str,
        recipients: &'a [String],
        payload: &'a [u8],
    ) -> AcceptanceContext<'a> {
        AcceptanceContext {
            job_id: id,
            envelope_from: "sender@example.org",
            recipients,
            payload,
            received_at: 10,
            owner: None,
        }
    }

    #[test]
    fn publishes_a_pending_job_and_deduplicates_recipients() {
        let (_root, spool) = spool();
        let recipients = vec![
            "alice@example.test".to_owned(),
            "Alice@Example.TEST".to_owned(),
            "bob@example.test".to_owned(),
        ];
        let outcome = publish(
            &spool,
            &context("job-1", &recipients, b"Subject: x\r\n\r\nbody\r\n"),
            policy(),
        )
        .unwrap();
        assert_eq!(
            outcome,
            PublishOutcome::Published {
                id: "job-1".into(),
                recipients: 2
            }
        );
        let job = spool.load("job-1").unwrap();
        assert_eq!(job.sender, "sender@example.org");
        assert_eq!(job.recipients.len(), 2);
        assert_eq!(job.recipients[0].address, "alice@example.test");
        assert_eq!(job.recipients[1].address, "bob@example.test");
        assert_eq!(job.recipients[0].outcome, RecipientOutcome::Pending);
        assert_eq!(job.state(10, policy()), QueueState::Pending);
        assert_eq!(job.expires_at, 110);
        assert_eq!(job.payload, b"Subject: x\r\n\r\nbody\r\n");
    }

    #[test]
    fn republishing_the_same_content_is_idempotent_but_different_content_conflicts() {
        let (_root, spool) = spool();
        let recipients = vec!["alice@example.test".to_owned()];
        let first = context("job-1", &recipients, b"payload");
        publish(&spool, &first, policy()).unwrap();
        assert_eq!(
            publish(&spool, &first, policy()).unwrap(),
            PublishOutcome::AlreadyExists { id: "job-1".into() }
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 1);

        let changed = AcceptanceContext {
            payload: b"other",
            ..context("job-1", &recipients, b"payload")
        };
        assert_eq!(
            publish(&spool, &changed, policy()),
            Err(PublishError::Conflict)
        );
        assert_eq!(spool.load("job-1").unwrap().payload, b"payload");
    }

    #[test]
    fn null_reverse_path_is_accepted() {
        let (_root, spool) = spool();
        let recipients = vec!["alice@example.test".to_owned()];
        let context = AcceptanceContext {
            envelope_from: "<>",
            ..context("dsn-1", &recipients, b"dsn payload")
        };
        publish(&spool, &context, policy()).unwrap();
        assert_eq!(spool.load("dsn-1").unwrap().sender, "<>");
    }

    #[test]
    fn invalid_contexts_fail_closed() {
        let (_root, spool) = spool();
        let recipients = vec!["alice@example.test".to_owned()];
        assert_eq!(
            publish(&spool, &context("../bad", &recipients, b"x"), policy()),
            Err(PublishError::InvalidJobId)
        );
        assert_eq!(
            publish(&spool, &context("", &recipients, b"x"), policy()),
            Err(PublishError::InvalidJobId)
        );
        let empty: Vec<String> = Vec::new();
        assert_eq!(
            publish(&spool, &context("empty", &empty, b"x"), policy()),
            Err(PublishError::NoRecipients)
        );
        let invalid = vec!["no-at".to_owned()];
        assert_eq!(
            publish(&spool, &context("invalid", &invalid, b"x"), policy()),
            Err(PublishError::InvalidRecipient)
        );
        let bad_sender = AcceptanceContext {
            envelope_from: "bad sender",
            ..context("bad-sender", &recipients, b"x")
        };
        assert_eq!(
            publish(&spool, &bad_sender, policy()),
            Err(PublishError::InvalidSender)
        );
        let many: Vec<String> = (0..=MAX_RECIPIENTS)
            .map(|index| format!("u{index}@example.test"))
            .collect();
        assert_eq!(
            publish(&spool, &context("many", &many, b"x"), policy()),
            Err(PublishError::TooManyRecipients)
        );
        assert_eq!(
            publish(
                &spool,
                &context("policy", &recipients, b"x"),
                QueuePolicy {
                    base_retry_secs: 0,
                    ..policy()
                }
            ),
            Err(PublishError::InvalidPolicy)
        );
        assert_eq!(spool.list(10).unwrap().jobs.len(), 0);
    }

    #[test]
    fn generated_ids_are_safe_unique_and_accepted() {
        let first = generate_job_id(UNIX_EPOCH + Duration::from_secs(1));
        let second = generate_job_id(UNIX_EPOCH + Duration::from_secs(1));
        assert_ne!(first, second);
        assert!(first.len() <= 128);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
        );
        let job = QueueJob::new(
            first,
            "sender@example.org",
            vec![RecipientState::new("alice@example.test").unwrap()],
            b"x".to_vec(),
            0,
            policy(),
        )
        .unwrap();
        assert_eq!(job.sender, "sender@example.org");
    }
}
