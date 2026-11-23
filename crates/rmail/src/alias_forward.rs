//! Queue-backed forwarding seam for resolved alias targets.
//!
//! [`crate::alias_delivery`] produces local and forward targets. The LMTP sink
//! cannot publish outbound mail itself; this module adapts the existing
//! acceptance publisher ([`crate::queue_publish`]) behind a small trait so the
//! sink can enqueue one durable job for the forwarded copies.
//!
//! Publication is at-least-once: the job is written before the caller reports
//! success, and a save retry can duplicate it. The queue worker owns delivery.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::queue_publish::{AcceptanceContext, publish};
use crate::queue_spool::{QueuePolicy, QueueSpool};

pub trait AliasForwarder: Send + Sync {
    /// Publish one job for `recipients`. `sender` is the accepted envelope
    /// sender, or `None` for the null reverse-path.
    fn publish(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
    ) -> Result<(), ForwardError>;

    /// Publish a scheduled send: held until `send_at` (its expiry counts from
    /// then) and owned by the submitting mailbox `owner`. Refused unless the
    /// forwarder is the durable queue.
    fn publish_scheduled(
        &self,
        _sender: Option<&str>,
        _recipients: &[String],
        _message: &[u8],
        _send_at: u64,
        _owner: &str,
    ) -> Result<(), ForwardError> {
        Err(ForwardError)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardError;

impl std::fmt::Display for ForwardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("alias forwarding is unavailable")
    }
}

impl std::error::Error for ForwardError {}

pub struct QueueForwarder {
    spool: QueueSpool,
    policy: QueuePolicy,
}

impl QueueForwarder {
    pub fn new(spool: QueueSpool, policy: QueuePolicy) -> Result<Self, ForwardError> {
        policy.validate().map_err(|_| ForwardError)?;
        Ok(Self { spool, policy })
    }
}

impl QueueForwarder {
    fn publish_at(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
        at: u64,
        owner: Option<&str>,
    ) -> Result<(), ForwardError> {
        if recipients.is_empty() || recipients.len() > 1_000 {
            return Err(ForwardError);
        }
        let id = crate::queue_publish::generate_job_id(SystemTime::now());
        let sender = sender.filter(|value| !value.is_empty()).unwrap_or("<>");
        let context = AcceptanceContext {
            job_id: &id,
            envelope_from: sender,
            recipients,
            payload: message,
            received_at: at,
            owner,
        };
        publish(&self.spool, &context, self.policy)
            .map(|_| ())
            .map_err(|_| ForwardError)
    }
}

impl AliasForwarder for QueueForwarder {
    fn publish(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
    ) -> Result<(), ForwardError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.publish_at(sender, recipients, message, now, None)
    }

    fn publish_scheduled(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
        send_at: u64,
        owner: &str,
    ) -> Result<(), ForwardError> {
        // A held job is one created in the future (`QueueJob::held`).
        self.publish_at(sender, recipients, message, send_at, Some(owner))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> QueuePolicy {
        QueuePolicy {
            base_retry_secs: 10,
            max_retry_secs: 40,
            max_attempts: 3,
            expiry_secs: 100,
        }
    }

    #[test]
    fn publishes_one_job_with_the_envelope_sender_and_recipients() {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let forwarder = QueueForwarder::new(spool.clone(), policy()).unwrap();
        let recipients = vec![
            "outside@example.org".to_owned(),
            "second@example.net".to_owned(),
        ];
        forwarder
            .publish(
                Some("sender@example.test"),
                &recipients,
                b"Subject: fwd\r\n\r\nbody\r\n",
            )
            .unwrap();
        let listing = spool.list(10).unwrap();
        assert_eq!(listing.jobs.len(), 1);
        let (_, job) = &listing.jobs[0];
        assert_eq!(job.sender, "sender@example.test");
        assert_eq!(
            job.recipients
                .iter()
                .map(|recipient| recipient.address.as_str())
                .collect::<Vec<_>>(),
            vec!["outside@example.org", "second@example.net"]
        );
        assert_eq!(job.payload, b"Subject: fwd\r\n\r\nbody\r\n");
    }

    #[test]
    fn scheduled_jobs_are_held_and_owned() {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let forwarder = QueueForwarder::new(spool.clone(), policy()).unwrap();
        forwarder
            .publish_scheduled(
                Some("alias@example.test"),
                &["outside@example.org".to_owned()],
                b"x",
                5_000_000_000,
                "alice@example.test",
            )
            .unwrap();
        let (_, job) = &spool.list(10).unwrap().jobs[0];
        assert_eq!(job.owner.as_deref(), Some("alice@example.test"));
        assert_eq!(job.next_attempt_at, 5_000_000_000);
        assert_eq!(job.expires_at, 5_000_000_000 + policy().expiry_secs);
        assert!(job.held(5_000_000_000 - 1));
    }

    #[test]
    fn null_sender_and_bounds_are_handled() {
        let root = tempfile::tempdir().unwrap();
        let spool = QueueSpool::create(root.path().join("queue")).unwrap();
        let forwarder = QueueForwarder::new(spool.clone(), policy()).unwrap();
        forwarder
            .publish(None, &["outside@example.org".to_owned()], b"x")
            .unwrap();
        let listing = spool.list(10).unwrap();
        assert_eq!(listing.jobs[0].1.sender, "<>");
        assert!(forwarder.publish(None, &[], b"x").is_err());
        let many: Vec<String> = (0..=1_000)
            .map(|index| format!("u{index}@example.org"))
            .collect();
        assert!(forwarder.publish(None, &many, b"x").is_err());
    }
}
