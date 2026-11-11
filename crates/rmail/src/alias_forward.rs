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

impl AliasForwarder for QueueForwarder {
    fn publish(
        &self,
        sender: Option<&str>,
        recipients: &[String],
        message: &[u8],
    ) -> Result<(), ForwardError> {
        if recipients.is_empty() || recipients.len() > 1_000 {
            return Err(ForwardError);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let id = crate::queue_publish::generate_job_id(SystemTime::now());
        let sender = sender.filter(|value| !value.is_empty()).unwrap_or("<>");
        let context = AcceptanceContext {
            job_id: &id,
            envelope_from: sender,
            recipients,
            payload: message,
            received_at: now,
        };
        publish(&self.spool, &context, self.policy)
            .map(|_| ())
            .map_err(|_| ForwardError)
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
