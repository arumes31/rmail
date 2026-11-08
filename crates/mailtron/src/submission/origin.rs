//! Actual selected AUTH origin, separate from a freely held password proof.
use super::ValidatedSelection;
use crate::{smtp_auth::SmtpAuthGrant, smtp_data::ConnectionIdentity};
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};

pub(crate) struct SubmissionStamp {
    live: AtomicBool,
    transport: ConnectionIdentity,
}
impl SubmissionStamp {
    pub(crate) fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire) && self.transport.is_live()
    }
}

#[cfg(test)]
impl SubmissionStamp {
    #[allow(dead_code)]
    pub(crate) fn test_live() -> Arc<Self> {
        Arc::new(Self {
            live: AtomicBool::new(true),
            transport: ConnectionIdentity::test_live(),
        })
    }
}

/// Private construction requires the actual successful SMTP AUTH finalizer's
/// selection. No public grant/bool constructor can manufacture this origin.
pub(crate) struct AuthenticatedSubmissionOrigin {
    grant: Arc<SmtpAuthGrant>,
    transport: ConnectionIdentity,
    stamp: Arc<SubmissionStamp>,
}
impl AuthenticatedSubmissionOrigin {
    pub(super) fn new(selection: &ValidatedSelection<SmtpAuthGrant>) -> Self {
        Self {
            grant: selection.grant.clone(),
            transport: selection.transport.clone(),
            stamp: Arc::new(SubmissionStamp {
                live: AtomicBool::new(true),
                transport: selection.transport.clone(),
            }),
        }
    }
    pub(crate) fn grant(&self) -> &SmtpAuthGrant {
        &self.grant
    }
    pub(crate) fn stamp(&self) -> Weak<SubmissionStamp> {
        Arc::downgrade(&self.stamp)
    }
    pub(crate) fn is_live(&self) -> bool {
        self.stamp.is_live()
    }
    pub(super) fn matches(
        &self,
        grant: &Arc<SmtpAuthGrant>,
        transport: &ConnectionIdentity,
    ) -> bool {
        self.is_live() && Arc::ptr_eq(&self.grant, grant) && self.transport.same_as(transport)
    }
    pub(super) fn revoke(&self) {
        self.stamp.live.store(false, Ordering::Release);
    }
}
impl Drop for AuthenticatedSubmissionOrigin {
    fn drop(&mut self) {
        self.revoke();
    }
}
