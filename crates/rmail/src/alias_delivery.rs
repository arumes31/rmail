//! Delivery planning for resolved aliases.
//!
//! [`crate::alias_resolver`] resolves mailbox, alias, catch-all and domain
//! forwarding entries. This module turns one resolution into a bounded delivery
//! plan and applies the forwarding capability explicitly:
//!
//! - local targets can be delivered now;
//! - external forwarding requires a publisher, which the current LMTP sink does
//!   not have, so a forward-only result fails closed **before** any write.
//!
//! No message content, I/O or queue publication happens here.

use std::fmt;

use crate::alias_resolver::{AliasError, AliasResolver};

pub const MAX_LOCAL_TARGETS: usize = 256;
pub const MAX_FORWARD_TARGETS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanLimits {
    pub max_local: usize,
    pub max_forward: usize,
}

impl Default for PlanLimits {
    fn default() -> Self {
        Self {
            max_local: 64,
            max_forward: 64,
        }
    }
}

impl PlanLimits {
    pub fn validate(self) -> Result<(), PlanError> {
        if !(1..=MAX_LOCAL_TARGETS).contains(&self.max_local)
            || !(1..=MAX_FORWARD_TARGETS).contains(&self.max_forward)
        {
            return Err(PlanError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forwarding {
    /// No queue publisher is wired; a forward-only resolution must fail closed.
    Unsupported,
    /// The caller can publish outbound copies.
    Allowed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryPlan {
    /// Deliver one copy to every local mailbox.
    Local(Vec<String>),
    /// Local copies plus outbound forwarding.
    Forward {
        local: Vec<String>,
        forward: Vec<String>,
    },
}

impl DeliveryPlan {
    pub fn local(&self) -> &[String] {
        match self {
            Self::Local(local) | Self::Forward { local, .. } => local,
        }
    }

    pub fn forward(&self) -> &[String] {
        match self {
            Self::Local(_) => &[],
            Self::Forward { forward, .. } => forward,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidLimits,
    UnknownRecipient,
    InvalidAlias,
    TooManyTargets,
    ForwardingUnavailable,
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid alias delivery plan limits",
            Self::UnknownRecipient => "recipient has no mailbox or alias",
            Self::InvalidAlias => "alias resolution failed",
            Self::TooManyTargets => "alias expansion exceeds its bound",
            Self::ForwardingUnavailable => "alias forwarding is not configured",
        })
    }
}

impl std::error::Error for PlanError {}

/// Resolve one recipient and apply the forwarding capability.
pub fn plan(
    resolver: &AliasResolver,
    address: &str,
    limits: PlanLimits,
    forwarding: Forwarding,
) -> Result<DeliveryPlan, PlanError> {
    limits.validate()?;
    let resolution = resolver
        .resolve(address)
        .map_err(|error| match error {
            AliasError::TooManyTargets => PlanError::TooManyTargets,
            _ => PlanError::InvalidAlias,
        })?
        .ok_or(PlanError::UnknownRecipient)?;
    if resolution.local.len() > limits.max_local || resolution.forward.len() > limits.max_forward {
        return Err(PlanError::TooManyTargets);
    }
    if resolution.forward.is_empty() {
        if resolution.local.is_empty() {
            return Err(PlanError::UnknownRecipient);
        }
        return Ok(DeliveryPlan::Local(resolution.local));
    }
    if forwarding == Forwarding::Unsupported {
        return Err(PlanError::ForwardingUnavailable);
    }
    Ok(DeliveryPlan::Forward {
        local: resolution.local,
        forward: resolution.forward,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alias_resolver::ResolverLimits;

    fn resolver() -> AliasResolver {
        let mut resolver = AliasResolver::new(ResolverLimits::default()).unwrap();
        resolver.add_mailbox("alice@example.test").unwrap();
        resolver.add_mailbox("bob@example.test").unwrap();
        resolver
            .add_alias(
                "team@example.test",
                &["alice@example.test".into(), "bob@example.test".into()],
            )
            .unwrap();
        resolver
            .add_alias("ext@example.test", &["outside@example.org".into()])
            .unwrap();
        resolver
            .add_catch_all("example.test", &["alice@example.test".into()])
            .unwrap();
        resolver
            .add_alias("loop-a@example.test", &["loop-b@example.test".into()])
            .unwrap();
        resolver
            .add_alias("loop-b@example.test", &["loop-a@example.test".into()])
            .unwrap();
        resolver
    }

    #[test]
    fn local_and_catch_all_plans_expand_in_order() {
        let resolver = resolver();
        assert_eq!(
            plan(
                &resolver,
                "team@example.test",
                PlanLimits::default(),
                Forwarding::Unsupported
            )
            .unwrap()
            .local(),
            &["alice@example.test", "bob@example.test"]
        );
        assert_eq!(
            plan(
                &resolver,
                "anyone@example.test",
                PlanLimits::default(),
                Forwarding::Unsupported
            )
            .unwrap()
            .local(),
            &["alice@example.test"]
        );
        assert_eq!(
            plan(
                &resolver,
                "alice@example.test",
                PlanLimits::default(),
                Forwarding::Unsupported
            )
            .unwrap()
            .local(),
            &["alice@example.test"]
        );
    }

    #[test]
    fn forwarding_requires_an_explicit_capability() {
        let resolver = resolver();
        assert_eq!(
            plan(
                &resolver,
                "ext@example.test",
                PlanLimits::default(),
                Forwarding::Unsupported
            ),
            Err(PlanError::ForwardingUnavailable)
        );
        assert_eq!(
            plan(
                &resolver,
                "ext@example.test",
                PlanLimits::default(),
                Forwarding::Allowed
            )
            .unwrap(),
            DeliveryPlan::Forward {
                local: Vec::new(),
                forward: vec!["outside@example.org".into()]
            }
        );
    }

    #[test]
    fn unknown_loops_and_bounds_fail_closed() {
        let resolver = resolver();
        assert_eq!(
            plan(
                &resolver,
                "missing@other.test",
                PlanLimits::default(),
                Forwarding::Unsupported
            ),
            Err(PlanError::UnknownRecipient)
        );
        assert_eq!(
            plan(
                &resolver,
                "loop-a@example.test",
                PlanLimits::default(),
                Forwarding::Unsupported
            ),
            Err(PlanError::InvalidAlias)
        );
        assert_eq!(
            plan(
                &resolver,
                "team@example.test",
                PlanLimits {
                    max_local: 1,
                    max_forward: 64
                },
                Forwarding::Unsupported
            ),
            Err(PlanError::TooManyTargets)
        );
        assert_eq!(
            PlanLimits {
                max_local: 0,
                ..PlanLimits::default()
            }
            .validate(),
            Err(PlanError::InvalidLimits)
        );
    }
}
