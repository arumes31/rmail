//! A current sender-policy observation over one message owner and real grant.
//! Neither this report nor a HeaderCompletion authorizes DATA or queue commit.
use super::{
    SenderPolicyContext, SenderPolicySettings, SmtpAuthError, SmtpAuthGrant, SmtpAuthenticator,
};
use crate::{
    header_address::HeaderLimits,
    redirect_membership::{MatchError, matches_redirect},
    sender_normalization::{NormalizationError, javascript_lowercase},
    sender_policy::{self, AccountLookup, AliasLookup, PolicyDecision, PolicyInput, Rejection},
    submission::{
        HeaderSenderCandidate, SenderCandidateError, SenderHeaderState, SenderMessageInput,
    },
};
use tokio::time::{Instant, timeout_at};
#[cfg(test)]
pub(super) mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderPreflightOutcome {
    Policy(PolicyDecision),
    /// The source parser/first-object path cannot supply a mailbox comparison.
    /// The real hook dispatcher, not this report, determines its later effect.
    SourceHeaderFailure(SenderHeaderState),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderPreflightError {
    Auth(SmtpAuthError),
    MissingGrant,
    MissingPolicy,
    PolicyChanged,
    Candidate(SenderCandidateError),
    Normalization(NormalizationError),
    Matching(MatchError),
}
impl std::fmt::Display for SenderPreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sender preflight: {self:?}")
    }
}
impl std::error::Error for SenderPreflightError {}
impl From<SmtpAuthError> for SenderPreflightError {
    fn from(value: SmtpAuthError) -> Self {
        Self::Auth(value)
    }
}

/// Private construction binds metadata to the message borrow and one actual
/// account/policy/alias snapshot. It is not a reusable authorization token.
pub struct SenderPreflight<'a> {
    input: &'a SenderMessageInput,
    context: SenderPolicyContext,
    candidate: Option<HeaderSenderCandidate<'a>>,
    outcome: SenderPreflightOutcome,
}
impl SenderPreflight<'_> {
    pub fn input(&self) -> &SenderMessageInput {
        self.input
    }
    pub fn context(&self) -> &SenderPolicyContext {
        &self.context
    }
    pub fn candidate(&self) -> Option<&HeaderSenderCandidate<'_>> {
        self.candidate.as_ref()
    }
    pub fn outcome(&self) -> SenderPreflightOutcome {
        self.outcome
    }
}

impl SmtpAuthenticator {
    /// Revalidate the actual credential before reading effective sender settings.
    /// Early disabled/missing-header/source-failure paths do not invent parses
    /// or alias lookups. Alias-dependent decisions use one final fresh snapshot.
    pub async fn inspect_sender<'a>(
        &self,
        grant: &SmtpAuthGrant,
        input: &'a SenderMessageInput,
        limits: HeaderLimits,
    ) -> Result<SenderPreflight<'a>, SenderPreflightError> {
        let deadline = Instant::now() + self.policy.total_timeout;
        let result = timeout_at(
            deadline,
            self.inspect_sender_inner(grant, input, limits, deadline, std::future::ready(())),
        )
        .await
        .map_err(|_| SenderPreflightError::Auth(SmtpAuthError::Timeout))?;
        timely(result, deadline)
    }

    async fn inspect_sender_inner<'a, F>(
        &self,
        grant: &SmtpAuthGrant,
        input: &'a SenderMessageInput,
        limits: HeaderLimits,
        deadline: Instant,
        after_profile: F,
    ) -> Result<SenderPreflight<'a>, SenderPreflightError>
    where
        F: std::future::Future<Output = ()> + Send,
    {
        let first_result = self
            .read_sender_policy_context(grant, None)
            .await
            .map_err(SenderPreflightError::Auth);
        let first = timely(first_result, deadline)?.ok_or(SenderPreflightError::MissingGrant)?;
        let settings = first
            .settings()
            .ok_or(SenderPreflightError::MissingPolicy)?;
        if !settings.enabled() {
            return Ok(SenderPreflight {
                input,
                context: first,
                candidate: None,
                outcome: SenderPreflightOutcome::Policy(PolicyDecision::Skip),
            });
        }
        // Private deterministic interleaving point, as in authentication's
        // post-hash check. The production monomorphization supplies Ready(()).
        after_profile.await;
        checkpoint(deadline)?;
        let candidate = make_candidate(input, limits, deadline)?;
        let early = match candidate.header_state() {
            SenderHeaderState::Missing => Some(SenderPreflightOutcome::Policy(
                PolicyDecision::Rejected(Rejection::MissingHeader),
            )),
            SenderHeaderState::ParseFailure(_) | SenderHeaderState::FirstGroup => Some(
                SenderPreflightOutcome::SourceHeaderFailure(candidate.header_state()),
            ),
            SenderHeaderState::Mailbox => None,
        };
        if let Some(outcome) = early {
            return Ok(SenderPreflight {
                input,
                context: first,
                candidate: Some(candidate),
                outcome,
            });
        }
        let decision = timely(evaluate(&first, &candidate, AliasLookup::Pending), deadline)?;
        if decision != PolicyDecision::NeedAliases {
            return Ok(SenderPreflight {
                input,
                context: first,
                candidate: Some(candidate),
                outcome: SenderPreflightOutcome::Policy(decision),
            });
        }
        let final_result = self
            .read_sender_policy_context(grant, candidate.envelope_comparison())
            .await
            .map_err(SenderPreflightError::Auth);
        let final_context =
            timely(final_result, deadline)?.ok_or(SenderPreflightError::MissingGrant)?;
        let final_settings = final_context
            .settings()
            .ok_or(SenderPreflightError::MissingPolicy)?;
        if !same_settings(settings, final_settings) {
            return Err(SenderPreflightError::PolicyChanged);
        }
        // Account changes need not change the policy version. Re-evaluate the
        // complete final snapshot before any potentially irrelevant list work.
        let mut decision = timely(
            evaluate(&final_context, &candidate, AliasLookup::Pending),
            deadline,
        )?;
        if decision == PolicyDecision::NeedAliases {
            let login = timely(
                javascript_lowercase(final_context.account().address())
                    .map_err(SenderPreflightError::Normalization),
                deadline,
            )?;
            let allowed = if final_context.alias_address() == candidate.envelope_comparison() {
                timely(
                    matches_redirect(
                        final_context.alias_redirect(),
                        &login,
                        final_settings.alias_profile(),
                    )
                    .map_err(SenderPreflightError::Matching),
                    deadline,
                )?
            } else {
                false
            };
            decision = timely(
                evaluate(
                    &final_context,
                    &candidate,
                    AliasLookup::Resolved {
                        sender_allowed: allowed,
                    },
                ),
                deadline,
            )?;
        }
        checkpoint(deadline)?;
        Ok(SenderPreflight {
            input,
            context: final_context,
            candidate: Some(candidate),
            outcome: SenderPreflightOutcome::Policy(decision),
        })
    }
}

fn make_candidate(
    input: &SenderMessageInput,
    limits: HeaderLimits,
    deadline: Instant,
) -> Result<HeaderSenderCandidate<'_>, SenderPreflightError> {
    let candidate = input
        .sender_candidate(limits)
        .map_err(SenderPreflightError::Candidate);
    timely(candidate, deadline)
}

// A synchronous operation can finish with an error after its deadline; Tokio's
// timeout cannot preempt that Ready result. Check before propagating either arm.
fn timely<T>(
    result: Result<T, SenderPreflightError>,
    deadline: Instant,
) -> Result<T, SenderPreflightError> {
    checkpoint(deadline)?;
    result
}

fn checkpoint(deadline: Instant) -> Result<(), SenderPreflightError> {
    if Instant::now() >= deadline {
        Err(SenderPreflightError::Auth(SmtpAuthError::Timeout))
    } else {
        Ok(())
    }
}

fn same_settings(a: &SenderPolicySettings, b: &SenderPolicySettings) -> bool {
    a.enabled() == b.enabled()
        && a.version() == b.version()
        && a.source_key() == b.source_key()
        && a.address_profile() == b.address_profile()
        && a.alias_profile() == b.alias_profile()
}

fn evaluate(
    context: &SenderPolicyContext,
    candidate: &HeaderSenderCandidate<'_>,
    aliases: AliasLookup,
) -> Result<PolicyDecision, SenderPreflightError> {
    let login = javascript_lowercase(context.account().address())
        .map_err(SenderPreflightError::Normalization)?;
    Ok(sender_policy::evaluate(PolicyInput {
        enabled: context
            .settings()
            .ok_or(SenderPreflightError::MissingPolicy)?
            .enabled(),
        authenticated_login: Some(&login),
        envelope_sender: candidate.envelope_comparison(),
        header_sender: candidate.header_comparison(),
        account: AccountLookup::Found {
            disabled: context.account().disabled(),
            strict_from_disabled: context.account().strict_from_disabled(),
        },
        aliases,
    }))
}
