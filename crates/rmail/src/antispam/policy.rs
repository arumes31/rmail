//! Pure decision policy for the local antispam pipeline.
//!
//! [`decide`] combines the classifier probabilities, a bounded heuristic delta
//! and an optional CPU-LLM answer into one [`Verdict`]. It performs no I/O,
//! retains no message content, and never turns invalid input into `Clean`.

use std::fmt;

use super::heuristics::HeuristicReport;
use super::llm::LlmAnswer;
use super::{Thresholds, Tier, UnavailableReason, Verdict};

/// Weight of the heuristic-adjusted classifier score.
const CLASSIFIER_WEIGHT: f32 = 0.70;
/// Weight of the CPU-LLM score.
const LLM_WEIGHT: f32 = 0.30;
/// LLM spam score at risk level zero.
const LLM_SPAM_BASE: f32 = 0.55;
/// LLM score of every "not spam" answer.
const LLM_CLEAN_BASE: f32 = 0.45;
/// LLM score step per risk level.
const LLM_RISK_STEP: f32 = 0.15;
/// Highest risk level understood by the protocol.
const LLM_MAX_RISK: u8 = 3;
/// Phishing floor when the LLM reports phishing.
const LLM_PHISHING_FLOOR: f32 = 0.90;
/// Phishing ceiling when the LLM reports no phishing.
const LLM_PHISHING_CEILING: f32 = 0.70;

/// Inputs for one policy decision.
///
/// Probabilities are validated in `[0.0, 1.0]` by [`decide`]; non-finite or
/// out-of-range values are rejected instead of being coerced to a score.
#[derive(Clone, Copy, Debug)]
pub struct PolicyInput<'a> {
    pub thresholds: &'a Thresholds,
    pub heuristics: &'a HeuristicReport,
    pub spam: f32,
    pub phishing: f32,
    pub llm: Option<&'a LlmAnswer>,
}

/// A policy input that cannot be scored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A probability, delta, weight or threshold was not finite.
    InvalidInput,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid antispam policy input",
        })
    }
}

impl std::error::Error for PolicyError {}

/// Whether the uncertain band requires the CPU-LLM review.
///
/// The band is inclusive at both ends. A non-finite classifier probability
/// returns `true`; the caller rejects it later, and skipping the LLM must not
/// hide a malformed answer.
pub fn needs_llm(thresholds: &Thresholds, spam: f32, phishing: f32) -> bool {
    if !spam.is_finite() || !phishing.is_finite() {
        return true;
    }
    // A score already above the gray band and at/above its quarantine
    // threshold is a confident tier-1 result. Tier 2 must not clear it just
    // because the *other* question happens to be in the gray band.
    if spam > thresholds.gray_high && spam >= thresholds.spam {
        return false;
    }
    if phishing > thresholds.gray_high && phishing >= thresholds.phishing {
        return false;
    }
    in_gray_band(thresholds, spam) || in_gray_band(thresholds, phishing)
}

fn in_gray_band(thresholds: &Thresholds, value: f32) -> bool {
    (thresholds.gray_low..=thresholds.gray_high).contains(&value)
}

/// Turn classifier evidence and an optional LLM answer into a verdict.
///
/// The heuristic delta adjusts the classifier spam score within `[0.0, 1.0]`.
/// The LLM, when present, contributes thirty percent of the combined score and
/// can move the phishing probability to its floor or ceiling. `Phishing` is
/// produced only by the phishing probability, never by the heuristic delta.
///
/// Non-finite input yields [`Verdict::Unavailable`] at the classifier tier: an
/// invalid answer is never reported as clean. Tier-1 transport failures are
/// produced by [`super::evaluate`], not here.
pub fn decide(input: PolicyInput<'_>) -> Verdict {
    if input.thresholds.validate().is_err() {
        return Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::InvalidAnswer,
        };
    }
    decide_scored(
        input.thresholds,
        input.heuristics.delta,
        input.spam,
        input.phishing,
        input.llm,
    )
}

/// Decision core without the snapshot-derived heuristic report.
///
/// Keeping the score inputs explicit makes the policy testable without a
/// message snapshot; [`decide`] is the public adapter.
fn decide_scored(
    thresholds: &Thresholds,
    heuristic_delta: f32,
    spam: f32,
    phishing: f32,
    llm: Option<&LlmAnswer>,
) -> Verdict {
    let Ok(prepared) = prepare(thresholds, heuristic_delta, spam, phishing) else {
        return invalid_answer();
    };
    classify(prepared, llm)
}

#[derive(Clone, Copy, Debug)]
struct Prepared {
    adjusted_spam: f32,
    phishing: f32,
    suspect: f32,
    spam: f32,
    phishing_threshold: f32,
}

/// Validate, clamp and adjust the numeric policy inputs.
fn prepare(
    thresholds: &Thresholds,
    heuristic_delta: f32,
    spam: f32,
    phishing: f32,
) -> Result<Prepared, PolicyError> {
    let spam = unit(spam)?;
    let phishing = unit(phishing)?;
    let delta = finite(heuristic_delta)?;
    let weight = finite(thresholds.heuristic_weight)?;
    let adjusted_spam = clamp01(spam + delta * weight)?;
    Ok(Prepared {
        adjusted_spam,
        phishing,
        suspect: finite(thresholds.suspect)?,
        spam: finite(thresholds.spam)?,
        phishing_threshold: finite(thresholds.phishing)?,
    })
}

fn classify(prepared: Prepared, llm: Option<&LlmAnswer>) -> Verdict {
    let (combined, phishing) = match llm {
        Some(answer) => (
            combined_score(prepared.adjusted_spam, llm_spam_score(answer)),
            llm_phishing_score(
                prepared.phishing,
                answer.is_phishing,
                prepared.phishing_threshold,
            ),
        ),
        None => (prepared.adjusted_spam, prepared.phishing),
    };

    if phishing >= prepared.phishing_threshold {
        Verdict::Phishing
    } else {
        // A confident phishing score that misses the phishing threshold still
        // lifts the ordinary spam and suspect bands. The heuristic delta can
        // never reach `Phishing` because it only feeds `combined`.
        let score = combined.max(phishing);
        if score >= prepared.spam {
            Verdict::Spam
        } else if score >= prepared.suspect {
            Verdict::Suspect
        } else {
            Verdict::Clean
        }
    }
}

fn combined_score(adjusted_spam: f32, llm_spam: f32) -> f32 {
    CLASSIFIER_WEIGHT * adjusted_spam + LLM_WEIGHT * llm_spam
}

/// Map an LLM answer to a spam score in `[0.0, 1.0]`.
fn llm_spam_score(answer: &LlmAnswer) -> f32 {
    let risk = f32::from(answer.risk.min(LLM_MAX_RISK));
    if answer.is_spam {
        (LLM_SPAM_BASE + LLM_RISK_STEP * risk).min(1.0)
    } else {
        // Risk is "0 benign .. 3 severe" in the prompt, so it must never make a
        // "not spam" answer clear harder: a contradictory "not spam, severe
        // risk" (or one steered by text in the message) scores like any other
        // "not spam" answer.
        LLM_CLEAN_BASE
    }
}

fn llm_phishing_score(phishing: f32, is_phishing: bool, threshold: f32) -> f32 {
    if is_phishing {
        phishing.max(LLM_PHISHING_FLOOR.max(threshold))
    } else {
        phishing.min(LLM_PHISHING_CEILING)
    }
}

/// Clamp a finite value to `[0.0, 1.0]`; reject NaN and infinities.
fn clamp01(value: f32) -> Result<f32, PolicyError> {
    if value.is_finite() {
        Ok(value.clamp(0.0, 1.0))
    } else {
        Err(PolicyError::InvalidInput)
    }
}

/// Reject caller-supplied probabilities outside the unit interval. Only the
/// internal heuristic adjustment is allowed to clamp; an out-of-range model
/// answer is an invalid answer, never a clean one.
fn unit(value: f32) -> Result<f32, PolicyError> {
    if value.is_finite() && (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err(PolicyError::InvalidInput)
    }
}

/// Reject NaN and infinities while leaving the value otherwise untouched.
fn finite(value: f32) -> Result<f32, PolicyError> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(PolicyError::InvalidInput)
    }
}

fn invalid_answer() -> Verdict {
    Verdict::Unavailable {
        tier: Tier::Classifier,
        reason: UnavailableReason::InvalidAnswer,
    }
}

#[cfg(test)]
mod tests {
    use super::super::llm::{LlmAnswer, ReasonCode};
    use super::*;

    fn llm(is_spam: bool, is_phishing: bool, risk: u8) -> LlmAnswer {
        LlmAnswer {
            is_spam,
            is_phishing,
            risk,
            reason: ReasonCode::None,
        }
    }

    fn decide_default(spam: f32, phishing: f32) -> Verdict {
        decide_scored(&Thresholds::default(), 0.0, spam, phishing, None)
    }

    fn decide_with_delta(spam: f32, delta: f32) -> Verdict {
        decide_scored(&Thresholds::default(), delta, spam, 0.0, None)
    }

    fn decide_with_llm(spam: f32, phishing: f32, answer: &LlmAnswer) -> Verdict {
        decide_scored(&Thresholds::default(), 0.0, spam, phishing, Some(answer))
    }

    fn invalid() -> Verdict {
        Verdict::Unavailable {
            tier: Tier::Classifier,
            reason: UnavailableReason::InvalidAnswer,
        }
    }

    fn assert_close(actual: f32, expected: f32) {
        let difference = (actual - expected).abs();
        assert!(
            difference <= 1e-6,
            "expected {expected}, got {actual} (difference {difference})"
        );
    }

    #[test]
    fn clean_below_suspect() {
        assert_eq!(decide_default(0.0, 0.0), Verdict::Clean);
        assert_eq!(decide_default(0.34, 0.0), Verdict::Clean);
    }

    #[test]
    fn suspect_band() {
        assert_eq!(decide_default(0.40, 0.0), Verdict::Suspect);
        assert_eq!(decide_default(0.64, 0.0), Verdict::Suspect);
    }

    #[test]
    fn spam_band() {
        assert_eq!(decide_default(0.66, 0.0), Verdict::Spam);
        assert_eq!(decide_default(0.89, 0.0), Verdict::Spam);
    }

    #[test]
    fn phishing_requires_a_phishing_probability() {
        assert_eq!(decide_default(0.0, 0.95), Verdict::Phishing);
        assert_eq!(decide_default(1.0, 0.0), Verdict::Spam);
    }

    #[test]
    fn thresholds_are_inclusive() {
        assert_eq!(decide_default(0.35, 0.0), Verdict::Suspect);
        assert_eq!(decide_default(0.65, 0.0), Verdict::Spam);
        assert_eq!(decide_default(0.0, 0.90), Verdict::Phishing);
    }

    #[test]
    fn high_phishing_below_threshold_is_at_least_spam() {
        assert_eq!(decide_default(0.0, 0.65), Verdict::Spam);
        assert_eq!(decide_default(0.0, 0.89), Verdict::Spam);
        assert_eq!(decide_default(0.0, 0.35), Verdict::Suspect);
        assert_eq!(decide_default(0.0, 0.34), Verdict::Clean);
    }

    #[test]
    fn heuristic_delta_moves_across_one_boundary() {
        assert_eq!(decide_with_delta(0.60, 0.0), Verdict::Suspect);
        assert_eq!(decide_with_delta(0.60, 1.0), Verdict::Spam);
        assert_eq!(decide_with_delta(0.70, -1.0), Verdict::Suspect);
        assert_eq!(decide_with_delta(0.70, -2.0), Verdict::Clean);
    }

    #[test]
    fn heuristics_cannot_fabricate_phishing() {
        // The delta saturates the spam score, but only a phishing probability
        // may cross the phishing threshold.
        assert_eq!(
            decide_scored(&Thresholds::default(), 5.0, 0.5, 0.5, None),
            Verdict::Spam
        );
    }

    #[test]
    fn llm_can_upgrade_to_spam() {
        let answer = llm(true, false, 3);
        assert_eq!(decide_default(0.55, 0.0), Verdict::Suspect);
        assert_eq!(decide_with_llm(0.55, 0.0, &answer), Verdict::Spam);
    }

    #[test]
    fn llm_can_downgrade_to_suspect() {
        let answer = llm(false, false, 0);
        assert_eq!(decide_default(0.70, 0.0), Verdict::Spam);
        assert_eq!(decide_with_llm(0.70, 0.0, &answer), Verdict::Suspect);
        // A "not spam" answer claiming severe risk clears no harder.
        assert_eq!(
            decide_with_llm(0.70, 0.0, &llm(false, false, 3)),
            Verdict::Suspect
        );
        assert_eq!(
            decide_with_llm(0.90, 0.0, &llm(false, false, 3)),
            Verdict::Spam
        );
    }

    #[test]
    fn llm_phishing_floor() {
        let answer = llm(false, true, 0);
        assert_eq!(decide_default(0.10, 0.40), Verdict::Suspect);
        assert_eq!(decide_with_llm(0.10, 0.40, &answer), Verdict::Phishing);
        // Even with a raised phishing threshold (0.98), an LLM phishing hit holds.
        let strict = Thresholds {
            phishing: 0.98,
            ..Thresholds::default()
        };
        let report = HeuristicReport {
            signals: crate::antispam::heuristics::HeuristicSignals::default(),
            delta: 0.0,
            reasons: Vec::new(),
        };
        assert_eq!(
            decide(PolicyInput {
                thresholds: &strict,
                heuristics: &report,
                spam: 0.10,
                phishing: 0.40,
                llm: Some(&answer),
            }),
            Verdict::Phishing
        );
    }

    #[test]
    fn llm_can_clear_phishing() {
        let answer = llm(false, false, 3);
        assert_eq!(decide_default(0.10, 0.95), Verdict::Phishing);
        assert_eq!(decide_with_llm(0.10, 0.95, &answer), Verdict::Spam);
    }

    #[test]
    fn without_llm_the_classifier_score_is_used_directly() {
        assert_eq!(decide_default(0.65, 0.0), Verdict::Spam);
        assert_eq!(decide_default(0.649, 0.0), Verdict::Suspect);
        assert_eq!(decide_default(0.0, 0.90), Verdict::Phishing);
    }

    #[test]
    fn invalid_threshold_order_is_unavailable() {
        let thresholds = Thresholds {
            suspect: 0.90,
            ..Thresholds::default()
        };
        let report = HeuristicReport {
            signals: crate::antispam::heuristics::HeuristicSignals::default(),
            delta: 0.0,
            reasons: Vec::new(),
        };
        let verdict = decide(PolicyInput {
            thresholds: &thresholds,
            heuristics: &report,
            spam: 0.50,
            phishing: 0.0,
            llm: None,
        });
        assert_eq!(verdict, invalid());
    }

    #[test]
    fn confident_scores_are_not_reviewed_by_the_llm() {
        let thresholds = Thresholds::default();
        assert!(!needs_llm(&thresholds, 1.0, 0.50));
        assert!(!needs_llm(&thresholds, 0.50, 0.95));
        assert!(needs_llm(&thresholds, 0.50, 0.50));
    }

    #[test]
    fn probabilities_outside_unit_interval_are_unavailable() {
        assert_eq!(decide_default(1.5, 0.0), invalid());
        assert_eq!(decide_default(-1.5, 0.0), invalid());
        assert_eq!(decide_default(0.0, 2.0), invalid());
        assert_eq!(decide_default(0.0, -2.0), invalid());
    }

    #[test]
    fn non_finite_probabilities_are_unavailable() {
        assert_eq!(decide_default(f32::NAN, 0.0), invalid());
        assert_eq!(decide_default(f32::INFINITY, 0.0), invalid());
        assert_eq!(decide_default(f32::NEG_INFINITY, 0.0), invalid());
        assert_eq!(decide_default(0.0, f32::NAN), invalid());
        assert_eq!(decide_default(0.0, f32::INFINITY), invalid());
        assert_eq!(decide_default(0.0, f32::NEG_INFINITY), invalid());
    }

    #[test]
    fn non_finite_delta_is_unavailable() {
        assert_eq!(decide_with_delta(0.5, f32::NAN), invalid());
        assert_eq!(decide_with_delta(0.5, f32::INFINITY), invalid());
        assert_eq!(decide_with_delta(0.5, f32::NEG_INFINITY), invalid());
    }

    #[test]
    fn needs_llm_band_is_inclusive() {
        let thresholds = Thresholds::default();
        assert!(needs_llm(&thresholds, 0.35, 0.0));
        assert!(needs_llm(&thresholds, 0.65, 0.0));
        assert!(needs_llm(&thresholds, 0.0, 0.35));
        assert!(needs_llm(&thresholds, 0.0, 0.65));
        assert!(needs_llm(&thresholds, 0.50, 0.0));
        assert!(!needs_llm(&thresholds, 0.34, 0.0));
        assert!(!needs_llm(&thresholds, 0.66, 0.0));
        assert!(!needs_llm(&thresholds, 0.0, 0.34));
        assert!(!needs_llm(&thresholds, 0.0, 0.66));
        assert!(!needs_llm(&thresholds, 0.0, 0.0));
    }

    #[test]
    fn needs_llm_treats_non_finite_as_uncertain() {
        let thresholds = Thresholds::default();
        assert!(needs_llm(&thresholds, f32::NAN, 0.0));
        assert!(needs_llm(&thresholds, f32::INFINITY, 0.0));
        assert!(needs_llm(&thresholds, 0.0, f32::NEG_INFINITY));
    }

    #[test]
    fn combined_score_uses_documented_weights() {
        assert_eq!(combined_score(1.0, 0.0), 0.70);
        assert_eq!(combined_score(0.0, 1.0), 0.30);
        assert_eq!(
            combined_score(0.5, 0.7),
            CLASSIFIER_WEIGHT * 0.5 + LLM_WEIGHT * 0.7
        );
    }

    #[test]
    fn combined_formula_hits_the_threshold_exactly() {
        let answer = llm(true, false, 1);
        let adjusted = 0.5_f32;
        let combined = combined_score(adjusted, llm_spam_score(&answer));

        let mut thresholds = Thresholds {
            spam: combined,
            phishing: 0.99,
            ..Default::default()
        };
        assert_eq!(
            decide_scored(&thresholds, 0.0, adjusted, 0.0, Some(&answer)),
            Verdict::Spam
        );

        thresholds.spam = combined + 0.001;
        assert_eq!(
            decide_scored(&thresholds, 0.0, adjusted, 0.0, Some(&answer)),
            Verdict::Suspect
        );
    }

    #[test]
    fn llm_score_follows_risk_levels() {
        for (risk, spam_score, clean_score) in [
            (0, 0.55_f32, 0.45_f32),
            (1, 0.70, 0.45),
            (2, 0.85, 0.45),
            (3, 1.00, 0.45),
        ] {
            assert_close(llm_spam_score(&llm(true, false, risk)), spam_score);
            assert_close(llm_spam_score(&llm(false, false, risk)), clean_score);
        }
        assert_close(llm_spam_score(&llm(true, false, 255)), 1.0);
        assert_close(llm_spam_score(&llm(false, false, 255)), 0.45);
    }

    #[test]
    fn policy_error_display_is_stable() {
        assert_eq!(
            PolicyError::InvalidInput.to_string(),
            "invalid antispam policy input"
        );
    }
}
