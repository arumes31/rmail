//! Jev-compatible `/v1/systemone` classifier wire protocol.
//!
//! A request carries the bounded message `state` together with a typed
//! question set; a response carries exactly one answer per question. Parsing is
//! strict about answer types and numeric ranges, and tolerant about additional
//! top-level fields so a newer local server can add metadata (`usage`,
//! `routing`, `action`, ...) without breaking mail flow.
//!
//! The default questions are the four binary `noul` signals plus one ordered
//! `score` for risk. The score levels are the criterion positions, so `risk`
//! uses `0 = benign`, `1 = low`, `2 = elevated`, `3 = high`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Hard cap for both the encoded request and the accepted response body.
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Longest model identifier retained from a response.
const MAX_MODEL_CHARS: usize = 128;
/// Accepted slack around the `0 ..= levels - 1` score range.
const SCORE_TOLERANCE: f64 = 1e-3;
/// A probability vector may drift from 1.0 by rounding, but not by more.
const PROBABILITY_SUM_MIN: f64 = 0.5;
const PROBABILITY_SUM_MAX: f64 = 1.5;

/// One typed classifier question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Question {
    /// A binary question answered with a probability.
    Noul { instructions: String },
    /// An ordered choice answered with a level index and a distribution.
    Score {
        instructions: String,
        criteria: Vec<String>,
    },
    /// A categorical choice answered with one criterion key and a distribution.
    Choice {
        instructions: String,
        criteria: BTreeMap<String, String>,
    },
}

impl Question {
    fn kind(&self) -> &'static str {
        match self {
            Self::Noul { .. } => "noul",
            Self::Score { .. } => "score",
            Self::Choice { .. } => "choice",
        }
    }
}

/// An ordered collection of questions, addressed by a stable id.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct QuestionSet {
    questions: BTreeMap<String, Question>,
}

impl QuestionSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a question, returning the previous one with the same id.
    pub fn insert(&mut self, id: impl Into<String>, question: Question) -> Option<Question> {
        self.questions.insert(id.into(), question)
    }

    pub fn len(&self) -> usize {
        self.questions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.questions.is_empty()
    }

    pub fn questions(&self) -> &BTreeMap<String, Question> {
        &self.questions
    }
}

/// The question set understood by the local spam classifier.
pub fn spam_questions() -> QuestionSet {
    let mut set = QuestionSet::new();
    set.insert(
        "is_spam",
        Question::Noul {
            instructions: "Is this message unsolicited bulk mail, a scam, or phishing rather than a genuine message the recipient asked for?".to_owned(),
        },
    );
    set.insert(
        "is_phishing",
        Question::Noul {
            instructions: "Is this message an attempt to steal credentials, payment details, or install malware by impersonating a trusted party?".to_owned(),
        },
    );
    set.insert(
        "is_bulk",
        Question::Noul {
            instructions: "Is this message automated bulk or marketing mail rather than a person writing to the recipient?".to_owned(),
        },
    );
    set.insert(
        "is_auto_reply",
        Question::Noul {
            instructions: "Is this message an automatic reply, bounce, out-of-office notice, or other machine-generated response?".to_owned(),
        },
    );
    set.insert(
        "risk",
        Question::Score {
            instructions: "How risky is this message for the recipient?".to_owned(),
            criteria: vec![
                "benign".to_owned(),
                "low".to_owned(),
                "elevated".to_owned(),
                "high".to_owned(),
            ],
        },
    );
    set
}

/// A binary answer. The parsed form stores the probability directly in
/// `ClassifierAnswer::nouls`; this struct documents the wire answer.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NoulAnswer {
    pub probability: f32,
}

/// An ordered-level answer.
#[derive(Debug, Clone, PartialEq)]
pub struct ScoreAnswer {
    pub score: f32,
    pub probabilities: BTreeMap<String, f32>,
    pub confidence: f32,
}

/// A categorical answer.
#[derive(Debug, Clone, PartialEq)]
pub struct ChoiceAnswer {
    pub choice: String,
    pub probabilities: BTreeMap<String, f32>,
    pub confidence: f32,
}

/// A validated classifier response for one question set.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ClassifierAnswer {
    pub model: String,
    pub nouls: BTreeMap<String, f32>,
    pub scores: BTreeMap<String, ScoreAnswer>,
    pub choices: BTreeMap<String, ChoiceAnswer>,
}

impl ClassifierAnswer {
    /// Probability for a `noul` question id.
    pub fn probability(&self, id: &str) -> Option<&f32> {
        self.nouls.get(id)
    }

    /// Level index for a `score` question id.
    pub fn score_value(&self, id: &str) -> Option<f32> {
        self.scores.get(id).map(|answer| answer.score)
    }
}

/// A protocol failure. No payload content is retained; only a question id may
/// appear in an error message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    TooLarge,
    InvalidJson,
    InvalidShape,
    MissingAnswer(String),
    WrongType(String),
    InvalidValue(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("classifier payload exceeds 1 MiB"),
            Self::InvalidJson => f.write_str("classifier payload is not valid UTF-8 JSON"),
            Self::InvalidShape => f.write_str("classifier payload has an unexpected shape"),
            Self::MissingAnswer(id) => {
                write!(
                    f,
                    "classifier response is missing the answer for question {id}"
                )
            }
            Self::WrongType(id) => {
                write!(f, "classifier answer for question {id} has the wrong type")
            }
            Self::InvalidValue(id) => {
                write!(
                    f,
                    "classifier answer for question {id} is out of range or inconsistent"
                )
            }
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Checkpoint pinned for every request. The image ships only the multilingual
/// checkpoint; allowing the router to choose could route English text to a
/// checkpoint that is not present in the offline image.
pub const CLASSIFIER_MODEL: &str = "multilingual";

#[derive(Serialize)]
struct RequestBody<'a> {
    model: &'static str,
    state: &'a str,
    questions: &'a BTreeMap<String, Question>,
}

/// Encode a `/v1/systemone` request.
///
/// The request pins `model: "multilingual"` because the local image contains
/// only that checkpoint. Tier 1 receives a compact plain-text state; the full
/// JSON evidence stays in the Rust snapshot for tier 0 and tier 2. The encoded
/// body is capped at 1 MiB.
pub fn encode_request(set: &QuestionSet, state: &str) -> Result<Vec<u8>, ProtocolError> {
    let body = RequestBody {
        model: CLASSIFIER_MODEL,
        state,
        questions: set.questions(),
    };
    let encoded = serde_json::to_vec(&body).map_err(|_| ProtocolError::InvalidJson)?;
    if encoded.len() > MAX_BODY_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    Ok(encoded)
}

/// Parse and validate a `/v1/systemone` response against the question set that
/// produced the request.
pub fn parse_response(bytes: &[u8], set: &QuestionSet) -> Result<ClassifierAnswer, ProtocolError> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    let root: Value = serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidJson)?;
    let root = root.as_object().ok_or(ProtocolError::InvalidShape)?;
    let model = parse_model(root)?;
    let answers = root
        .get("answers")
        .and_then(Value::as_object)
        .ok_or(ProtocolError::InvalidShape)?;

    let mut parsed = ClassifierAnswer {
        model,
        nouls: BTreeMap::new(),
        scores: BTreeMap::new(),
        choices: BTreeMap::new(),
    };
    for (id, question) in set.questions() {
        let answer = answers
            .get(id)
            .ok_or_else(|| ProtocolError::MissingAnswer(id.clone()))?;
        let answer = answer
            .as_object()
            .ok_or_else(|| ProtocolError::WrongType(id.clone()))?;
        ensure_type(answer, id, question.kind())?;
        match question {
            Question::Noul { .. } => {
                parsed.nouls.insert(id.clone(), parse_noul(answer, id)?);
            }
            Question::Score { criteria, .. } => {
                parsed
                    .scores
                    .insert(id.clone(), parse_score(answer, id, criteria)?);
            }
            Question::Choice { criteria, .. } => {
                parsed
                    .choices
                    .insert(id.clone(), parse_choice(answer, id, criteria)?);
            }
        }
    }
    Ok(parsed)
}

fn parse_model(root: &Map<String, Value>) -> Result<String, ProtocolError> {
    match root.get("model") {
        None => Ok("unknown".to_owned()),
        Some(Value::String(model)) => {
            // A control character in a header/audit-facing identifier could break
            // line-oriented logs or inject terminal escapes; reject the shape rather
            // than normalizing it silently. Long printable ids are still truncated.
            if model.chars().any(char::is_control) {
                return Err(ProtocolError::InvalidShape);
            }
            Ok(model.chars().take(MAX_MODEL_CHARS).collect())
        }
        Some(_) => Err(ProtocolError::InvalidShape),
    }
}

fn ensure_type(answer: &Map<String, Value>, id: &str, expected: &str) -> Result<(), ProtocolError> {
    if answer.get("type").and_then(Value::as_str) == Some(expected) {
        Ok(())
    } else {
        Err(ProtocolError::WrongType(id.to_owned()))
    }
}

fn parse_noul(answer: &Map<String, Value>, id: &str) -> Result<f32, ProtocolError> {
    let value = answer
        .get("noul")
        .ok_or_else(|| ProtocolError::WrongType(id.to_owned()))?;
    check_probability(number(value, id)?, id)
}

fn parse_score(
    answer: &Map<String, Value>,
    id: &str,
    criteria: &[String],
) -> Result<ScoreAnswer, ProtocolError> {
    let value = answer
        .get("score")
        .ok_or_else(|| ProtocolError::WrongType(id.to_owned()))?;
    let score = check_score(number(value, id)?, criteria.len(), id)?;
    let probabilities = score_probabilities(answer, id, criteria.len())?;
    let confidence = parse_confidence(answer, id)?;
    Ok(ScoreAnswer {
        score,
        probabilities,
        confidence,
    })
}

fn parse_choice(
    answer: &Map<String, Value>,
    id: &str,
    criteria: &BTreeMap<String, String>,
) -> Result<ChoiceAnswer, ProtocolError> {
    let choice = answer
        .get("choice")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::WrongType(id.to_owned()))?;
    if !criteria.contains_key(choice) {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    let probabilities = choice_probabilities(answer, id, criteria)?;
    let confidence = parse_confidence(answer, id)?;
    Ok(ChoiceAnswer {
        choice: choice.to_owned(),
        probabilities,
        confidence,
    })
}

fn score_probabilities(
    answer: &Map<String, Value>,
    id: &str,
    levels: usize,
) -> Result<BTreeMap<String, f32>, ProtocolError> {
    let probabilities = answer
        .get("probabilities")
        .and_then(Value::as_object)
        .ok_or_else(|| ProtocolError::WrongType(id.to_owned()))?;
    if levels == 0 || probabilities.len() != levels {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    let mut parsed = BTreeMap::new();
    let mut sum = 0.0_f64;
    for index in 0..levels {
        let key = index.to_string();
        let value = probabilities
            .get(&key)
            .ok_or_else(|| ProtocolError::InvalidValue(id.to_owned()))?;
        let probability = check_probability(number(value, id)?, id)?;
        sum += f64::from(probability);
        parsed.insert(key, probability);
    }
    check_probability_sum(sum, id)?;
    Ok(parsed)
}

fn choice_probabilities(
    answer: &Map<String, Value>,
    id: &str,
    criteria: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, f32>, ProtocolError> {
    let probabilities = answer
        .get("probabilities")
        .and_then(Value::as_object)
        .ok_or_else(|| ProtocolError::WrongType(id.to_owned()))?;
    if probabilities.len() != criteria.len() {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    let mut parsed = BTreeMap::new();
    let mut sum = 0.0_f64;
    for key in criteria.keys() {
        let value = probabilities
            .get(key)
            .ok_or_else(|| ProtocolError::InvalidValue(id.to_owned()))?;
        let probability = check_probability(number(value, id)?, id)?;
        sum += f64::from(probability);
        parsed.insert(key.clone(), probability);
    }
    check_probability_sum(sum, id)?;
    Ok(parsed)
}

fn parse_confidence(answer: &Map<String, Value>, id: &str) -> Result<f32, ProtocolError> {
    match answer.get("confidence") {
        None | Some(Value::Null) => Ok(0.0),
        Some(value) => check_probability(number(value, id)?, id),
    }
}

fn number(value: &Value, id: &str) -> Result<f64, ProtocolError> {
    match value.as_f64() {
        Some(value) if value.is_finite() => Ok(value),
        _ => Err(ProtocolError::WrongType(id.to_owned())),
    }
}

fn check_probability(value: f64, id: &str) -> Result<f32, ProtocolError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    let narrowed = value as f32;
    if !narrowed.is_finite() {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    Ok(narrowed)
}

fn check_score(value: f64, levels: usize, id: &str) -> Result<f32, ProtocolError> {
    if levels == 0 {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    let max = (levels - 1) as f64;
    if !value.is_finite() || value < -SCORE_TOLERANCE || value > max + SCORE_TOLERANCE {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    let narrowed = value as f32;
    if !narrowed.is_finite() {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    Ok(narrowed)
}

fn check_probability_sum(sum: f64, id: &str) -> Result<(), ProtocolError> {
    if !sum.is_finite() || !(PROBABILITY_SUM_MIN..=PROBABILITY_SUM_MAX).contains(&sum) {
        return Err(ProtocolError::InvalidValue(id.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn valid_response() -> Value {
        json!({
            "model": "laya-rl-agent",
            "answers": {
                "is_spam": {"type": "noul", "noul": 0.97},
                "is_phishing": {"type": "noul", "noul": 0.93},
                "is_bulk": {"type": "noul", "noul": 0.88},
                "is_auto_reply": {"type": "noul", "noul": 0.02},
                "risk": {
                    "type": "score",
                    "score": 2.0,
                    "probabilities": {"0": 0.01, "1": 0.04, "2": 0.20, "3": 0.75},
                    "confidence": 0.91
                }
            },
            "usage": {"prompt_tokens": 1200, "completion_tokens": 12},
            "routing": {"agent": "laya", "policy": "default"},
            "confidence": 0.95,
            "action": "quarantine",
            "x_jev_confidence": 0.95
        })
    }

    fn encoded(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn parse(value: &Value) -> Result<ClassifierAnswer, ProtocolError> {
        parse_response(&encoded(value), &spam_questions())
    }

    fn choice_set() -> QuestionSet {
        let mut criteria = BTreeMap::new();
        criteria.insert("allow".to_owned(), "deliver the message".to_owned());
        criteria.insert("block".to_owned(), "quarantine the message".to_owned());
        let mut set = QuestionSet::new();
        set.insert(
            "verdict",
            Question::Choice {
                instructions: "What should happen to this message?".to_owned(),
                criteria,
            },
        );
        set
    }

    #[test]
    fn default_question_set_matches_contract() {
        let set = spam_questions();
        assert_eq!(set.len(), 5);
        assert!(!set.is_empty());
        let ids: Vec<&str> = set.questions().keys().map(String::as_str).collect();
        assert_eq!(
            ids,
            ["is_auto_reply", "is_bulk", "is_phishing", "is_spam", "risk"]
        );

        assert_eq!(
            set.questions().get("is_spam"),
            Some(&Question::Noul {
                instructions: "Is this message unsolicited bulk mail, a scam, or phishing rather than a genuine message the recipient asked for?".to_owned(),
            })
        );
        assert_eq!(
            set.questions().get("is_phishing"),
            Some(&Question::Noul {
                instructions: "Is this message an attempt to steal credentials, payment details, or install malware by impersonating a trusted party?".to_owned(),
            })
        );
        assert_eq!(
            set.questions().get("is_bulk"),
            Some(&Question::Noul {
                instructions: "Is this message automated bulk or marketing mail rather than a person writing to the recipient?".to_owned(),
            })
        );
        assert_eq!(
            set.questions().get("is_auto_reply"),
            Some(&Question::Noul {
                instructions: "Is this message an automatic reply, bounce, out-of-office notice, or other machine-generated response?".to_owned(),
            })
        );
        assert_eq!(
            set.questions().get("risk"),
            Some(&Question::Score {
                instructions: "How risky is this message for the recipient?".to_owned(),
                criteria: vec![
                    "benign".to_owned(),
                    "low".to_owned(),
                    "elevated".to_owned(),
                    "high".to_owned(),
                ],
            })
        );
    }

    #[test]
    fn question_set_insert_replaces_and_counts() {
        let mut set = QuestionSet::new();
        assert!(set.is_empty());
        let question = Question::Noul {
            instructions: "first".to_owned(),
        };
        assert_eq!(set.insert("q", question.clone()), None);
        assert_eq!(set.insert("q", question.clone()), Some(question));
        assert_eq!(set.len(), 1);
        assert_eq!(set.questions().len(), 1);
    }

    #[test]
    fn encode_request_pins_the_multilingual_model() {
        let state = "Subject: hi\nFrom: alice@example.test\n\nhello";
        let bytes = encode_request(&spam_questions(), state).unwrap();
        let request: Value = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(request["state"].as_str(), Some(state));
        assert_eq!(request["model"], CLASSIFIER_MODEL);

        let questions = request["questions"].as_object().unwrap();
        assert_eq!(questions.len(), 5);
        assert_eq!(questions["is_spam"]["type"], "noul");
        assert_eq!(questions["risk"]["type"], "score");
        assert_eq!(
            questions["risk"]["criteria"],
            json!(["benign", "low", "elevated", "high"])
        );
        assert!(questions["risk"].get("model").is_none());
    }

    #[test]
    fn encode_request_rejects_body_over_one_mib() {
        let state = "x".repeat(MAX_BODY_BYTES);
        assert_eq!(
            encode_request(&spam_questions(), &state),
            Err(ProtocolError::TooLarge)
        );
    }

    #[test]
    fn parses_realistic_laya_response_with_extra_fields() {
        let answer = parse(&valid_response()).unwrap();

        assert_eq!(answer.model, "laya-rl-agent");
        assert!(answer.choices.is_empty());

        let spam = answer.probability("is_spam").copied().unwrap();
        assert!((spam - 0.97).abs() < 1e-6);
        let phishing = answer.probability("is_phishing").copied().unwrap();
        assert!((phishing - 0.93).abs() < 1e-6);
        let bulk = answer.probability("is_bulk").copied().unwrap();
        assert!((bulk - 0.88).abs() < 1e-6);
        let auto_reply = answer.probability("is_auto_reply").copied().unwrap();
        assert!((auto_reply - 0.02).abs() < 1e-6);
        assert_eq!(answer.probability("unknown"), None);

        let risk = answer.scores.get("risk").unwrap();
        assert_eq!(risk.score, 2.0);
        assert_eq!(risk.probabilities.len(), 4);
        assert_eq!(risk.probabilities.get("3"), Some(&0.75_f32));
        assert!((risk.confidence - 0.91).abs() < 1e-6);
        assert_eq!(answer.score_value("risk"), Some(2.0));
        assert_eq!(answer.score_value("unknown"), None);
    }

    #[test]
    fn model_is_bounded_and_falls_back_to_unknown() {
        let mut value = valid_response();
        value.as_object_mut().unwrap().remove("model");
        assert_eq!(parse(&value).unwrap().model, "unknown");

        value["model"] = json!("m".repeat(200));
        assert_eq!(parse(&value).unwrap().model.chars().count(), 128);

        value["model"] = json!("jev-latest");
        assert_eq!(parse(&value).unwrap().model, "jev-latest");

        value["model"] = json!(7);
        assert_eq!(parse(&value), Err(ProtocolError::InvalidShape));
    }

    #[test]
    fn model_rejects_control_characters_but_still_truncates_printable_ids() {
        let mut value = valid_response();
        for model in [
            "laya\r\nX-Injected: 1",
            "laya\u{0}agent",
            "laya\u{1b}[31m",
            "laya\u{7f}",
            "laya\u{85}agent",
        ] {
            value["model"] = json!(model);
            assert_eq!(
                parse(&value),
                Err(ProtocolError::InvalidShape),
                "model {model:?} must be rejected"
            );
        }

        // A long but printable identifier is still bounded, not rejected.
        value["model"] = json!("m".repeat(200));
        assert_eq!(parse(&value).unwrap().model.chars().count(), 128);

        // The fallback for a missing model is unaffected.
        value.as_object_mut().unwrap().remove("model");
        assert_eq!(parse(&value).unwrap().model, "unknown");
    }

    #[test]
    fn missing_answer_is_reported() {
        let mut value = valid_response();
        value["answers"].as_object_mut().unwrap().remove("is_bulk");
        assert_eq!(
            parse(&value),
            Err(ProtocolError::MissingAnswer("is_bulk".to_owned()))
        );
    }

    #[test]
    fn wrong_answer_type_is_reported() {
        let mut value = valid_response();
        value["answers"]["is_spam"]["type"] = json!("score");
        assert_eq!(
            parse(&value),
            Err(ProtocolError::WrongType("is_spam".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["is_spam"] = json!(0.97);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::WrongType("is_spam".to_owned()))
        );
    }

    #[test]
    fn noul_probability_must_be_finite_and_in_range() {
        let mut value = valid_response();
        value["answers"]["is_spam"]["noul"] = json!(-0.01);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("is_spam".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["is_spam"]["noul"] = json!(1.01);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("is_spam".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["is_spam"]["noul"] = json!(1e39);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("is_spam".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["is_spam"]["noul"] = json!("0.5");
        assert_eq!(
            parse(&value),
            Err(ProtocolError::WrongType("is_spam".to_owned()))
        );
    }

    #[test]
    fn score_must_be_within_levels_with_tolerance() {
        let mut value = valid_response();
        value["answers"]["risk"]["score"] = json!(4.0);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["risk"]["score"] = json!(-0.01);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["risk"]["score"] = json!(3.0005);
        let scored = parse(&value).unwrap().score_value("risk").unwrap();
        assert!((scored - 3.0005).abs() < 1e-6);

        let mut value = valid_response();
        value["answers"]["risk"]["score"] = json!(3.0011);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );
    }

    #[test]
    fn score_probabilities_must_match_level_keys() {
        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"]
            .as_object_mut()
            .unwrap()
            .remove("3");
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"]["4"] = json!(0.1);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        let probabilities = value["answers"]["risk"]["probabilities"]
            .as_object_mut()
            .unwrap();
        probabilities.remove("0");
        probabilities.insert("zero".to_owned(), json!(0.01));
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"]["0"] = json!(1.5);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );
    }

    #[test]
    fn probability_sums_tolerate_rounding_but_reject_drift() {
        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"] =
            json!({"0": 0.3334, "1": 0.3333, "2": 0.3333, "3": 0.0001});
        assert!(parse(&value).is_ok());

        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"] =
            json!({"0": 0.125, "1": 0.125, "2": 0.125, "3": 0.125});
        assert!(parse(&value).is_ok());

        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"] =
            json!({"0": 0.375, "1": 0.375, "2": 0.375, "3": 0.375});
        assert!(parse(&value).is_ok());

        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"] =
            json!({"0": 0.124, "1": 0.124, "2": 0.124, "3": 0.124});
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["risk"]["probabilities"] =
            json!({"0": 0.376, "1": 0.376, "2": 0.376, "3": 0.376});
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );
    }

    #[test]
    fn confidence_defaults_to_zero_and_must_be_in_range() {
        let mut value = valid_response();
        value["answers"]["risk"]
            .as_object_mut()
            .unwrap()
            .remove("confidence");
        assert_eq!(
            parse(&value)
                .unwrap()
                .scores
                .get("risk")
                .unwrap()
                .confidence,
            0.0
        );

        let mut value = valid_response();
        value["answers"]["risk"]["confidence"] = json!(1.5);
        assert_eq!(
            parse(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );

        let mut value = valid_response();
        value["answers"]["risk"]["confidence"] = json!("high");
        assert_eq!(
            parse(&value),
            Err(ProtocolError::WrongType("risk".to_owned()))
        );
    }

    #[test]
    fn parses_choice_answers_and_rejects_key_mismatch() {
        let set = choice_set();
        let response = json!({
            "model": "jev-latest",
            "answers": {
                "verdict": {
                    "type": "choice",
                    "choice": "block",
                    "probabilities": {"allow": 0.05, "block": 0.95},
                    "confidence": 0.8
                }
            }
        });
        let answer = parse_response(&encoded(&response), &set).unwrap();
        assert_eq!(answer.model, "jev-latest");
        assert!(answer.nouls.is_empty());
        let choice = answer.choices.get("verdict").unwrap();
        assert_eq!(choice.choice, "block");
        let block = choice.probabilities.get("block").copied().unwrap();
        assert!((block - 0.95).abs() < 1e-6);
        assert!((choice.confidence - 0.8).abs() < 1e-6);

        let mut mismatched = response.clone();
        mismatched["answers"]["verdict"]["probabilities"] = json!({"allow": 0.05, "review": 0.95});
        assert_eq!(
            parse_response(&encoded(&mismatched), &set),
            Err(ProtocolError::InvalidValue("verdict".to_owned()))
        );

        let mut unknown_choice = response.clone();
        unknown_choice["answers"]["verdict"]["choice"] = json!("review");
        assert_eq!(
            parse_response(&encoded(&unknown_choice), &set),
            Err(ProtocolError::InvalidValue("verdict".to_owned()))
        );

        let mut missing_choice = response;
        missing_choice["answers"]["verdict"]
            .as_object_mut()
            .unwrap()
            .remove("choice");
        assert_eq!(
            parse_response(&encoded(&missing_choice), &set),
            Err(ProtocolError::WrongType("verdict".to_owned()))
        );
    }

    #[test]
    fn unknown_answer_ids_are_ignored() {
        let mut value = valid_response();
        value["answers"]["extra"] = json!({"type": "noul", "probability": 0.3});
        let answer = parse(&value).unwrap();
        assert_eq!(answer.probability("extra"), None);
        assert_eq!(answer.nouls.len(), 4);
    }

    #[test]
    fn rejects_oversized_bodies() {
        let bytes = vec![b' '; MAX_BODY_BYTES + 1];
        assert_eq!(
            parse_response(&bytes, &spam_questions()),
            Err(ProtocolError::TooLarge)
        );
    }

    #[test]
    fn rejects_invalid_json_utf8_and_shapes() {
        assert_eq!(
            parse_response(b"not json", &spam_questions()),
            Err(ProtocolError::InvalidJson)
        );
        assert_eq!(
            parse_response(&[b'{', 0xff, b'}'], &spam_questions()),
            Err(ProtocolError::InvalidJson)
        );
        assert_eq!(
            parse_response(b"[]", &spam_questions()),
            Err(ProtocolError::InvalidShape)
        );
        assert_eq!(
            parse_response(br#"{"model":"laya-rl-agent"}"#, &spam_questions()),
            Err(ProtocolError::InvalidShape)
        );
        assert_eq!(
            parse_response(br#"{"answers":[]}"#, &spam_questions()),
            Err(ProtocolError::InvalidShape)
        );
        assert_eq!(
            parse_response(
                br#"{"answers":{"is_spam":{"type":"noul","probability":NaN}}}"#,
                &spam_questions()
            ),
            Err(ProtocolError::InvalidJson)
        );
    }

    #[test]
    fn rejects_nan_and_infinite_values() {
        let id = "risk";
        assert_eq!(
            check_probability(f64::NAN, id),
            Err(ProtocolError::InvalidValue(id.to_owned()))
        );
        assert_eq!(
            check_probability(f64::INFINITY, id),
            Err(ProtocolError::InvalidValue(id.to_owned()))
        );
        assert_eq!(
            check_score(f64::NAN, 4, id),
            Err(ProtocolError::InvalidValue(id.to_owned()))
        );
        assert_eq!(
            check_score(f64::NEG_INFINITY, 4, id),
            Err(ProtocolError::InvalidValue(id.to_owned()))
        );
        assert_eq!(
            check_probability_sum(f64::NAN, id),
            Err(ProtocolError::InvalidValue(id.to_owned()))
        );
    }

    #[test]
    fn empty_question_set_accepts_an_empty_answers_object() {
        let response = json!({"model": "jev-latest", "answers": {}});
        let answer = parse_response(&encoded(&response), &QuestionSet::new()).unwrap();
        assert_eq!(answer.model, "jev-latest");
        assert!(answer.nouls.is_empty());
        assert!(answer.scores.is_empty());
        assert!(answer.choices.is_empty());
    }
}
