//! Wire-level contract for the Jev-compatible `/v1/systemone` classifier.
//!
//! These tests use only the public `rmail::antispam` API: the default
//! question set, request encoding, and the strict response parser. Fixtures
//! mirror the real Laya/Jev shape, where a `noul` answer carries its value
//! under `"noul"` — never `"probability"` — and where a response may add
//! metadata (`legend`, `routing`, `usage`, `confidence`, `x_jev_confidence`)
//! that the parser must tolerate without treating it as an answer.
//!
//! No network, filesystem, or clock access is involved; every case is a
//! synthetic byte string.

use std::collections::BTreeMap;

use rmail::antispam::{
    ClassifierAnswer, ProtocolError, Question, QuestionSet, encode_request,
    parse_classifier_response, spam_questions,
};
use serde_json::{Value, json};

/// The wire body cap, mirrored because the constant is private to the module.
const MIB: usize = 1024 * 1024;

const NOUL_IDS: [&str; 4] = ["is_spam", "is_phishing", "is_bulk", "is_auto_reply"];

fn sample_state() -> String {
    "Subject: Weekly digest\nFrom: Alice <alice@example.test>\n\nHello, this is a plain test message.".to_owned()
}

/// A realistic Laya response: the four `noul` answers, one ordered `score`
/// with a level-probability vector, plus the metadata fields a live server
/// adds. All probability values are binary-exact so equality is meaningful.
fn valid_response() -> Value {
    json!({
        "model": "laya-rl-agent",
        "answers": {
            "is_spam": {"type": "noul", "noul": 0.9375},
            "is_phishing": {"type": "noul", "noul": 0.875},
            "is_bulk": {"type": "noul", "noul": 0.75},
            "is_auto_reply": {"type": "noul", "noul": 0.0625},
            "risk": {
                "type": "score",
                "score": 2.0,
                "probabilities": {"0": 0.0625, "1": 0.125, "2": 0.375, "3": 0.4375},
                "confidence": 0.9375
            }
        },
        "legend": {"0": "benign", "1": "low", "2": "elevated", "3": "high"},
        "routing": {"agent": "laya", "policy": "default", "model": "multilingual"},
        "usage": {"prompt_tokens": 1184, "completion_tokens": 9, "total_tokens": 1193},
        "confidence": 0.9375,
        "x_jev_confidence": 0.875
    })
}

fn encode_value(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("fixture serializes")
}

fn parse_answer(value: &Value) -> Result<ClassifierAnswer, ProtocolError> {
    parse_classifier_response(&encode_value(value), &spam_questions())
}

fn question<'a>(set: &'a QuestionSet, id: &str) -> &'a Question {
    set.questions().get(id).expect("question is registered")
}

fn noul_instructions<'a>(set: &'a QuestionSet, id: &str) -> &'a str {
    match question(set, id) {
        Question::Noul { instructions } => instructions.as_str(),
        other => panic!("{id} must be a noul question, got {other:?}"),
    }
}

fn score_criteria<'a>(set: &'a QuestionSet, id: &str) -> &'a [String] {
    match question(set, id) {
        Question::Score { criteria, .. } => criteria.as_slice(),
        other => panic!("{id} must be a score question, got {other:?}"),
    }
}

#[test]
fn spam_questions_match_the_documented_contract() {
    let set = spam_questions();
    assert_eq!(set.len(), 5);
    assert!(!set.is_empty());

    let mut ids: Vec<&str> = set.questions().keys().map(String::as_str).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        ["is_auto_reply", "is_bulk", "is_phishing", "is_spam", "risk"]
    );

    for id in NOUL_IDS {
        let instructions = noul_instructions(&set, id);
        assert!(
            !instructions.trim().is_empty(),
            "{id} has empty instructions"
        );
        assert!(
            instructions.len() > 20,
            "{id} instructions look like a placeholder"
        );
    }

    let criteria = score_criteria(&set, "risk");
    assert_eq!(criteria.len(), 4);
    assert_eq!(criteria[0], "benign");
    assert_eq!(criteria[1], "low");
    assert_eq!(criteria[2], "elevated");
    assert_eq!(criteria[3], "high");
}

#[test]
fn request_encoding_carries_state_questions_and_the_pinned_model() {
    let state = sample_state();
    let bytes = encode_request(&spam_questions(), &state).expect("request encodes");
    let request: Value = serde_json::from_slice(&bytes).expect("request is JSON");

    assert_eq!(request["state"].as_str(), Some(state.as_str()));
    assert_eq!(
        request.get("model").and_then(Value::as_str),
        Some("multilingual"),
        "the request must pin the checkpoint present in the offline image"
    );

    let questions = request["questions"]
        .as_object()
        .expect("questions is an object");
    assert_eq!(questions.len(), 5);
    assert_eq!(request["questions"]["is_spam"]["type"], "noul");
    assert_eq!(request["questions"]["is_phishing"]["type"], "noul");
    assert_eq!(request["questions"]["is_bulk"]["type"], "noul");
    assert_eq!(request["questions"]["is_auto_reply"]["type"], "noul");
    assert_eq!(request["questions"]["risk"]["type"], "score");
    assert_eq!(
        request["questions"]["risk"]["criteria"],
        json!(["benign", "low", "elevated", "high"])
    );
    assert!(request["questions"]["risk"].get("model").is_none());
}

#[test]
fn request_round_trips_through_serde_json() {
    let state = sample_state();
    let bytes = encode_request(&spam_questions(), &state).expect("request encodes");
    let decoded: Value = serde_json::from_slice(&bytes).expect("request decodes");
    assert_eq!(decoded["state"].as_str(), Some(state.as_str()));
    assert_eq!(
        decoded["questions"]
            .as_object()
            .expect("questions object")
            .len(),
        5
    );

    let reencoded = serde_json::to_vec(&decoded).expect("decoded request re-encodes");
    let reparsed: Value = serde_json::from_slice(&reencoded).expect("re-encoded request parses");
    assert_eq!(reparsed, decoded);

    let state_again = decoded["state"].as_str().expect("state is a string");
    assert_eq!(state_again, state.as_str());
}

#[test]
fn request_rejects_state_over_one_mib() {
    let state = "x".repeat(MIB + 1);
    assert_eq!(
        encode_request(&spam_questions(), &state),
        Err(ProtocolError::TooLarge)
    );
}

#[test]
fn parses_realistic_laya_response() {
    let answer = parse_answer(&valid_response()).expect("laya response parses");

    assert_eq!(answer.model, "laya-rl-agent");
    assert_eq!(answer.probability("is_spam"), Some(&0.9375_f32));
    assert_eq!(answer.probability("is_phishing"), Some(&0.875_f32));
    assert_eq!(answer.probability("is_bulk"), Some(&0.75_f32));
    assert_eq!(answer.probability("is_auto_reply"), Some(&0.0625_f32));
    assert_eq!(answer.nouls.len(), 4);
    assert!(answer.choices.is_empty());
    assert_eq!(answer.scores.len(), 1);
    assert_eq!(answer.probability("unknown"), None);

    let risk = answer.scores.get("risk").expect("risk answer");
    assert_eq!(risk.score, 2.0);
    assert_eq!(risk.confidence, 0.9375);
    assert_eq!(risk.probabilities.len(), 4);
    assert_eq!(risk.probabilities.get("0"), Some(&0.0625_f32));
    assert_eq!(risk.probabilities.get("1"), Some(&0.125_f32));
    assert_eq!(risk.probabilities.get("2"), Some(&0.375_f32));
    assert_eq!(risk.probabilities.get("3"), Some(&0.4375_f32));
    assert_eq!(answer.score_value("risk"), Some(2.0));
    assert_eq!(answer.score_value("unknown"), None);

    // Top-level metadata is tolerated but never surfaced as an answer.
    assert_eq!(answer.probability("legend"), None);
    assert_eq!(answer.probability("routing"), None);
    assert_eq!(answer.probability("usage"), None);
    assert_eq!(answer.probability("confidence"), None);
    assert_eq!(answer.probability("x_jev_confidence"), None);
}

#[test]
fn parses_realistic_jev_response() {
    let value = json!({
        "model": "jev-latest",
        "answers": {
            "is_spam": {"type": "noul", "noul": 0.0},
            "is_phishing": {"type": "noul", "noul": 0.0},
            "is_bulk": {"type": "noul", "noul": 0.0},
            "is_auto_reply": {"type": "noul", "noul": 1.0},
            "risk": {
                "type": "score",
                "score": 0.0,
                "probabilities": {"0": 1.0, "1": 0.0, "2": 0.0, "3": 0.0},
                "confidence": 1.0
            }
        }
    });

    let answer = parse_answer(&value).expect("jev response parses");
    assert_eq!(answer.model, "jev-latest");
    assert_eq!(answer.probability("is_spam").copied(), Some(0.0));
    assert_eq!(answer.probability("is_phishing").copied(), Some(0.0));
    assert_eq!(answer.probability("is_bulk").copied(), Some(0.0));
    assert_eq!(answer.probability("is_auto_reply").copied(), Some(1.0));

    let risk = answer.scores.get("risk").expect("risk answer");
    assert_eq!(risk.score, 0.0);
    assert_eq!(risk.confidence, 1.0);
    assert_eq!(risk.probabilities.get("0"), Some(&1.0_f32));
    assert_eq!(risk.probabilities.get("1"), Some(&0.0_f32));
    assert_eq!(risk.probabilities.get("2"), Some(&0.0_f32));
    assert_eq!(risk.probabilities.get("3"), Some(&0.0_f32));
}

#[test]
fn rejects_missing_and_mistyped_answers() {
    let mut missing = valid_response();
    missing["answers"]
        .as_object_mut()
        .expect("answers object")
        .remove("is_bulk");
    assert_eq!(
        parse_answer(&missing),
        Err(ProtocolError::MissingAnswer("is_bulk".to_owned()))
    );

    let mut wrong_kind = valid_response();
    wrong_kind["answers"]["is_spam"]["type"] = json!("score");
    assert_eq!(
        parse_answer(&wrong_kind),
        Err(ProtocolError::WrongType("is_spam".to_owned()))
    );

    let mut untyped = valid_response();
    untyped["answers"]["is_phishing"]
        .as_object_mut()
        .expect("answer object")
        .remove("type");
    assert_eq!(
        parse_answer(&untyped),
        Err(ProtocolError::WrongType("is_phishing".to_owned()))
    );

    let mut scalar = valid_response();
    scalar["answers"]["is_spam"] = json!(0.9375);
    assert_eq!(
        parse_answer(&scalar),
        Err(ProtocolError::WrongType("is_spam".to_owned()))
    );

    let mut no_answers = valid_response();
    no_answers
        .as_object_mut()
        .expect("root object")
        .remove("answers");
    assert_eq!(parse_answer(&no_answers), Err(ProtocolError::InvalidShape));
}

#[test]
fn rejects_noul_outside_unit_interval_and_wrong_scalar_types() {
    for bad in [json!(-0.01), json!(1.01), json!(1e39), json!(-1e39)] {
        let mut value = valid_response();
        value["answers"]["is_spam"]["noul"] = bad;
        assert_eq!(
            parse_answer(&value),
            Err(ProtocolError::InvalidValue("is_spam".to_owned()))
        );
    }

    for wrong in [json!("0.9375"), json!(true), json!([0.9375]), json!(null)] {
        let mut value = valid_response();
        value["answers"]["is_spam"]["noul"] = wrong;
        assert_eq!(
            parse_answer(&value),
            Err(ProtocolError::WrongType("is_spam".to_owned()))
        );
    }
}

#[test]
fn rejects_non_finite_numbers() {
    for literal in ["NaN", "Infinity", "-Infinity"] {
        let noul = format!(
            r#"{{"model":"jev-latest","answers":{{"is_spam":{{"type":"noul","noul":{literal}}}}}}}"#
        );
        assert_eq!(
            parse_classifier_response(noul.as_bytes(), &spam_questions()),
            Err(ProtocolError::InvalidJson),
            "noul {literal} must not parse"
        );

        let score = format!(
            r#"{{"model":"jev-latest","answers":{{"risk":{{"type":"score","score":{literal},"probabilities":{{"0":0.25,"1":0.25,"2":0.25,"3":0.25}}}}}}}}"#
        );
        assert_eq!(
            parse_classifier_response(score.as_bytes(), &spam_questions()),
            Err(ProtocolError::InvalidJson),
            "score {literal} must not parse"
        );

        let confidence = format!(
            r#"{{"model":"jev-latest","answers":{{"risk":{{"type":"score","score":0,"probabilities":{{"0":0.25,"1":0.25,"2":0.25,"3":0.25}},"confidence":{literal}}}}}}}"#
        );
        assert_eq!(
            parse_classifier_response(confidence.as_bytes(), &spam_questions()),
            Err(ProtocolError::InvalidJson),
            "confidence {literal} must not parse"
        );
    }
}

#[test]
fn rejects_score_outside_the_documented_levels() {
    for bad in [json!(4.0), json!(-0.01), json!(3.0011), json!(-0.0011)] {
        let mut value = valid_response();
        value["answers"]["risk"]["score"] = bad;
        assert_eq!(
            parse_answer(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );
    }

    let mut tolerant = valid_response();
    tolerant["answers"]["risk"]["score"] = json!(3.0009);
    let scored = parse_answer(&tolerant)
        .expect("score inside tolerance")
        .score_value("risk")
        .expect("risk present");
    assert!((scored - 3.0009).abs() < 0.0001);

    let mut low_tolerant = valid_response();
    low_tolerant["answers"]["risk"]["score"] = json!(-0.0009);
    let low_scored = parse_answer(&low_tolerant)
        .expect("score inside tolerance")
        .score_value("risk")
        .expect("risk present");
    assert!((low_scored + 0.0009).abs() < 0.0001);
}

#[test]
fn rejects_probability_key_mismatches() {
    let mut missing = valid_response();
    missing["answers"]["risk"]["probabilities"]
        .as_object_mut()
        .expect("probabilities object")
        .remove("3");
    assert_eq!(
        parse_answer(&missing),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );

    let mut extra = valid_response();
    extra["answers"]["risk"]["probabilities"]["4"] = json!(0.0);
    assert_eq!(
        parse_answer(&extra),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );

    let mut renamed = valid_response();
    let probabilities = renamed["answers"]["risk"]["probabilities"]
        .as_object_mut()
        .expect("probabilities object");
    assert!(probabilities.remove("0").is_some());
    probabilities.insert("zero".to_owned(), json!(0.0625));
    assert_eq!(
        parse_answer(&renamed),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );

    let mut negative = valid_response();
    negative["answers"]["risk"]["probabilities"]["3"] = json!(-0.0625);
    assert_eq!(
        parse_answer(&negative),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );

    let mut too_big = valid_response();
    too_big["answers"]["risk"]["probabilities"]["3"] = json!(1.5);
    assert_eq!(
        parse_answer(&too_big),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );
}

#[test]
fn rejects_probability_sums_far_from_one() {
    let mut too_low = valid_response();
    too_low["answers"]["risk"]["probabilities"] = json!({"0": 0.1, "1": 0.1, "2": 0.1, "3": 0.1});
    assert_eq!(
        parse_answer(&too_low),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );

    let mut too_high = valid_response();
    too_high["answers"]["risk"]["probabilities"] = json!({"0": 0.5, "1": 0.5, "2": 0.5, "3": 0.5});
    assert_eq!(
        parse_answer(&too_high),
        Err(ProtocolError::InvalidValue("risk".to_owned()))
    );

    // A uniform 0.25 vector sums to exactly 1.0 and must still parse.
    let mut uniform = valid_response();
    uniform["answers"]["risk"]["probabilities"] =
        json!({"0": 0.25, "1": 0.25, "2": 0.25, "3": 0.25});
    let risk = parse_answer(&uniform)
        .expect("uniform probabilities parse")
        .scores
        .remove("risk")
        .expect("risk present");
    assert_eq!(risk.probabilities.get("0"), Some(&0.25_f32));
}

#[test]
fn rejects_confidence_outside_unit_interval() {
    for bad in [json!(1.25), json!(-0.25), json!(2)] {
        let mut value = valid_response();
        value["answers"]["risk"]["confidence"] = bad;
        assert_eq!(
            parse_answer(&value),
            Err(ProtocolError::InvalidValue("risk".to_owned()))
        );
    }

    let mut wrong_type = valid_response();
    wrong_type["answers"]["risk"]["confidence"] = json!("high");
    assert_eq!(
        parse_answer(&wrong_type),
        Err(ProtocolError::WrongType("risk".to_owned()))
    );

    let mut missing = valid_response();
    missing["answers"]["risk"]
        .as_object_mut()
        .expect("answer object")
        .remove("confidence");
    assert_eq!(
        parse_answer(&missing)
            .expect("confidence is optional")
            .scores
            .get("risk")
            .expect("risk present")
            .confidence,
        0.0
    );
}

#[test]
fn rejects_invalid_utf8_non_object_roots_and_oversized_bodies() {
    assert_eq!(
        parse_classifier_response(&[b'{', 0xff, b'}'], &spam_questions()),
        Err(ProtocolError::InvalidJson)
    );

    for root in [
        &b"[]"[..],
        &b"null"[..],
        &b"42"[..],
        &b"\"laya-rl-agent\""[..],
        &b"true"[..],
    ] {
        assert_eq!(
            parse_classifier_response(root, &spam_questions()),
            Err(ProtocolError::InvalidShape),
            "root {:?} must be rejected",
            String::from_utf8_lossy(root)
        );
    }

    let oversized = vec![b' '; MIB + 1];
    assert_eq!(
        parse_classifier_response(&oversized, &spam_questions()),
        Err(ProtocolError::TooLarge)
    );
}

#[test]
fn ignores_unknown_answer_ids() {
    let mut value = valid_response();
    value["answers"]["extra_noul"] = json!({"type": "noul", "probability": 0.3});
    value["answers"]["extra_score"] =
        json!({"type": "score", "score": 99, "probabilities": {}, "confidence": 9});
    value["answers"]["extra_choice"] =
        json!({"type": "choice", "choice": "nope", "probabilities": {}, "confidence": 9});
    value["answers"]["extra_scalar"] = json!(7);

    let answer = parse_answer(&value).expect("unknown answers are ignored");
    assert_eq!(answer.nouls.len(), 4);
    assert_eq!(answer.scores.len(), 1);
    assert!(answer.choices.is_empty());
    assert_eq!(answer.probability("extra_noul"), None);
    assert_eq!(answer.score_value("extra_score"), None);
    assert_eq!(answer.choices.get("extra_choice"), None);
}

#[test]
fn truncates_the_model_identifier_on_a_char_boundary() {
    let long_model = format!("{}{}", "a".repeat(120), "é".repeat(80));
    assert_eq!(long_model.chars().count(), 200);

    let mut value = valid_response();
    value["model"] = Value::String(long_model.clone());
    let model = parse_answer(&value).expect("long model parses").model;

    assert_eq!(model.chars().count(), 128);
    assert_eq!(model.len(), 136);
    assert_eq!(model, format!("{}{}", "a".repeat(120), "é".repeat(8)));
    assert!(model.ends_with('é'));
    assert!(long_model.starts_with(model.as_str()));

    let mut non_string = valid_response();
    non_string["model"] = json!(7);
    assert_eq!(parse_answer(&non_string), Err(ProtocolError::InvalidShape));
}

#[test]
fn rejects_control_characters_in_the_model_identifier() {
    // The model id is copied into evidence and may reach logs; a CR/LF or an
    // escape sequence must not pass through as an identifier.
    for model in [
        "laya\r\nX-Injected: 1",
        "laya\u{0}agent",
        "laya\u{1b}[31m",
        "laya\u{7f}",
        "laya\u{85}agent",
    ] {
        let mut value = valid_response();
        value["model"] = json!(model);
        assert_eq!(
            parse_answer(&value),
            Err(ProtocolError::InvalidShape),
            "model {model:?} must be rejected"
        );
    }

    // A long, printable id is still truncated rather than rejected.
    let mut long = valid_response();
    long["model"] = json!("m".repeat(200));
    assert_eq!(
        parse_answer(&long)
            .expect("printable long model parses")
            .model
            .chars()
            .count(),
        128
    );
}

#[test]
fn missing_model_defaults_to_unknown() {
    let mut value = valid_response();
    value.as_object_mut().expect("root object").remove("model");
    assert_eq!(
        parse_answer(&value).expect("model is optional").model,
        "unknown"
    );
}

#[test]
fn rejects_noul_answers_keyed_probability() {
    // Regression for the real wire key: Laya/Jev send `noul`, so a response
    // that says `probability` is a different (unsupported) shape and must not
    // silently parse as an answer.
    let mut value = valid_response();
    let answer = value["answers"]["is_spam"]
        .as_object_mut()
        .expect("answer object");
    assert!(answer.remove("noul").is_some());
    answer.insert("probability".to_owned(), json!(0.9375));

    assert_eq!(
        parse_answer(&value),
        Err(ProtocolError::WrongType("is_spam".to_owned()))
    );

    // The same response with the documented key still parses.
    let mut repaired = value;
    let answer = repaired["answers"]["is_spam"]
        .as_object_mut()
        .expect("answer object");
    assert!(answer.remove("probability").is_some());
    answer.insert("noul".to_owned(), json!(0.9375));
    assert_eq!(
        parse_answer(&repaired)
            .expect("noul key parses")
            .probability("is_spam"),
        Some(&0.9375_f32)
    );
}

#[test]
fn choice_question_round_trips_with_matching_criteria_keys() {
    let mut criteria = BTreeMap::new();
    criteria.insert("allow".to_owned(), "deliver the message".to_owned());
    criteria.insert(
        "review".to_owned(),
        "hold the message for review".to_owned(),
    );
    criteria.insert("block".to_owned(), "quarantine the message".to_owned());

    let mut set = QuestionSet::new();
    set.insert(
        "verdict",
        Question::Choice {
            instructions: "What should happen to this message?".to_owned(),
            criteria: criteria.clone(),
        },
    );

    let state = sample_state();
    let bytes = encode_request(&set, &state).expect("choice request encodes");
    let request: Value = serde_json::from_slice(&bytes).expect("choice request is JSON");
    let wire = &request["questions"]["verdict"];
    assert_eq!(wire["type"], "choice");
    let wire_criteria = wire["criteria"].as_object().expect("criteria object");
    assert_eq!(wire_criteria.len(), criteria.len());
    for (key, instruction) in &criteria {
        assert_eq!(
            wire_criteria.get(key).and_then(Value::as_str),
            Some(instruction.as_str())
        );
    }

    let response = json!({
        "model": "jev-latest",
        "answers": {
            "verdict": {
                "type": "choice",
                "choice": "block",
                "probabilities": {"allow": 0.125, "review": 0.25, "block": 0.625},
                "confidence": 0.875
            }
        }
    });
    let answer =
        parse_classifier_response(&encode_value(&response), &set).expect("choice response parses");
    assert_eq!(answer.model, "jev-latest");
    assert!(answer.nouls.is_empty());
    assert!(answer.scores.is_empty());

    let choice = answer.choices.get("verdict").expect("verdict answer");
    assert_eq!(choice.choice, "block");
    assert!(criteria.contains_key(&choice.choice));
    assert_eq!(choice.confidence, 0.875);
    let keys: Vec<&str> = choice.probabilities.keys().map(String::as_str).collect();
    assert_eq!(keys, ["allow", "block", "review"]);
    assert_eq!(choice.probabilities.get("allow"), Some(&0.125_f32));
    assert_eq!(choice.probabilities.get("block"), Some(&0.625_f32));
    assert_eq!(choice.probabilities.get("review"), Some(&0.25_f32));

    let mut unknown_choice = response.clone();
    unknown_choice["answers"]["verdict"]["choice"] = json!("quarantine");
    assert_eq!(
        parse_classifier_response(&encode_value(&unknown_choice), &set),
        Err(ProtocolError::InvalidValue("verdict".to_owned()))
    );

    let mut missing_key = response.clone();
    missing_key["answers"]["verdict"]["probabilities"]
        .as_object_mut()
        .expect("probabilities object")
        .remove("review");
    assert_eq!(
        parse_classifier_response(&encode_value(&missing_key), &set),
        Err(ProtocolError::InvalidValue("verdict".to_owned()))
    );

    let mut extra_key = response;
    extra_key["answers"]["verdict"]["probabilities"]["spam"] = json!(0.0);
    assert_eq!(
        parse_classifier_response(&encode_value(&extra_key), &set),
        Err(ProtocolError::InvalidValue("verdict".to_owned()))
    );
}
