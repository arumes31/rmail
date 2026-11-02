//! MAIL caller-stage validation adapted from Haraka 3.3.5 (MIT).
//! See LICENSES/haraka-MIT.txt for the upstream notice.
//!
//! Raw ordered parameters and the final SIZE value are retained.
//! The existing pre-parser guarantees ASCII keyword syntax and nonempty values
//! without ECMAScript whitespace or `=`. Its tokens therefore all match the
//! caller's parameter regex. A nonempty map is equivalent to a nonempty token
//! list, and the last case-insensitive SIZE token supplies its value (or null).
//! A borrowed last-value lookup avoids allocating a second parameter map.
//! Success here is not transaction initialization, permission or mail acceptance.

use crate::ecma_string;
use crate::envelope_address::{EnvelopeAddress, EnvelopeProfile, parse_envelope};
use crate::smtp_path_command::{PathCommand, PreparseError, PreparseLimits, parse_path_command};
use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MailInputError {
    Preparse,
    Address,
    Esmtp,
    Size,
    Resource,
}

/// The actual parser result and its grammar settings, never SMTP authority.
/// Private construction and ownership prevent replacing the parsed envelope.
pub(super) struct ParsedMailCommand {
    envelope: EnvelopeAddress,
    parameters: Vec<String>,
    profile: SmtpInputProfile,
    esmtp: bool,
}

impl ParsedMailCommand {
    pub(super) fn envelope(&self) -> &EnvelopeAddress {
        &self.envelope
    }

    pub(super) fn parameters(&self) -> &[String] {
        &self.parameters
    }

    /// Outer None is absent; Some(None) is a present valueless parameter.
    /// Case-insensitive last occurrence matches the source's parameter map.
    pub(super) fn parameter(&self, name: &str) -> Option<Option<&str>> {
        self.parameters.iter().rev().find_map(|parameter| {
            let (key, value) = match parameter.split_once('=') {
                Some((key, value)) => (key, Some(value)),
                None => (parameter.as_str(), None),
            };
            key.eq_ignore_ascii_case(name).then_some(value)
        })
    }

    pub(super) fn profile(&self) -> SmtpInputProfile {
        self.profile
    }

    pub(super) fn esmtp(&self) -> bool {
        self.esmtp
    }
}

pub(super) fn validate_mail(
    args: &str,
    esmtp: bool,
    profile: SmtpInputProfile,
) -> Result<(), MailInputError> {
    parse_mail_input(args, esmtp, profile).map(drop)
}

/// Retain the one parsed envelope only after all existing caller gates pass.
/// Neither the returned value nor its retention accepts a MAIL transaction.
pub(super) fn parse_mail_input(
    args: &str,
    esmtp: bool,
    profile: SmtpInputProfile,
) -> Result<ParsedMailCommand, MailInputError> {
    // The listener's maximum 65536 raw bytes can expand to three UTF8 bytes per
    // byte during Node-compatible decoding. Do not inherit the helper's smaller
    // default input/token limits. Its own hard limits and work guard still apply.
    let limits = PreparseLimits {
        max_input_bytes: 262_144,
        max_tail_tokens: 65_536,
        work_units: 8_000_000,
    };
    let parts = parse_path_command(PathCommand::Mail, args, profile.rfc1869_strict, limits)
        .map_err(|error| match error {
            PreparseError::InvalidLimits | PreparseError::LimitExceeded => MailInputError::Resource,
            _ => MailInputError::Preparse,
        })?;
    let address_profile = match profile.address_profile {
        SmtpAddressProfile::Strict => EnvelopeProfile::Strict,
        SmtpAddressProfile::Postel => EnvelopeProfile::Postel,
    };
    let envelope =
        parse_envelope(parts.address(), address_profile).map_err(|_| MailInputError::Address)?;
    let mail = ParsedMailCommand {
        envelope,
        parameters: parts.into_parameters(),
        profile,
        esmtp,
    };

    // This gate precedes every SIZE coercion, including valueless parameters.
    if !mail.esmtp() && !mail.parameters().is_empty() {
        return Err(MailInputError::Esmtp);
    }
    if profile.max_message_bytes != 0
        && mail
            .parameter("SIZE")
            .flatten()
            .is_some_and(|value| size_exceeds(value, profile.max_message_bytes))
    {
        return Err(MailInputError::Size);
    }
    Ok(mail)
}

fn size_exceeds(value: &str, maximum: u64) -> bool {
    let number = numeric_string(value);
    number > 0.0 && number > maximum as f64
}

/// String Number coercion for the source predicate, not a general JS evaluator.
fn numeric_string(value: &str) -> f64 {
    let value = value.trim_matches(|ch: char| ecma_string::is_whitespace(ch as u32));
    if value.is_empty() {
        return 0.0;
    }
    match value {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    for (prefixes, radix) in [(["0x", "0X"], 16), (["0b", "0B"], 2), (["0o", "0O"], 8)] {
        if let Some(digits) = prefixes
            .iter()
            .find_map(|prefix| value.strip_prefix(*prefix))
        {
            return radix_number(digits, radix);
        }
    }
    if decimal_grammar(value.as_bytes()) {
        value.parse::<f64>().unwrap_or(f64::NAN)
    } else {
        f64::NAN
    }
}

fn radix_number(digits: &str, radix: u32) -> f64 {
    if digits.is_empty() {
        return f64::NAN;
    }
    let mut number = Some(0u64);
    for byte in digits.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a') + 10,
            b'A'..=b'F' => u32::from(byte - b'A') + 10,
            _ => return f64::NAN,
        };
        if digit >= radix {
            return f64::NAN;
        }
        number = number.and_then(|value| {
            value
                .checked_mul(u64::from(radix))?
                .checked_add(u64::from(digit))
        });
    }
    // Validate every digit even after overflow: an invalid suffix means NaN.
    // A positive integer beyond u64 exceeds every validated <=2^53-1 maximum;
    // infinity is equivalent ONLY for this greater-than predicate.
    number.map_or(f64::INFINITY, |value| value as f64)
}

fn decimal_grammar(bytes: &[u8]) -> bool {
    let mut index = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let start = index;
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let integer_digits = index - start;
    let mut fraction_digits = 0;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        fraction_digits = index - start;
    }
    if integer_digits == 0 && fraction_digits == 0 {
        return false;
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        index += 1;
        if matches!(bytes.get(index), Some(b'+' | b'-')) {
            index += 1;
        }
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    index == bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};

    fn profile() -> SmtpInputProfile {
        SmtpInputProfile {
            rfc1869_strict: false,
            address_profile: SmtpAddressProfile::Strict,
            max_message_bytes: 100,
            max_command_bytes: 65_536,
        }
    }

    #[test]
    fn parsed_mail_preserves_order_and_last_value() {
        let p = profile();
        let mail = parse_mail_input(
            "FROM:<sender@example.invalid> SIZE=999 size=100 X-Test=One x-test SMTPUTF8 BODY=8BITMIME",
            true,
            p,
        )
        .expect("the existing last SIZE gate accepts 100");
        assert_eq!(mail.envelope().user(), "sender");
        assert_eq!(mail.envelope().host(), "example.invalid");
        assert_eq!(
            mail.parameters(),
            [
                "SIZE=999",
                "size=100",
                "X-Test=One",
                "x-test",
                "SMTPUTF8",
                "BODY=8BITMIME",
            ]
        );
        assert_eq!(mail.parameter("SiZe"), Some(Some("100")));
        assert_eq!(mail.parameter("X-TEST"), Some(None));
        assert_eq!(mail.parameter("SMTPUTF8"), Some(None));
        assert_eq!(mail.parameter("body"), Some(Some("8BITMIME")));
        assert_eq!(mail.parameter("missing"), None);
        assert_eq!(mail.profile(), p);
        assert!(mail.esmtp());

        let flag = parse_mail_input("FROM:<> SIZE=999 size", true, p)
            .expect("the last valueless SIZE clears the earlier value");
        assert!(flag.envelope().is_null());
        assert_eq!(flag.parameter("SIZE"), Some(None));
        let plain = parse_mail_input("FROM:<sender@example.invalid>", false, p).unwrap();
        assert!(!plain.esmtp());
        assert!(plain.parameters().is_empty());
    }

    #[test]
    fn mail_stages_preserve_preparse_address_esmtp_size_order() {
        let p = profile();
        assert_eq!(
            validate_mail("WRONG:<a@example.test> SIZE=101", false, p),
            Err(MailInputError::Preparse)
        );
        assert_eq!(
            validate_mail("FROM:<a@@example.test> SIZE=101", false, p),
            Err(MailInputError::Address)
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=101", false, p),
            Err(MailInputError::Esmtp)
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=101", true, p),
            Err(MailInputError::Size)
        );
        assert_eq!(validate_mail("FROM:<a@example.test>", false, p), Ok(()));
        assert_eq!(validate_mail("FROM:<>", false, p), Ok(()));
    }

    #[test]
    fn strict_preprocessing_is_explicit_and_not_a_relay_inference() {
        let mut p = profile();
        assert_eq!(validate_mail("FROM: a@example.test", true, p), Ok(()));
        p.rfc1869_strict = true;
        assert_eq!(
            validate_mail("FROM: a@example.test", true, p),
            Err(MailInputError::Preparse)
        );
        assert_eq!(validate_mail("FROM:<a@example.test>", true, p), Ok(()));
        assert_eq!(
            validate_mail("FROM: <a@example.test>", true, p),
            Err(MailInputError::Preparse)
        );
    }

    #[test]
    fn source_size_uses_numeric_coercion_and_later_duplicate_values() {
        let p = profile();
        for value in [
            "101",
            "100.1",
            "1.01e2",
            "0x65",
            "0b1100101",
            "0o145",
            "Infinity",
            "+Infinity",
            "1e400",
            "9007199254740993",
            "0x100000000000000000000000000000000",
        ] {
            let line = format!("FROM:<a@example.test> SIZE={value}");
            assert_eq!(
                validate_mail(&line, true, p),
                Err(MailInputError::Size),
                "{value}"
            );
        }
        for value in [
            "100",
            "1e2",
            "0x64",
            "0b1100100",
            "0o144",
            "-Infinity",
            "-1",
            "-0",
            "0",
            "NaN",
            "nan",
            "inf",
            "infinity",
            "+inf",
            "+0x65",
            "-0x65",
            "0x",
            "1_000",
            "1e",
            "1e-400",
            "1=2",
        ] {
            let line = format!("FROM:<a@example.test> SIZE={value}");
            let expected = if value == "1=2" {
                Err(MailInputError::Preparse)
            } else {
                Ok(())
            };
            assert_eq!(validate_mail(&line, true, p), expected, "{value}");
        }
        assert_eq!(
            validate_mail("FROM:<a@example.test> size=999 SIZE=100", true, p),
            Ok(())
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=100 sIzE=101", true, p),
            Err(MailInputError::Size)
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=101 SIZE", true, p),
            Ok(())
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE", false, p),
            Err(MailInputError::Esmtp)
        );
    }

    #[test]
    fn zero_disables_size_gate_and_max_safe_limit_has_correct_boundary() {
        let mut p = profile();
        p.max_message_bytes = 0;
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=Infinity", true, p),
            Ok(())
        );
        p.max_message_bytes = 9_007_199_254_740_991;
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=9007199254740991", true, p),
            Ok(())
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=9007199254740992", true, p),
            Err(MailInputError::Size)
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=0x1fffffffffffff", true, p),
            Ok(())
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> SIZE=0x20000000000000", true, p),
            Err(MailInputError::Size)
        );
    }

    #[test]
    fn envelope_profile_and_unknown_extension_values_remain_separate() {
        let mut p = profile();
        let long = format!("FROM:<{}@example.test>", "x".repeat(65));
        assert_eq!(validate_mail(&long, true, p), Err(MailInputError::Address));
        p.address_profile = SmtpAddressProfile::Postel;
        assert_eq!(validate_mail(&long, true, p), Ok(()));
        assert_eq!(
            validate_mail("FROM:<a@example.test> SMTPUTF8 X-OPTION=abc", true, p),
            Ok(())
        );
        assert_eq!(
            validate_mail("FROM:<a@example.test> X-OPTION=abc", false, p),
            Err(MailInputError::Esmtp)
        );
    }
}

#[cfg(test)]
mod caller_golden_tests {
    use super::*;
    use serde_json::Value;

    fn source_text(value: &Value) -> &str {
        let text = value["utf8"].as_str().expect("well-formed source text");
        let units: Vec<u16> = value["utf16"]
            .as_array()
            .expect("independent source UTF-16")
            .iter()
            .map(|unit| u16::try_from(unit.as_u64().unwrap()).unwrap())
            .collect();
        assert_eq!(text.encode_utf16().collect::<Vec<_>>(), units);
        text
    }

    fn source_has_greeting_host(state: &Value) -> bool {
        assert_eq!(state["hello"]["kind"], "Object");
        let host = &state["hello"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| source_text(&entry["key"]) == "host")
            .expect("explicit source greeting host")["value"];
        match host["kind"].as_str().unwrap() {
            "String" => !source_text(&host["text"]).is_empty(),
            "Null" => false,
            _ => panic!("undeclared source greeting profile"),
        }
    }

    #[test]
    fn source_mail_composition_matches_predeclared_post_greeting_and_port_gate_scope() {
        use sha2::{Digest, Sha256};
        use std::collections::HashSet;
        use std::fmt::Write;

        let bytes = include_bytes!("../../tests/fixtures/haraka335-smtp-callers.json");
        assert_eq!(bytes.len(), 1_570_223);
        let mut digest = String::new();
        for byte in Sha256::digest(bytes) {
            write!(&mut digest, "{byte:02x}").unwrap();
        }
        assert_eq!(
            digest,
            "b108ccac560c35bf412e8c4d99abbcd025f86a7540e62a6b29c5741fa1e67bd4"
        );
        let corpus: Value = serde_json::from_slice(bytes).expect("actual copied caller oracle");
        assert_eq!(corpus["protocol"], "smtp-caller-method-reference-v1");
        assert_eq!(corpus["runtime"]["node"], "v24.22.1");
        assert_eq!(corpus["runtime"]["unicode"], "17.0");
        assert_eq!(
            corpus["runtime"]["node_sha256"],
            "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
        );
        assert_eq!(
            corpus["source"]["connection_sha256"],
            "e49ac35c4c8d2a99ed9c5c165185d3f4c1b1c4db0f8c250f500395c05fcf06c2"
        );
        assert_eq!(
            corpus["source"]["generator_sha256"],
            "0943ea520eb42650dbb03f90f4b48a57db5658ef33faa060dbe2b9f27fe16e2d"
        );
        let cases = corpus["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 452);
        let mut names = HashSet::new();
        let mut total = 0;
        let mut non_mail = 0;
        let mut missing_greeting = 0;
        let mut port_gate = 0;
        let mut unsupported_size_profile = 0;
        let mut matched = 0;
        let mut source_outcomes = [0usize; 4];
        for case in cases {
            let name = case["name"].as_str().unwrap();
            assert!(names.insert(name));
            let events = case["events"].as_array().unwrap();
            let observations = case["observations"].as_array().unwrap();
            assert_eq!(events.len(), observations.len());
            for (index, (event, observed)) in events.iter().zip(observations).enumerate() {
                total += 1;
                assert_eq!(
                    observed["ok"], true,
                    "{name} {index}: source handler completion"
                );
                let before = if index == 0 {
                    &case["initial"]
                } else {
                    &observations[index - 1]["state"]
                };
                // Eligibility is declared before inspecting this call's effects:
                // MAIL, past greeting/port-relay gates, supported SIZE profile.
                // The complete fixture and all excluded calls remain retained.
                if event["method"] != "cmd_mail" {
                    non_mail += 1;
                    continue;
                }
                if !source_has_greeting_host(before) {
                    missing_greeting += 1;
                    continue;
                }
                let relaying = before["relaying"].as_bool().unwrap();
                let port = case["profile"]["local_port"].as_u64().unwrap();
                if !relaying && matches!(port, 587 | 465) {
                    port_gate += 1;
                    continue;
                }
                let Some(maximum) = case["profile"]["max_bytes"]
                    .as_u64()
                    .filter(|&value| value <= 9_007_199_254_740_991)
                else {
                    unsupported_size_profile += 1;
                    continue;
                };
                let strict = !relaying && case["profile"]["strict_rfc1869"].as_bool().unwrap();
                assert_eq!(observed["resolved_strict_before"], strict);
                let selected = SmtpInputProfile {
                    rfc1869_strict: strict,
                    address_profile: if case["profile"]["postel"].as_bool().unwrap() {
                        SmtpAddressProfile::Postel
                    } else {
                        SmtpAddressProfile::Strict
                    },
                    max_message_bytes: maximum,
                    max_command_bytes: 65_536,
                };
                let actual = match validate_mail(
                    event["input"].as_str().unwrap(),
                    before["esmtp"].as_bool().unwrap(),
                    selected,
                ) {
                    Ok(()) => None,
                    Err(MailInputError::Preparse | MailInputError::Address) => Some(501),
                    Err(MailInputError::Esmtp) => Some(555),
                    Err(MailInputError::Size) => Some(550),
                    Err(MailInputError::Resource) => {
                        panic!("{name} {index}: bounded oracle exhausted resources")
                    }
                };
                let effects = observed["effects"].as_array().unwrap();
                let reply = effects.iter().find(|effect| effect["kind"] == "respond");
                let initialized = effects
                    .iter()
                    .any(|effect| effect["kind"] == "init_transaction_sink");
                let mail_hook = effects
                    .iter()
                    .any(|effect| effect["kind"] == "hook" && effect["name"] == "mail");
                let expected = if let Some(reply) = reply {
                    assert!(!initialized && !mail_hook, "{name} {index}");
                    let code = reply["code"].as_u64().unwrap();
                    source_outcomes[match code {
                        501 => 1,
                        555 => 2,
                        550 => 3,
                        _ => panic!("{name} {index}: unmodeled post-gate response"),
                    }] += 1;
                    Some(code)
                } else {
                    assert!(
                        initialized && mail_hook,
                        "{name} {index}: source core gates reached init/mail hook"
                    );
                    source_outcomes[0] += 1;
                    None
                };
                assert_eq!(actual, expected, "{name} call {index}");
                matched += 1;
            }
        }
        assert_eq!(total, 564);
        assert_eq!(
            (
                non_mail,
                missing_greeting,
                port_gate,
                unsupported_size_profile
            ),
            (241, 2, 2, 0)
        );
        assert_eq!(matched, 319);
        assert_eq!(source_outcomes, [215, 39, 23, 42]);
        assert_eq!(
            matched + non_mail + missing_greeting + port_gate + unsupported_size_profile,
            total
        );
    }
}
