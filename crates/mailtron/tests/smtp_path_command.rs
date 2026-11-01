//! Independent copied haraka-utils 2.2.1 RFC1869 observations on strings.
//! This pre-parser does not validate addresses, build parameter maps, authorize
//! senders, or establish SMTP wire acceptance.
use mailtron::smtp_path_command::{PathCommand, PreparseError, PreparseLimits, parse_path_command};
use serde_json::Value;
use std::collections::HashSet;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/haraka-utils221-rfc1869.json"))
        .expect("losslessly compacted copied pure-helper reference")
}

fn captured_text(value: &Value) -> &str {
    assert_eq!(value.as_object().expect("text descriptor").len(), 1);
    value["utf8"].as_str().expect("validated UTF-8 projection")
}

fn source_error(message: &str) -> PreparseError {
    if message == "Invalid format of mail command: missing FROM: prefix"
        || message == "Invalid format of rcpt command: missing TO: prefix"
    {
        PreparseError::MissingPrefix
    } else if message.starts_with("Syntax error in parameters (\"") && message.ends_with("\")") {
        PreparseError::InvalidParameters
    } else if message.starts_with("Invalid format of mail command: ")
        || message.starts_with("Invalid format of rcpt command: ")
    {
        PreparseError::RequiresBrackets
    } else {
        panic!("unclassified copied-helper error: {message}")
    }
}

#[test]
fn every_copied_string_and_both_command_strict_profiles_match() {
    let reference = fixture();
    assert_eq!(reference["protocol"], "rfc1869-reference-v1");
    assert_eq!(reference["runtime"]["node"], "v24.22.1");
    assert_eq!(reference["runtime"]["unicode"], "17.0");
    assert_eq!(reference["runtime"]["icu"], "78.3");
    assert_eq!(reference["source"]["package"], "haraka-utils");
    assert_eq!(reference["source"]["version"], "2.2.1");
    assert_eq!(
        reference["source"]["sha256"],
        "42f78da04b7da62af917790911affdb8de02b96a84b7ed57720238599bd31bab"
    );
    assert_eq!(
        reference["source"]["generator_sha256"],
        "d1c8cf7dcf40e6ec78ecb0c1becf6a3ba2cd9595704692a19d66951da6623dee"
    );
    assert_eq!(
        reference["compaction"]["original_sha256"],
        "01059902496e21347dd9762a593ac502615b9478211061c2691417301d7a7af3"
    );
    assert_eq!(reference["compaction"]["original_bytes"], 2_090_164);
    assert_eq!(reference["compaction"]["descriptors_compacted"], 8_464);

    let cases = reference["cases"].as_array().expect("copied cases");
    assert_eq!(cases.len(), 1_640);
    let mut names = HashSet::new();
    let mut outcomes = 0;
    let mut descriptors = 0;
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        assert!(names.insert(name), "duplicate case {name}");
        let input = case["input"].as_str().expect("string input");
        let observations = case["observations"].as_array().expect("profiles");
        assert_eq!(observations.len(), 4, "{name}");
        for (index, observation) in observations.iter().enumerate() {
            let (kind, command_name) = if index < 2 {
                (PathCommand::Mail, "mail")
            } else {
                (PathCommand::Rcpt, "rcpt")
            };
            let strict = index % 2 == 1;
            assert_eq!(observation["type"], command_name, "{name}");
            assert_eq!(observation["strict"], strict, "{name}");
            let actual = parse_path_command(kind, input, strict, PreparseLimits::default());
            if observation["ok"].as_bool().expect("observed success") {
                let values = observation["values"]
                    .as_array()
                    .expect("ordered helper values");
                assert!(!values.is_empty(), "{name}");
                descriptors += values.len();
                let parsed = actual.unwrap_or_else(|error| {
                    panic!("{name}, {command_name}, strict={strict}: unexpected {error:?}")
                });
                assert_eq!(parsed.address(), captured_text(&values[0]), "{name}");
                let parameters: Vec<&str> = values[1..].iter().map(captured_text).collect();
                assert_eq!(parsed.parameters(), parameters, "{name}");
            } else {
                assert_eq!(observation["error"]["name"], "Error", "{name}");
                descriptors += 1;
                let expected = source_error(captured_text(&observation["error"]["message"]));
                match actual {
                    Ok(_) => {
                        panic!("{name}, {command_name}, strict={strict}: unexpectedly accepted")
                    }
                    Err(error) => {
                        assert_eq!(error, expected, "{name}, {command_name}, strict={strict}")
                    }
                }
            }
            outcomes += 1;
        }
    }
    assert_eq!(outcomes, 6_560);
    assert_eq!(descriptors, 8_464);
}

fn assert_error(input: &str, strict: bool, limits: PreparseLimits, expected: PreparseError) {
    match parse_path_command(PathCommand::Mail, input, strict, limits) {
        Ok(_) => panic!("unexpectedly accepted a rejected pre-parser case"),
        Err(error) => assert_eq!(error, expected),
    }
}

fn assert_parts(kind: PathCommand, input: &str, strict: bool, address: &str, parameters: &[&str]) {
    let parsed = parse_path_command(kind, input, strict, PreparseLimits::default())
        .unwrap_or_else(|error| panic!("unexpected pre-parser rejection: {error:?}"));
    assert_eq!(parsed.address(), address);
    assert_eq!(parsed.parameters(), parameters);
}

#[test]
fn limits_are_validated_and_preflight_work_precedes_syntax() {
    let defaults = PreparseLimits::default();
    assert_eq!(defaults.max_input_bytes, 65_536);
    assert_eq!(defaults.max_tail_tokens, 4_096);
    assert_eq!(defaults.work_units, 8_000_000);
    for limits in [
        PreparseLimits {
            max_input_bytes: 0,
            ..defaults
        },
        PreparseLimits {
            max_tail_tokens: 0,
            ..defaults
        },
        PreparseLimits {
            work_units: 0,
            ..defaults
        },
        PreparseLimits {
            max_input_bytes: 1_048_577,
            ..defaults
        },
        PreparseLimits {
            max_tail_tokens: 65_537,
            ..defaults
        },
        PreparseLimits {
            work_units: 64_000_001,
            ..defaults
        },
    ] {
        assert_error("wrong prefix", false, limits, PreparseError::InvalidLimits);
    }
    let ceilings = PreparseLimits {
        max_input_bytes: 1_048_576,
        max_tail_tokens: 65_536,
        work_units: 64_000_000,
    };
    assert!(parse_path_command(PathCommand::Mail, "FROM:<>", false, ceilings).is_ok());

    for input in [
        "FROM:<>",
        "FROM:<é@example.invalid> X=1",
        "wrong prefix",
        "",
    ] {
        let exact_work = 16 * input.len() + 2;
        let limits = PreparseLimits {
            work_units: exact_work,
            ..defaults
        };
        let exact = parse_path_command(PathCommand::Mail, input, false, limits);
        if input.starts_with("FROM:") {
            assert!(exact.is_ok());
        } else {
            match exact {
                Err(error) => assert_eq!(error, PreparseError::MissingPrefix),
                Ok(_) => panic!("invalid prefix accepted"),
            }
        }
        assert_error(
            input,
            false,
            PreparseLimits {
                work_units: exact_work - 1,
                ..defaults
            },
            PreparseError::LimitExceeded,
        );
    }
}

#[test]
fn input_byte_and_peeled_token_limits_have_exact_boundaries() {
    for input in ["FROM:<>", "FROM:<é@example.invalid>", "FROM:<>   "] {
        let limits = PreparseLimits {
            max_input_bytes: input.len(),
            ..PreparseLimits::default()
        };
        assert!(parse_path_command(PathCommand::Mail, input, false, limits).is_ok());
        assert_error(
            input,
            false,
            PreparseLimits {
                max_input_bytes: input.len() - 1,
                ..limits
            },
            PreparseError::LimitExceeded,
        );
    }
    let one = PreparseLimits {
        max_tail_tokens: 1,
        ..PreparseLimits::default()
    };
    assert!(parse_path_command(PathCommand::Mail, "FROM:<> X=1", false, one).is_ok());
    assert_error("FROM:<> X=1 Y=2", false, one, PreparseError::LimitExceeded);
    let two = PreparseLimits {
        max_tail_tokens: 2,
        ..one
    };
    assert!(parse_path_command(PathCommand::Mail, "FROM:<> X=1 Y=2", false, two).is_ok());
    // Strict mode retains prefix whitespace: both tokens are peeled, then the
    // first is promoted to the address before the bracket requirement fails.
    assert_error("FROM: X=1 Y=2", true, one, PreparseError::LimitExceeded);
    assert_error("FROM: X=1 Y=2", true, two, PreparseError::RequiresBrackets);
    assert_error("FROM:<> X=", false, one, PreparseError::InvalidParameters);
}

#[test]
fn whitespace_uses_the_complete_ecmascript_set_and_keeps_nonmembers() {
    let whitespace = [
        '\u{0009}', '\u{000a}', '\u{000b}', '\u{000c}', '\u{000d}', ' ', '\u{00a0}', '\u{1680}',
        '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}',
        '\u{2007}', '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}',
        '\u{205f}', '\u{3000}', '\u{feff}',
    ];
    for ws in whitespace {
        let input = format!("FROM:{ws}<u@example.invalid>{ws}X=1{ws}");
        assert_parts(
            PathCommand::Mail,
            &input,
            false,
            "<u@example.invalid>",
            &["X=1"],
        );
        assert_error(
            &input,
            true,
            PreparseLimits::default(),
            PreparseError::InvalidParameters,
        );
    }
    for nonmember in ['\u{0085}', '\u{180e}', '\u{200b}'] {
        let address = format!("{nonmember}<>");
        assert_parts(
            PathCommand::Mail,
            &format!("FROM:{address}"),
            false,
            &address,
            &[],
        );
    }
}

#[test]
fn quoted_paths_parameter_order_and_multiline_quirks_stay_data() {
    assert_parts(PathCommand::Mail, "FROM:", false, "<>", &[]);
    assert_parts(PathCommand::Rcpt, "TO:", false, "", &[]);
    assert_parts(
        PathCommand::Rcpt,
        "to:u@example.invalid",
        false,
        "<u@example.invalid>",
        &[],
    );
    assert_parts(PathCommand::Rcpt, "TO:postmaster", false, "postmaster", &[]);
    assert_parts(
        PathCommand::Mail,
        "FROM:<\"A B\"@example.invalid> X=1 x=2 X",
        true,
        "<\"A B\"@example.invalid>",
        &["X=1", "x=2", "X"],
    );
    assert_parts(
        PathCommand::Mail,
        "FROM:<>\nSIZE=1",
        true,
        "<>",
        &["SIZE=1"],
    );
    assert_parts(
        PathCommand::Mail,
        "FROM:<> X=\u{007f}",
        true,
        "<>",
        &["X=\u{007f}"],
    );
    assert_error(
        "FROM:<u@example.invalid\n> SIZE=1",
        false,
        PreparseLimits::default(),
        PreparseError::InvalidParameters,
    );
    assert_error(
        "FROM:<> SIZE=1=2",
        false,
        PreparseLimits::default(),
        PreparseError::InvalidParameters,
    );
    assert_error(
        "FROM:postmaster",
        true,
        PreparseLimits::default(),
        PreparseError::RequiresBrackets,
    );
}

#[test]
fn errors_do_not_echo_untrusted_command_or_parameter_values() {
    let marker = "SYNTHETIC_PRIVATE_ADDRESS_MARKER";
    for (input, strict, limits) in [
        (format!("{marker}:<>"), false, PreparseLimits::default()),
        (
            format!("FROM:<{marker}@example.invalid> X=1=2"),
            false,
            PreparseLimits::default(),
        ),
        (
            format!("FROM:{marker}@example.invalid"),
            true,
            PreparseLimits::default(),
        ),
        (
            format!("FROM:<{marker}@example.invalid>"),
            false,
            PreparseLimits {
                work_units: 1,
                ..PreparseLimits::default()
            },
        ),
        (
            format!("FROM:<{marker}@example.invalid>"),
            false,
            PreparseLimits {
                max_input_bytes: 0,
                ..PreparseLimits::default()
            },
        ),
    ] {
        match parse_path_command(PathCommand::Mail, &input, strict, limits) {
            Ok(_) => panic!("expected a metadata-only error"),
            Err(error) => {
                assert!(!error.to_string().contains(marker));
                assert!(!format!("{error:?}").contains(marker));
            }
        }
    }
}

#[test]
fn maximum_profiles_bound_large_data_and_many_tail_tokens() {
    // These are local resource-policy cases, not SMTP wire-size assertions.
    let limits = PreparseLimits {
        max_input_bytes: 1_048_576,
        max_tail_tokens: 65_536,
        work_units: 64_000_000,
    };
    let input = format!("FROM:<{}>", "x".repeat(limits.max_input_bytes - 7));
    assert_eq!(input.len(), limits.max_input_bytes);
    let parsed = parse_path_command(PathCommand::Mail, &input, true, limits)
        .expect("bounded path data before address grammar");
    assert_eq!(parsed.address(), &input[5..]);
    assert!(parsed.parameters().is_empty());
    assert_error(&(input + " "), true, limits, PreparseError::LimitExceeded);

    let input = format!("FROM:<>{}", " X".repeat(limits.max_tail_tokens));
    let parsed = parse_path_command(PathCommand::Mail, &input, true, limits)
        .expect("exact bounded tail-token count");
    assert_eq!(parsed.address(), "<>");
    assert_eq!(parsed.parameters().len(), limits.max_tail_tokens);
    assert!(parsed.parameters().iter().all(|value| value == "X"));
    assert_error(&(input + " Y"), true, limits, PreparseError::LimitExceeded);
}
