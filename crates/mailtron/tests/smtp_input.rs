//! Copied Node Buffer/source-expression differential tests, not SMTP admission.
//! The oracle never executes Haraka, plugins, dispatch or session transitions.
use mailtron::smtp_input::{
    BufferEncoding, InputError, InputKind, InputLimits, decode_buffer, project_command,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write;

fn reference() -> Value {
    serde_json::from_str(include_str!("fixtures/node24-smtp-input.json"))
        .expect("unchanged copied-runtime fixture")
}

fn encoding(name: &str) -> BufferEncoding {
    match name {
        "utf8" => BufferEncoding::Utf8,
        "binary" => BufferEncoding::Latin1,
        _ => panic!("unknown reference encoding profile"),
    }
}

fn kind(name: &str) -> InputKind {
    match name {
        "command" => InputKind::Command,
        "unrecognized" => InputKind::UnrecognizedLine,
        "helo_non_ascii" => InputKind::HeloNonAscii,
        "ssl_on_plaintext" => InputKind::TlsOnPlainSocket,
        _ => panic!("unknown source projection branch"),
    }
}

fn unhex(input: &str) -> Vec<u8> {
    assert!(input.is_ascii());
    assert_eq!(input.len() % 2, 0);
    (0..input.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&input[offset..offset + 2], 16).expect("byte hex"))
        .collect()
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().expect("reference string field")
}

#[test]
fn all_focused_bytes_and_four_explicit_projection_profiles_match() {
    let fixture = reference();
    assert_eq!(fixture["protocol"], "smtp-input-reference-v1");
    assert_eq!(fixture["runtime"]["node"], "v24.22.1");
    assert_eq!(fixture["runtime"]["unicode"], "17.0");
    assert_eq!(fixture["runtime"]["icu"], "78.3");
    assert_eq!(
        fixture["runtime"]["executable_sha256"],
        "e32e2d16081cf644f88392934288086e7662529d0d43277c34f7aad2207cfafb"
    );
    assert_eq!(
        fixture["source"]["connection"],
        "e49ac35c4c8d2a99ed9c5c165185d3f4c1b1c4db0f8c250f500395c05fcf06c2"
    );
    assert_eq!(
        fixture["source"]["transaction"],
        "e17ef0bac2d84934bec67c13c8cc2e5230e01e37ed0d5870269c0c4049172e45"
    );
    assert_eq!(
        fixture["source"]["generator_sha256"],
        "47cf10c677e28fb63e97edac39a58d3ee1a527333b5dba361101fd71f8c5eddb"
    );
    let fixture_bytes = include_bytes!("fixtures/node24-smtp-input.json");
    assert_eq!(fixture_bytes.len(), 268_421);
    let mut fixture_hash = Sha256::new();
    fixture_hash.update(fixture_bytes);
    assert_eq!(
        finish_hash(fixture_hash),
        "8a58bb71a0dc5c3e9049bc65e3f5974cd785f1685e0d1a70f019a5b2b4b155e6"
    );

    let cases = fixture["focused"].as_array().expect("focused source cases");
    assert_eq!(cases.len(), 311);
    let mut names = HashSet::new();
    let mut outcomes = 0;
    for case in cases {
        let name = text(case, "name");
        assert!(names.insert(name), "duplicate case name");
        let raw = unhex(text(case, "bytes_hex"));
        let observations = case["observations"].as_array().expect("profile outcomes");
        assert_eq!(observations.len(), 4, "{name}");
        for (index, observation) in observations.iter().enumerate() {
            let expected_encoding = if index < 2 { "utf8" } else { "binary" };
            assert_eq!(observation["encoding"], expected_encoding, "{name}");
            assert_eq!(observation["helo"], index % 2 == 1, "{name}");
            let selected = encoding(expected_encoding);
            let decoded = decode_buffer(&raw, selected, InputLimits::default())
                .unwrap_or_else(|error| panic!("{name} decode profile {index}: {error:?}"));
            assert_eq!(
                decoded.as_str(),
                text(observation, "decoded"),
                "{name} {index}"
            );
            let actual = project_command(&raw, selected, index % 2 == 1, InputLimits::default())
                .unwrap_or_else(|error| panic!("{name} projection profile {index}: {error:?}"));
            assert_eq!(
                actual.current_line(),
                text(observation, "current_line"),
                "{name} {index}"
            );
            assert_eq!(
                actual.kind(),
                kind(text(observation, "classification")),
                "{name} {index}"
            );
            assert_eq!(
                actual.command(),
                observation["command"].as_str(),
                "{name} {index}"
            );
            assert_eq!(
                actual.method(),
                observation["method"].as_str(),
                "{name} {index}"
            );
            assert_eq!(
                actual.remaining(),
                observation["remaining"].as_str(),
                "{name} {index}"
            );
            outcomes += 1;
        }
    }
    assert_eq!(outcomes, 1_244);
}

fn update_frame(hash: &mut Sha256, decoded: &str) {
    let size = u32::try_from(decoded.len()).expect("bounded decoded byte length");
    hash.update(size.to_le_bytes());
    hash.update(decoded.as_bytes());
}

fn finish_hash(hash: Sha256) -> String {
    let mut hex = String::new();
    for byte in hash.finalize() {
        write!(&mut hex, "{byte:02x}").expect("digest output");
    }
    hex
}

#[test]
fn every_one_and_two_byte_buffer_matches_the_independent_framed_digests() {
    let fixture = reference();
    assert_eq!(fixture["digest_protocol"]["algorithm"], "sha256");
    assert_eq!(
        fixture["digest_protocol"]["record"],
        "uint32LE(UTF8 output byte length) followed by exact UTF8 bytes of Buffer.toString(encoding)"
    );
    let sweeps = fixture["decoding_sweeps"]
        .as_array()
        .expect("all-byte sweeps");
    assert_eq!(sweeps.len(), 4);
    let mut profiles = HashSet::new();
    let mut total_records = 0usize;
    for sweep in sweeps {
        let name = text(sweep, "encoding");
        let width = sweep["width"].as_u64().unwrap();
        assert!(profiles.insert((name, width)), "duplicate decoding sweep");
        let selected = encoding(name);
        let mut aggregate = Sha256::new();
        let mut records = 0usize;
        match width {
            1 => {
                assert_eq!(sweep["records"], 256);
                for byte in 0..=u8::MAX {
                    let decoded = decode_buffer(&[byte], selected, InputLimits::default())
                        .unwrap_or_else(|error| panic!("one-byte {name}: {error:?}"));
                    update_frame(&mut aggregate, decoded.as_str());
                    records += 1;
                }
            }
            2 => {
                assert_eq!(sweep["records"], 65_536);
                let groups = sweep["groups"].as_array().expect("first-byte groups");
                assert_eq!(groups.len(), 256);
                for first in 0..=u8::MAX {
                    let expected = &groups[usize::from(first)];
                    assert_eq!(expected["first_byte"], first);
                    assert_eq!(expected["records"], 256);
                    let mut group = Sha256::new();
                    for second in 0..=u8::MAX {
                        let decoded =
                            decode_buffer(&[first, second], selected, InputLimits::default())
                                .unwrap_or_else(|error| panic!("two-byte {name}: {error:?}"));
                        update_frame(&mut aggregate, decoded.as_str());
                        update_frame(&mut group, decoded.as_str());
                        records += 1;
                    }
                    assert_eq!(
                        finish_hash(group),
                        text(expected, "sha256"),
                        "{name}, first={first}"
                    );
                }
            }
            _ => panic!("unclassified reference byte width"),
        }
        assert_eq!(
            finish_hash(aggregate),
            text(sweep, "sha256"),
            "{name}, width={width}"
        );
        total_records += records;
    }
    assert_eq!(total_records, 131_584);
}

fn assert_decode_error(
    raw: &[u8],
    selected: BufferEncoding,
    limits: InputLimits,
    expected: InputError,
) {
    match decode_buffer(raw, selected, limits) {
        Ok(_) => panic!("unexpected decoded result"),
        Err(error) => assert_eq!(error, expected),
    }
}

fn assert_projection_error(
    raw: &[u8],
    selected: BufferEncoding,
    helo: bool,
    limits: InputLimits,
    expected: InputError,
) {
    match project_command(raw, selected, helo, limits) {
        Ok(_) => panic!("unexpected command projection"),
        Err(error) => assert_eq!(error, expected),
    }
}

#[test]
fn resource_settings_and_preflight_work_are_explicit_before_decoding() {
    let defaults = InputLimits::default();
    assert_eq!(defaults.max_input_bytes, 65_536);
    assert_eq!(defaults.max_output_bytes, 262_144);
    assert_eq!(defaults.work_units, 8_000_000);
    for limits in [
        InputLimits {
            max_input_bytes: 0,
            ..defaults
        },
        InputLimits {
            max_output_bytes: 0,
            ..defaults
        },
        InputLimits {
            work_units: 0,
            ..defaults
        },
        InputLimits {
            max_input_bytes: 1_048_577,
            ..defaults
        },
        InputLimits {
            max_output_bytes: 8_388_609,
            ..defaults
        },
        InputLimits {
            work_units: 64_000_001,
            ..defaults
        },
    ] {
        assert_decode_error(b"", BufferEncoding::Utf8, limits, InputError::InvalidLimits);
        assert_projection_error(
            b"",
            BufferEncoding::Latin1,
            false,
            limits,
            InputError::InvalidLimits,
        );
    }
    let ceilings = InputLimits {
        max_input_bytes: 1_048_576,
        max_output_bytes: 8_388_608,
        work_units: 64_000_000,
    };
    assert!(decode_buffer(b"", BufferEncoding::Utf8, ceilings).is_ok());
    assert!(project_command(b"", BufferEncoding::Latin1, false, ceilings).is_ok());
    for raw in [b"".as_slice(), b"\xff", b"MAIL \xff\r\n", "é".as_bytes()] {
        let exact_work = 32 * raw.len() + 32;
        for selected in [BufferEncoding::Utf8, BufferEncoding::Latin1] {
            let limits = InputLimits {
                work_units: exact_work,
                ..defaults
            };
            assert!(decode_buffer(raw, selected, limits).is_ok());
            assert!(project_command(raw, selected, false, limits).is_ok());
            let short = InputLimits {
                work_units: exact_work - 1,
                ..defaults
            };
            assert_decode_error(raw, selected, short, InputError::LimitExceeded);
            assert_projection_error(raw, selected, false, short, InputError::LimitExceeded);
        }
    }
    let exact_input = vec![b'A'; defaults.max_input_bytes];
    assert!(decode_buffer(&exact_input, BufferEncoding::Utf8, defaults).is_ok());
    assert!(project_command(&exact_input, BufferEncoding::Utf8, false, defaults).is_ok());
    let over_input = vec![b'A'; defaults.max_input_bytes + 1];
    assert_decode_error(
        &over_input,
        BufferEncoding::Utf8,
        defaults,
        InputError::LimitExceeded,
    );
    assert_projection_error(
        &over_input,
        BufferEncoding::Latin1,
        false,
        defaults,
        InputError::LimitExceeded,
    );
}

#[test]
fn decoded_byte_expansion_and_total_method_output_have_exact_limits() {
    let defaults = InputLimits::default();
    let raw = b"\xffA\xff";
    let exact_decode = InputLimits {
        max_output_bytes: 7,
        ..defaults
    };
    let decoded =
        decode_buffer(raw, BufferEncoding::Utf8, exact_decode).expect("seven decoded bytes");
    assert_eq!(decoded.as_str(), "�A�");
    assert_decode_error(
        raw,
        BufferEncoding::Utf8,
        InputLimits {
            max_output_bytes: 6,
            ..defaults
        },
        InputError::LimitExceeded,
    );
    let exact_projection = InputLimits {
        max_output_bytes: 18,
        ..defaults
    };
    let projected =
        project_command(raw, BufferEncoding::Utf8, false, exact_projection).expect("7+11 bytes");
    assert_eq!(projected.current_line(), "�A�");
    assert_eq!(projected.method(), Some("cmd_�a�"));
    assert_projection_error(
        raw,
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 17,
            ..defaults
        },
        InputError::LimitExceeded,
    );

    let latin = decode_buffer(
        b"\x80\xff",
        BufferEncoding::Latin1,
        InputLimits {
            max_output_bytes: 4,
            ..defaults
        },
    )
    .expect("two Latin1 scalars");
    assert_eq!(latin.as_str(), "\u{80}ÿ");
    assert_decode_error(
        b"\x80\xff",
        BufferEncoding::Latin1,
        InputLimits {
            max_output_bytes: 3,
            ..defaults
        },
        InputError::LimitExceeded,
    );

    let unicode = "İΣ".as_bytes();
    let projected = project_command(
        unicode,
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 13,
            ..defaults
        },
    )
    .expect("contextual lowercase expansion");
    assert_eq!(projected.method(), Some("cmd_i\u{307}ς"));
    assert_projection_error(
        unicode,
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 12,
            ..defaults
        },
        InputError::LimitExceeded,
    );

    let empty = decode_buffer(
        b"",
        BufferEncoding::Utf8,
        InputLimits {
            max_output_bytes: 1,
            ..defaults
        },
    )
    .expect("empty decoded buffer");
    assert_eq!(empty.as_str(), "");
    let projected = project_command(
        b"",
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 4,
            ..defaults
        },
    )
    .expect("empty command has cmd_ method");
    assert_eq!(projected.current_line(), "");
    assert_eq!(projected.command(), Some(""));
    assert_eq!(projected.method(), Some("cmd_"));
    assert_eq!(projected.remaining(), Some(""));
    assert_projection_error(
        b"",
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 3,
            ..defaults
        },
        InputError::LimitExceeded,
    );
}

#[test]
fn decoded_intermediate_gate_precedes_newline_removal_and_rejection_branches() {
    let defaults = InputLimits::default();
    // Final HELO rejection retains two bytes, but the decoded intermediate has
    // three bytes. Both gates are intentional parts of the resource contract.
    assert_projection_error(
        "é\n".as_bytes(),
        BufferEncoding::Utf8,
        true,
        InputLimits {
            max_output_bytes: 2,
            ..defaults
        },
        InputError::LimitExceeded,
    );
    let projected = project_command(
        "é\n".as_bytes(),
        BufferEncoding::Utf8,
        true,
        InputLimits {
            max_output_bytes: 3,
            ..defaults
        },
    )
    .expect("intermediate fits");
    assert_eq!(projected.current_line(), "é");
    assert_eq!(projected.kind(), InputKind::HeloNonAscii);
    assert!(projected.method().is_none());
    assert_projection_error(
        b"X \n\r",
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 3,
            ..defaults
        },
        InputError::LimitExceeded,
    );
    let projected = project_command(
        b"X \n\r",
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: 4,
            ..defaults
        },
    )
    .expect("unrecognized projection fits");
    assert_eq!(projected.current_line(), "X \r");
    assert_eq!(projected.kind(), InputKind::UnrecognizedLine);
    assert!(projected.command().is_none());
    assert!(projected.remaining().is_none());
}

#[test]
fn command_data_preserves_javascript_line_and_tls_prefix_quirks() {
    let defaults = InputLimits::default();
    let raw = "\u{116}\r\n\u{103}\u{100}".as_bytes();
    for helo in [false, true] {
        let projected = project_command(raw, BufferEncoding::Utf8, helo, defaults)
            .expect("pure TLS prefix projection");
        assert_eq!(projected.current_line(), "\u{116}\u{103}\u{100}");
        assert_eq!(projected.kind(), InputKind::TlsOnPlainSocket);
        assert!(projected.command().is_none());
    }
    let ascii = project_command(b"\x16\x03\x01", BufferEncoding::Utf8, false, defaults)
        .expect("ASCII branch has no TLS test");
    assert_eq!(ascii.kind(), InputKind::Command);
    assert_eq!(ascii.command(), Some("\x16\x03\x01"));
    assert_eq!(ascii.method(), Some("cmd_\x16\x03\x01"));
    for ending in ["\r", "\u{2028}", "\u{2029}"] {
        let whole_verb = format!("A{ending}");
        let projected =
            project_command(whole_verb.as_bytes(), BufferEncoding::Utf8, false, defaults)
                .expect("verb includes line terminator");
        assert_eq!(projected.kind(), InputKind::Command);
        assert_eq!(projected.command(), Some(whole_verb.as_str()));
        let arguments = format!("A B{ending}");
        let projected =
            project_command(arguments.as_bytes(), BufferEncoding::Utf8, false, defaults)
                .expect("unrecognized regex result");
        assert_eq!(projected.kind(), InputKind::UnrecognizedLine);
        assert!(projected.method().is_none());
    }
    let raw = "X".repeat(5_000);
    let projected = project_command(raw.as_bytes(), BufferEncoding::Utf8, false, defaults)
        .expect("no hidden 4096-byte sender-normalizer cap");
    assert_eq!(projected.command(), Some(raw.as_str()));
    let expected_method = format!("cmd_{}", "x".repeat(5_000));
    assert_eq!(projected.method(), Some(expected_method.as_str()));
}

#[test]
fn errors_do_not_retain_or_format_command_credentials() {
    let secret = "AUTH PLAIN c3VwZXItc2VjcmV0";
    let limits = InputLimits {
        max_input_bytes: 1,
        ..InputLimits::default()
    };
    for error in [
        decode_buffer(secret.as_bytes(), BufferEncoding::Utf8, limits)
            .err()
            .expect("input limit"),
        project_command(secret.as_bytes(), BufferEncoding::Latin1, false, limits)
            .err()
            .expect("projection input limit"),
    ] {
        assert_eq!(error, InputError::LimitExceeded);
        let message = format!("{error} {error:?}");
        assert!(message.len() < 128);
        assert!(!message.contains(secret));
        assert!(!message.contains("c3VwZXItc2VjcmV0"));
    }
}

#[test]
fn maximum_profile_bounds_worst_case_decoding_and_method_expansion() {
    // Local resource policy, not a claim that SMTP admits a 1 MiB command.
    let raw = vec![0xff; 1_048_576];
    let limits = InputLimits {
        max_input_bytes: raw.len(),
        max_output_bytes: 6 * raw.len() + 4,
        work_units: 64_000_000,
    };
    let projected = project_command(&raw, BufferEncoding::Utf8, false, limits)
        .expect("bounded replacement text and method output");
    assert_eq!(projected.kind(), InputKind::Command);
    assert_eq!(projected.current_line().len(), 3 * raw.len());
    assert!(projected.current_line().chars().all(|c| c == '\u{fffd}'));
    assert_eq!(projected.command(), Some(projected.current_line()));
    assert_eq!(projected.remaining(), Some(""));
    assert_eq!(projected.method().expect("method").len(), 3 * raw.len() + 4);
    assert_projection_error(
        &raw,
        BufferEncoding::Utf8,
        false,
        InputLimits {
            max_output_bytes: limits.max_output_bytes - 1,
            ..limits
        },
        InputError::LimitExceeded,
    );
    let over_input = vec![0xff; raw.len() + 1];
    assert_projection_error(
        &over_input,
        BufferEncoding::Utf8,
        false,
        limits,
        InputError::LimitExceeded,
    );
}
