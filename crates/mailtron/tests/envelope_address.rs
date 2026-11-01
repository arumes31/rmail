//! Synthetic differential contract for the copied @haraka/email-address 3.1.6.
//! The fixture was captured offline on copied Node 24; no live mail is involved.
use mailtron::envelope_address::{EnvelopeErrorKind, EnvelopeProfile, parse_envelope};
use serde::Deserialize;

#[derive(Deserialize)]
struct Corpus {
    runtime: Runtime,
    envelope: Vec<Case>,
}

#[derive(Deserialize)]
struct Runtime {
    node: String,
    unicode: String,
    icu: String,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    input_kind: String,
    input: String,
    strict: Observation,
    postel: Observation,
}

#[derive(Deserialize)]
struct Observation {
    ok: bool,
    value: Option<Success>,
    error: Option<ReferenceError>,
}

#[derive(Deserialize)]
struct Success {
    parsed: Parsed,
    original: String,
    is_null: bool,
    format_original: String,
    format_ascii: String,
}

#[derive(Deserialize)]
struct Parsed {
    user: String,
    host: String,
    original_host: Option<String>,
    #[serde(default)]
    is_utf8: bool,
}

#[derive(Deserialize)]
struct ReferenceError {
    name: String,
    message: String,
}

fn corpus() -> Corpus {
    serde_json::from_str(include_str!("fixtures/haraka316-envelope.json"))
        .expect("synthetic copied-parser fixture")
}

fn reference_error(message: &str) -> (EnvelopeErrorKind, Option<usize>) {
    let position = message
        .strip_prefix("Invalid RFC-5321 address at position ")
        .and_then(|suffix| suffix.split_once(':'))
        .map(|(position, _)| position.parse().expect("reference UTF-16 position"));
    let kind = if message.starts_with("RFC-5321 path exceeds ") {
        EnvelopeErrorKind::PathTooLong
    } else if message.starts_with("RFC-5321 local-part exceeds ") {
        EnvelopeErrorKind::LocalPartTooLong
    } else if message == "RFC-5321 domain exceeds 255 octets" {
        EnvelopeErrorKind::DomainTooLong
    } else if message.ends_with("sub-domain label exceeds 63 octets") {
        EnvelopeErrorKind::LabelTooLong
    } else if message == "invalid IDN domain" {
        EnvelopeErrorKind::InvalidIdn
    } else if message.contains("address literal") {
        EnvelopeErrorKind::InvalidLiteral
    } else if position.is_some() {
        EnvelopeErrorKind::InvalidSyntax
    } else {
        panic!("Unclassified synthetic reference error: {message}");
    };
    (kind, position)
}

fn rejected(input: &str, profile: EnvelopeProfile) -> (EnvelopeErrorKind, Option<usize>) {
    match parse_envelope(input, profile) {
        Ok(_) => panic!("accepted observed synthetic rejection"),
        Err(error) => (error.kind(), error.position()),
    }
}

#[test]
fn strict_and_postel_match_the_copied_parser_observations() {
    let corpus = corpus();
    assert_eq!(corpus.runtime.node, "v24.22.1");
    assert_eq!(corpus.runtime.unicode, "17.0");
    assert_eq!(corpus.runtime.icu, "78.3");
    assert_eq!(corpus.envelope.len(), 1993);
    assert_eq!(
        corpus.envelope.iter().filter(|case| case.strict.ok).count(),
        993
    );
    assert_eq!(
        corpus.envelope.iter().filter(|case| case.postel.ok).count(),
        1124
    );

    for case in &corpus.envelope {
        assert_eq!(case.input_kind, "string", "{}", case.name);
        for (name, profile, observed) in [
            ("strict", EnvelopeProfile::Strict, &case.strict),
            ("postel", EnvelopeProfile::Postel, &case.postel),
        ] {
            let actual = parse_envelope(&case.input, profile);
            if observed.ok {
                let expected = observed.value.as_ref().expect("captured successful value");
                assert!(observed.error.is_none());
                let actual = actual.unwrap_or_else(|error| {
                    panic!("{} {name}: rejected with {:?}", case.name, error.kind())
                });
                assert_eq!(actual.original(), expected.original, "{} {name}", case.name);
                assert_eq!(actual.user(), expected.parsed.user, "{} {name}", case.name);
                assert_eq!(actual.host(), expected.parsed.host, "{} {name}", case.name);
                assert_eq!(
                    actual.original_host(),
                    expected.parsed.original_host.as_deref(),
                    "{} {name}",
                    case.name
                );
                assert_eq!(
                    actual.is_utf8(),
                    expected.parsed.is_utf8,
                    "{} {name}",
                    case.name
                );
                assert_eq!(actual.is_null(), expected.is_null, "{} {name}", case.name);
                assert_eq!(
                    actual.format(false),
                    expected.format_original,
                    "{} {name}",
                    case.name
                );
                assert_eq!(
                    actual.format(true),
                    expected.format_ascii,
                    "{} {name}",
                    case.name
                );
            } else {
                let expected = observed.error.as_ref().expect("captured parser error");
                assert!(observed.value.is_none());
                assert_eq!(expected.name, "Error", "{} {name}", case.name);
                let (kind, position) = reference_error(&expected.message);
                let actual = match actual {
                    Ok(_) => panic!("{} {name}: accepted reference rejection", case.name),
                    Err(error) => error,
                };
                assert_eq!(actual.kind(), kind, "{} {name}", case.name);
                assert_eq!(actual.position(), position, "{} {name}", case.name);
            }
        }
    }
}

#[test]
fn null_and_postmaster_paths_keep_distinct_serialization() {
    for profile in [EnvelopeProfile::Strict, EnvelopeProfile::Postel] {
        for input in ["", "<>"] {
            let parsed = parse_envelope(input, profile)
                .unwrap_or_else(|error| panic!("null path rejected with {:?}", error.kind()));
            assert_eq!(parsed.original(), input);
            assert!(parsed.is_null());
            assert_eq!(parsed.user(), "");
            assert_eq!(parsed.host(), "");
            assert_eq!(parsed.original_host(), None);
            assert!(!parsed.is_utf8());
            assert_eq!(parsed.format(false), "<>");
            assert_eq!(parsed.format(true), "<>");
        }
        for input in ["PoStMaStEr", "<PoStMaStEr>"] {
            let parsed = parse_envelope(input, profile)
                .unwrap_or_else(|error| panic!("postmaster rejected with {:?}", error.kind()));
            assert_eq!(parsed.original(), input);
            assert!(!parsed.is_null());
            assert_eq!(parsed.user(), "postmaster");
            assert_eq!(parsed.host(), "");
            assert_eq!(parsed.original_host(), None);
            assert_eq!(parsed.format(false), "<postmaster>");
            assert_eq!(parsed.format(true), "<postmaster>");
        }
    }
}

#[test]
fn grammar_positions_count_utf16_units_and_path_limits_precede_domain_limits() {
    let corpus = corpus();
    let unicode = corpus
        .envelope
        .iter()
        .find(|case| case.name == "unicode-syntax-position")
        .expect("astral local-part followed by malformed dot atom");
    assert_eq!(unicode.input, "\u{10400}..a@example.invalid");
    for profile in [EnvelopeProfile::Strict, EnvelopeProfile::Postel] {
        assert_eq!(
            rejected(&unicode.input, profile),
            (EnvelopeErrorKind::InvalidSyntax, Some(3))
        );
    }

    let oversized = corpus
        .envelope
        .iter()
        .find(|case| case.name == "domain-256-valid-labels")
        .expect("domain boundary fixture with individually valid labels");
    assert_eq!(
        rejected(&oversized.input, EnvelopeProfile::Strict),
        (EnvelopeErrorKind::PathTooLong, None)
    );
    assert_eq!(
        rejected(&oversized.input, EnvelopeProfile::Postel),
        (EnvelopeErrorKind::DomainTooLong, None)
    );
}
