//! Full scalar sweep in one fixed domain context, against copied Node/parser
//! hashes. This complements the contextual matrix; it cannot prove parity for
//! arbitrary multi-scalar strings or effective SMTP acceptance policy.
use mailtron::envelope_address::{EnvelopeProfile, parse_envelope};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

#[derive(Deserialize)]
struct Reference {
    protocol: String,
    profile: String,
    input_template: String,
    runtime: Runtime,
    source: Source,
    coverage: Coverage,
    planes: Vec<Plane>,
}

#[derive(Deserialize)]
struct Runtime {
    node: String,
    unicode: String,
    icu: String,
}

#[derive(Deserialize)]
struct Source {
    package: String,
    version: String,
}

#[derive(Deserialize)]
struct Coverage {
    first: u32,
    last: u32,
    skipped_surrogates: Range,
    scalar_count: usize,
    accepted: usize,
    rejected: usize,
}

#[derive(Deserialize)]
struct Range {
    first: u32,
    last: u32,
}

#[derive(Deserialize)]
struct Plane {
    plane: u32,
    start: u32,
    end: u32,
    scalar_count: usize,
    accepted: usize,
    rejected: usize,
    sha256: String,
}

#[test]
fn every_valid_scalar_matches_the_copied_parser_in_a_fixed_domain_context() {
    let reference: Reference =
        serde_json::from_str(include_str!("fixtures/haraka316-envelope-scalars.json"))
            .expect("synthetic copied-parser scalar reference");
    assert_eq!(reference.protocol, "envelope-scalar-host-sha256-v1");
    assert_eq!(reference.profile, "strict");
    assert_eq!(reference.input_template, "u@a{scalar}.invalid");
    assert_eq!(reference.runtime.node, "v24.22.1");
    assert_eq!(reference.runtime.unicode, "17.0");
    assert_eq!(reference.runtime.icu, "78.3");
    assert_eq!(reference.source.package, "@haraka/email-address");
    assert_eq!(reference.source.version, "3.1.6");
    assert_eq!(reference.coverage.first, 0);
    assert_eq!(reference.coverage.last, 0x10ffff);
    assert_eq!(reference.coverage.skipped_surrogates.first, 0xd800);
    assert_eq!(reference.coverage.skipped_surrogates.last, 0xdfff);
    assert_eq!(reference.coverage.scalar_count, 1_112_064);
    assert_eq!(reference.planes.len(), 17);

    let mut total_accepted = 0;
    let mut total_rejected = 0;
    let mut input = String::with_capacity(16);
    for (plane_index, expected) in reference.planes.iter().enumerate() {
        let plane = u32::try_from(plane_index).expect("bounded plane index");
        let start = plane * 0x10000;
        let end = start + 0xffff;
        assert_eq!(expected.plane, plane);
        assert_eq!(expected.start, start);
        assert_eq!(expected.end, end);
        let mut hash = Sha256::new();
        let mut accepted = 0;
        let mut rejected = 0;
        for scalar in start..=end {
            let Some(character) = char::from_u32(scalar) else {
                assert!((0xd800..=0xdfff).contains(&scalar));
                continue;
            };
            input.clear();
            input.push_str("u@a");
            input.push(character);
            input.push_str(".invalid");
            hash.update(scalar.to_be_bytes());
            match parse_envelope(&input, EnvelopeProfile::Strict) {
                Ok(address) => {
                    hash.update([1u8]);
                    let host = address.host().as_bytes();
                    let length = u32::try_from(host.len()).expect("bounded host byte length");
                    hash.update(length.to_be_bytes());
                    hash.update(host);
                    accepted += 1;
                }
                Err(_) => {
                    hash.update([0u8]);
                    rejected += 1;
                }
            }
        }
        assert_eq!(accepted, expected.accepted, "plane {plane} accepted count");
        assert_eq!(rejected, expected.rejected, "plane {plane} rejected count");
        let expected_count = if plane == 0 { 0xf800 } else { 0x10000 };
        assert_eq!(expected.scalar_count, expected_count);
        assert_eq!(accepted + rejected, expected_count);
        let mut actual_hash = String::with_capacity(64);
        for byte in hash.finalize() {
            write!(&mut actual_hash, "{byte:02x}").expect("writing a digest to a String");
        }
        assert_eq!(
            actual_hash, expected.sha256,
            "plane {plane} framed host hash"
        );
        total_accepted += accepted;
        total_rejected += rejected;
    }
    assert_eq!(total_accepted, reference.coverage.accepted);
    assert_eq!(total_rejected, reference.coverage.rejected);
    assert_eq!(total_accepted + total_rejected, 1_112_064);
}
