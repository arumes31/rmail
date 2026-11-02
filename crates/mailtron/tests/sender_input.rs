//! One message owner binds its retained parsed MAIL to its own raw header view.
//! Sender candidates do not certify DATA, AUTH, relay rights or queue durability.
use mailtron::data_headers::{
    DataCollectionProfile, DataCollectorLimits, DecodedDataHeaderCollector,
};
use mailtron::envelope_address::EnvelopeAddress;
use mailtron::header_address::HeaderLimits;
use mailtron::header_decode::{HeaderDecodeFactory, HeaderDecodeLimits};
use mailtron::smtp_input::BufferEncoding;
use mailtron::submission::{
    HeaderSenderCandidate, SenderCandidateError, SenderHeaderState, SenderInputError,
    SenderInputSettings, SenderMessageInput,
};
use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};

fn settings() -> SenderInputSettings {
    SenderInputSettings {
        mail: SmtpInputProfile {
            rfc1869_strict: true,
            address_profile: SmtpAddressProfile::Strict,
            max_message_bytes: 0,
            max_command_bytes: 65536,
        },
        data: DataCollectionProfile {
            transaction_encoding: BufferEncoding::Utf8,
            source_max_header_lines: Some(1000),
            max_message_bytes: None,
            max_mime_parts: 1000,
        },
        collection: DataCollectorLimits::default(),
        decoding: HeaderDecodeLimits::default(),
    }
}
async fn constructor_signature(
    factory: &HeaderDecodeFactory,
) -> Result<SenderMessageInput, SenderInputError> {
    SenderMessageInput::from_mail_command(
        factory,
        "FROM:<sender@example.invalid>",
        true,
        settings(),
    )
    .await
}
fn readonly_signature(message: &SenderMessageInput) {
    let _: &EnvelopeAddress = message.envelope();
    let _: &DecodedDataHeaderCollector = message.headers();
    let _: Result<HeaderSenderCandidate<'_>, SenderCandidateError> =
        message.sender_candidate(HeaderLimits::default());
}
fn candidate_signature(candidate: &HeaderSenderCandidate<'_>) {
    let _ = candidate.header_state();
    let _: Option<&str> = candidate.envelope_comparison();
    let _: Option<&str> = candidate.header_comparison();
    let _: u64 = candidate.header_revision();
    let _: u64 = candidate.capture_generation();
    let _: Option<&str> = candidate.profile_epoch();
    let _: bool = candidate.is_null_reverse_path();
}
#[test]
fn owner_and_candidate_api_are_typed_without_constructing_a_platform_worker() {
    let _ = constructor_signature;
    let _ = readonly_signature;
    let _ = candidate_signature;
    let _ = settings();
    assert!(matches!(
        SenderHeaderState::Missing,
        SenderHeaderState::Missing
    ));
    assert_ne!(
        SenderCandidateError::UnparsedCapture,
        SenderCandidateError::HeaderUnavailable
    );
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use mailtron::data_headers::{DataPhase, LineDisposition};
    use mailtron::header_decode::HeaderPlacement;
    use std::num::NonZeroU64;

    async fn message(factory: &HeaderDecodeFactory, path: &str) -> SenderMessageInput {
        SenderMessageInput::from_mail_command(factory, &format!("FROM:{path}"), true, settings())
            .await
            .expect("retained parsed MAIL and concrete private header owner")
    }
    async fn headers(message: &mut SenderMessageInput, lines: &[&str]) {
        message.reset_counter_after_354().unwrap();
        for line in lines {
            assert_eq!(
                message
                    .observe_framed_line(line.as_bytes(), 0)
                    .await
                    .unwrap(),
                LineDisposition::CapturedHeader
            );
        }
        assert_eq!(
            message.observe_framed_line(b"\r\n", 0).await.unwrap(),
            LineDisposition::Separator
        );
    }
    fn unavailable(message: &SenderMessageInput, expected: SenderCandidateError) {
        match message.sender_candidate(HeaderLimits::default()) {
            Err(error) => assert_eq!(error, expected),
            Ok(_) => panic!("invalid header coverage produced a sender candidate"),
        }
    }
    fn comparisons(message: &SenderMessageInput, envelope: &str, header: &str) {
        let candidate = message
            .sender_candidate(HeaderLimits::default())
            .expect("fresh same-owner raw From");
        assert!(matches!(
            candidate.header_state(),
            SenderHeaderState::Mailbox
        ));
        assert_eq!(candidate.envelope_comparison(), Some(envelope));
        assert_eq!(candidate.header_comparison(), Some(header));
        assert_eq!(
            candidate.header_revision(),
            message.headers().header_revision()
        );
        assert_eq!(
            candidate.capture_generation(),
            message.headers().capture_generation()
        );
        assert!(
            candidate
                .profile_epoch()
                .is_some_and(|value| !value.is_empty())
        );
    }
    #[tokio::test]
    async fn constructor_retains_one_parsed_envelope_and_preserves_existing_mail_gates() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, "<sender@example.invalid>").await;
        assert_eq!(input.envelope().user(), "sender");
        assert_eq!(input.envelope().host(), "example.invalid");
        assert_eq!(input.headers().phase(), DataPhase::Before354);
        assert_eq!(input.headers().header_revision(), 0);
        input.close().await.unwrap();
        for (args, esmtp) in [
            ("TO:<sender@example.invalid>", true),
            ("FROM:<bad@@example.invalid>", true),
            ("FROM:<sender@example.invalid> SIZE=1", false),
        ] {
            assert!(
                SenderMessageInput::from_mail_command(&factory, args, esmtp, settings())
                    .await
                    .is_err(),
                "existing MAIL gate must reject {args}"
            );
        }
        let mut bounded = settings();
        bounded.mail.max_message_bytes = 10;
        bounded.data.max_message_bytes = NonZeroU64::new(10);
        assert!(
            SenderMessageInput::from_mail_command(
                &factory,
                "FROM:<sender@example.invalid> SIZE=11",
                true,
                bounded
            )
            .await
            .is_err()
        );
        let mut bounded = settings();
        bounded.mail.max_message_bytes = 10;
        bounded.data.max_message_bytes = NonZeroU64::new(10);
        let mut valid = SenderMessageInput::from_mail_command(
            &factory,
            "FROM:<sender@example.invalid> SIZE=9",
            true,
            bounded,
        )
        .await
        .expect("matching size profiles and valid ESMTP parameter");
        valid.close().await.unwrap();
        for (mail_max, data_max) in [(0, Some(10)), (10, None), (10, Some(11))] {
            let mut mismatched = settings();
            mismatched.mail.max_message_bytes = mail_max;
            mismatched.data.max_message_bytes = data_max.and_then(NonZeroU64::new);
            assert!(
                SenderMessageInput::from_mail_command(
                    &factory,
                    "FROM:<sender@example.invalid>",
                    true,
                    mismatched
                )
                .await
                .is_err(),
                "MAIL/DATA size profiles must match"
            );
        }
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn missing_never_prepared_and_empty_parse_do_not_forge_a_header_proof() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, "<sender@example.invalid>").await;
        let invalid_limits = HeaderLimits {
            max_input_bytes: 0,
            ..HeaderLimits::default()
        };
        {
            let candidate = input
                .sender_candidate(invalid_limits)
                .expect("missing RawFrom bypasses address parsing");
            assert!(matches!(
                candidate.header_state(),
                SenderHeaderState::Missing
            ));
            assert_eq!(candidate.envelope_comparison(), None);
            assert_eq!(candidate.header_comparison(), None);
            assert_eq!(candidate.profile_epoch(), None);
            assert_eq!(candidate.header_revision(), 0);
            assert!(!candidate.is_null_reverse_path());
        }
        assert!(input.headers().header_completion().is_none());
        input.reset_counter_after_354().unwrap();
        input.observe_framed_line(b"\r\n", 0).await.unwrap();
        {
            let candidate = input.sender_candidate(HeaderLimits::default()).unwrap();
            assert!(matches!(
                candidate.header_state(),
                SenderHeaderState::Missing
            ));
            assert_eq!(candidate.envelope_comparison(), None);
            assert_eq!(candidate.header_comparison(), None);
            assert_eq!(candidate.header_revision(), 1);
        }
        assert!(input.headers().header_completion().is_some());
        input.close().await.unwrap();
        unavailable(&input, SenderCandidateError::HeaderUnavailable);
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn raw_from_is_parsed_whole_and_only_its_first_top_level_item_is_selected() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        for from in [
            "From: sender@example.invalid, other@example.invalid\r\n",
            "From: sender@example.invalid, Team: other@example.invalid;\r\n",
        ] {
            let mut input = message(&factory, "<sender@example.invalid>").await;
            headers(&mut input, &[from]).await;
            comparisons(&input, "sender@example.invalid", "sender@example.invalid");
            input.close().await.unwrap();
        }
        for from in [
            "From: Team: sender@example.invalid;\r\n",
            "From: Team:;\r\n",
        ] {
            let mut input = message(&factory, "<sender@example.invalid>").await;
            headers(&mut input, &[from]).await;
            {
                let candidate = input.sender_candidate(HeaderLimits::default()).unwrap();
                assert!(matches!(
                    candidate.header_state(),
                    SenderHeaderState::FirstGroup
                ));
                assert_eq!(
                    candidate.header_comparison(),
                    None,
                    "groups must never be flattened into a sender"
                );
            }
            input.close().await.unwrap();
        }
        for from in [
            vec!["From: broken@@example.invalid\r\n"],
            vec![
                "From: sender@example.invalid\r\n",
                "From: other@example.invalid\r\n",
            ],
        ] {
            let mut input = message(&factory, "<sender@example.invalid>").await;
            headers(&mut input, &from).await;
            {
                let candidate = input.sender_candidate(HeaderLimits::default()).unwrap();
                match candidate.header_state() {
                    SenderHeaderState::ParseFailure(error) => {
                        assert!(matches!(
                            error.kind(),
                            mailtron::header_address::HeaderErrorKind::InvalidSyntax
                        ));
                    }
                    _ => panic!("whole joined source From must retain its parse failure"),
                }
                assert_eq!(candidate.header_comparison(), None);
            }
            input.close().await.unwrap();
        }
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn idn_quoted_local_raw_encoded_delimiter_and_null_mail_keep_source_comparisons() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut idn = message(&factory, "<sender@bücher.invalid>").await;
        headers(&mut idn, &["From: sender@bücher.invalid\r\n"]).await;
        comparisons(
            &idn,
            "sender@xn--bcher-kva.invalid",
            "sender@xn--bcher-kva.invalid",
        );
        idn.close().await.unwrap();
        let mut quoted = message(&factory, "<\"A@B\"@bücher.invalid>").await;
        headers(&mut quoted, &["From: \"A@B\"@bücher.invalid\r\n"]).await;
        comparisons(
            &quoted,
            "\"a@b\"@xn--bcher-kva.invalid",
            "\"a@b\"@xn--bcher-kva.invalid",
        );
        quoted.close().await.unwrap();
        let mut encoded = message(&factory, "<sender@example.invalid>").await;
        headers(
            &mut encoded,
            &["From: =?UTF-8?Q?Doe=2C_John?= <sender@example.invalid>\r\n"],
        )
        .await;
        let from = encoded
            .headers()
            .decoded_fields()
            .find(|field| field.name() == "from")
            .unwrap()
            .values()[0]
            .to_utf8()
            .unwrap();
        assert!(from.contains("Doe, John"));
        assert!(
            encoded
                .headers()
                .raw_headers()
                .from_joined()
                .contains("=?UTF-8?Q?Doe=2C_John?=")
        );
        comparisons(&encoded, "sender@example.invalid", "sender@example.invalid");
        encoded.close().await.unwrap();
        let mut null = message(&factory, "<>").await;
        assert!(null.envelope().is_null());
        headers(&mut null, &["From: sender@example.invalid\r\n"]).await;
        comparisons(&null, "@", "sender@example.invalid");
        assert!(
            null.sender_candidate(HeaderLimits::default())
                .unwrap()
                .is_null_reverse_path()
        );
        null.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn dirty_capture_and_incomplete_owner_never_yield_a_replacement_candidate() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, "<sender@example.invalid>").await;
        input.reset_counter_after_354().unwrap();
        input.observe_framed_line(b"\r\n", 0).await.unwrap();
        input
            .observe_framed_line(b"From: tail@example.invalid\r\n", 0)
            .await
            .unwrap();
        unavailable(&input, SenderCandidateError::UnparsedCapture);
        input
            .add_header("From", "sender@example.invalid", HeaderPlacement::Append)
            .await
            .unwrap();
        assert_eq!(input.headers().capture_generation(), 1);
        assert_eq!(input.headers().parsed_capture_generation(), Some(0));
        unavailable(&input, SenderCandidateError::UnparsedCapture);
        input.remove_header("from").unwrap();
        input.observe_framed_line(b".\r\n", 0).await.unwrap();
        input.finish_reference_headers().await.unwrap();
        assert_eq!(input.headers().phase(), DataPhase::RawFinished);
        unavailable(&input, SenderCandidateError::UnparsedCapture);
        input.abort();
        unavailable(&input, SenderCandidateError::HeaderUnavailable);
        input.close().await.unwrap();
        factory.close().await.unwrap();
    }
    #[tokio::test]
    async fn real_mutation_chain_can_supply_current_headers_without_a_parse_milestone() {
        let factory = HeaderDecodeFactory::new().await.unwrap();
        let mut input = message(&factory, "<sender@example.invalid>").await;
        input
            .add_header(
                "From",
                "Sender <sender@example.invalid>",
                HeaderPlacement::Append,
            )
            .await
            .unwrap();
        {
            let candidate = input.sender_candidate(HeaderLimits::default()).unwrap();
            assert!(matches!(
                candidate.header_state(),
                SenderHeaderState::Mailbox
            ));
            assert_eq!(candidate.header_revision(), 1);
            assert_eq!(candidate.capture_generation(), 0);
            assert!(candidate.profile_epoch().is_some());
            assert_eq!(
                candidate.header_comparison(),
                Some("sender@example.invalid")
            );
            // This borrowed candidate is dropped before the owner is mutated.
        }
        assert_eq!(input.headers().raw_parse_count(), 0);
        assert_eq!(input.headers().parsed_capture_generation(), None);
        input.remove_header("from").unwrap();
        assert!(matches!(
            input
                .sender_candidate(HeaderLimits::default())
                .unwrap()
                .header_state(),
            SenderHeaderState::Missing
        ));
        let units: Vec<u16> = "sender@example.invalid".encode_utf16().collect();
        input
            .add_header_units("From", &units, HeaderPlacement::Prepend)
            .await
            .unwrap();
        comparisons(&input, "sender@example.invalid", "sender@example.invalid");
        assert_eq!(
            input
                .sender_candidate(HeaderLimits::default())
                .unwrap()
                .header_revision(),
            3
        );
        assert_eq!(input.headers().raw_parse_count(), 0);
        input.close().await.unwrap();
        factory.close().await.unwrap();
    }
}
