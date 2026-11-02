//! Independent concrete-backend regressions. Only the existing disposable
//! PostgreSQL race fixture is mutated; codec inputs use real native sessions.
#[cfg(target_os = "linux")]
use super::SmtpAuthError;
use super::{SenderPreflightError, SmtpAuthGrant, SmtpAuthenticator};
use crate::{
    data_headers::{DataCollectionProfile, DataCollectorLimits},
    header_address::HeaderLimits,
    header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
    smtp_input::BufferEncoding,
    submission::{SenderInputSettings, SenderMessageInput},
};
use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
use sqlx::PgConnection;
use std::time::Duration;
use tokio::time::Instant;

async fn message(factory: &HeaderDecodeFactory) -> SenderMessageInput {
    let mut input = SenderMessageInput::from_mail_command(
        factory,
        "FROM:<z@example.invalid>",
        true,
        SenderInputSettings {
            mail: SmtpInputProfile {
                rfc1869_strict: true,
                address_profile: SmtpAddressProfile::Strict,
                max_message_bytes: 0,
                max_command_bytes: 65_536,
            },
            data: DataCollectionProfile {
                transaction_encoding: BufferEncoding::Utf8,
                source_max_header_lines: Some(1000),
                max_message_bytes: None,
                max_mime_parts: 1000,
            },
            collection: DataCollectorLimits::default(),
            decoding: HeaderDecodeLimits::default(),
        },
    )
    .await
    .unwrap_or_else(|_| panic!("real native policy-race message constructor"));
    input.reset_counter_after_354().unwrap();
    input
        .observe_framed_line(b"From: z@example.invalid\r\n", 0)
        .await
        .unwrap();
    input.observe_framed_line(b"\r\n", 0).await.unwrap();
    input
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn expired_deadline_takes_precedence_over_parser_resource_failure() {
    let factory = HeaderDecodeFactory::new()
        .await
        .unwrap_or_else(|_| panic!("actual native codec bundle required"));
    let mut input = message(&factory).await;
    let complete = input.headers().header_completion().is_some();
    let limits = HeaderLimits {
        max_work: 0,
        ..HeaderLimits::default()
    };
    let resource_failure = matches!(
        input.sender_candidate(limits),
        Err(crate::submission::SenderCandidateError::Resource)
    );
    let error =
        super::make_candidate(&input, limits, Instant::now() - Duration::from_secs(1)).err();
    // Always release the actual session and reap the owned worker before the
    // regression assertion, including the intentionally failing pre-fix run.
    input.close().await.unwrap();
    factory.close().await.unwrap();
    assert!(complete, "the test reached actual Header completion");
    assert!(
        resource_failure,
        "the competing error is parser resource failure"
    );
    assert_eq!(
        error,
        Some(SenderPreflightError::Auth(SmtpAuthError::Timeout))
    );
}

async fn execute(owner: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(owner)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "sender policy race fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|error| error.code())
            )
        });
}

/// Called by the existing ignored real-grant race contract, with its genuinely
/// authenticated race@example.invalid grant. No mock identity or policy reader.
pub(in crate::smtp_auth) async fn policy_change_contract(
    auth: &SmtpAuthenticator,
    owner: &mut PgConnection,
    grant: &SmtpAuthGrant,
) {
    let factory = HeaderDecodeFactory::new()
        .await
        .unwrap_or_else(|_| panic!("actual native policy-race codec bundle required"));
    let mut input = message(&factory).await;
    let complete = input.headers().header_completion().is_some();
    // The existing race fixture has one account and no sender policy. An absent
    // alias for z is enough to require the second read; no alias permission is
    // fabricated, and all changes here are confined to the policy singleton.
    let original_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron.smtp_sender_policy")
            .fetch_one(&mut *owner)
            .await
            .expect("fresh policy-race fixture");
    execute(owner, "CREATE TABLE mailtron.sender_race_probe_policy AS SELECT * FROM mailtron.smtp_sender_policy; DELETE FROM mailtron.smtp_sender_policy; INSERT INTO mailtron.smtp_sender_policy(singleton,enabled,alias_profile,address_profile,source_key,policy_version) VALUES(true,true,'LegacySqliteLikeV1','HarakaJavascriptV1','synthetic-policy-race',1)").await;
    let mutations = [
        (
            "source-key",
            "UPDATE mailtron.smtp_sender_policy SET source_key='synthetic-policy-race-changed'",
        ),
        (
            "alias-profile",
            "UPDATE mailtron.smtp_sender_policy SET alias_profile='LiteralListV1'",
        ),
        (
            "enabled",
            "UPDATE mailtron.smtp_sender_policy SET enabled=false",
        ),
    ];
    let mut observed = Vec::new();
    for (name, mutation) in mutations {
        execute(owner, "UPDATE mailtron.smtp_sender_policy SET enabled=true,alias_profile='LegacySqliteLikeV1',source_key='synthetic-policy-race'").await;
        let mut entered = false;
        let error = auth
            .inspect_sender_inner(
                grant,
                &input,
                HeaderLimits::default(),
                Instant::now() + Duration::from_secs(5),
                async {
                    // This actual committed write is polled only after the
                    // first fresh enabled-policy read has returned.
                    execute(owner, mutation).await;
                    entered = true;
                },
            )
            .await
            .err();
        observed.push((name, entered, error));
    }
    execute(owner, "DELETE FROM mailtron.smtp_sender_policy; INSERT INTO mailtron.smtp_sender_policy SELECT * FROM mailtron.sender_race_probe_policy; DROP TABLE mailtron.sender_race_probe_policy").await;
    input.close().await.unwrap();
    factory.close().await.unwrap();
    assert_eq!(
        original_count, 0,
        "existing race fixture begins without policy"
    );
    assert!(complete, "policy races use an actually completed header");
    assert_eq!(observed.len(), 3);
    for (name, entered, error) in observed {
        assert!(entered, "{name}: actual after-profile future was polled");
        assert_eq!(error, Some(SenderPreflightError::PolicyChanged), "{name}");
    }
}
