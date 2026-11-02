//! Concrete sender preflight over the existing disposable PostgreSQL fixture.
//! Header completion and this result authorize neither relay nor queue acceptance.
use mailtron::{
    data_headers::{DataCollectionProfile, DataCollectorLimits},
    header_address::HeaderLimits,
    header_decode::{HeaderDecodeFactory, HeaderDecodeLimits},
    redirect_membership::MatchProfile,
    sender_policy::{PolicyDecision, Rejection},
    smtp_auth::{
        SenderPolicyContext, SenderPreflight, SenderPreflightError, SenderPreflightOutcome,
        SmtpAuthError, SmtpAuthGrant, SmtpAuthPolicy, SmtpAuthenticator,
    },
    smtp_input::BufferEncoding,
    submission::{
        HeaderSenderCandidate, SenderCandidateError, SenderHeaderState, SenderInputSettings,
        SenderMessageInput,
    },
};
use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
use sqlx::PgConnection;

const ADDRESS: &str = "a@example.invalid";
const ALIAS: &str = "z@example.invalid";
const PASSWORD: &[u8] = b"Mailtron-synthetic-login-42";
const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";

async fn inspect_signature<'a>(
    auth: &SmtpAuthenticator,
    grant: &SmtpAuthGrant,
    message: &'a SenderMessageInput,
) -> Result<SenderPreflight<'a>, SenderPreflightError> {
    auth.inspect_sender(grant, message, HeaderLimits::default())
        .await
}

fn metadata_signature(preflight: &SenderPreflight<'_>) {
    let _: &SenderPolicyContext = preflight.context();
    let _: Option<&HeaderSenderCandidate<'_>> = preflight.candidate();
    let outcome: SenderPreflightOutcome = preflight.outcome();
    let _copy = outcome;
    match outcome {
        SenderPreflightOutcome::Policy(decision) => {
            let _: PolicyDecision = decision;
        }
        SenderPreflightOutcome::SourceHeaderFailure(state) => {
            let _: SenderHeaderState = state;
        }
    }
}

#[test]
fn concrete_preflight_api_borrows_the_message_and_exposes_only_typed_metadata() {
    let _ = inspect_signature;
    let _ = metadata_signature;
}

fn settings() -> SenderInputSettings {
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
    }
}

async fn message(
    factory: &HeaderDecodeFactory,
    envelope: &str,
    from: Option<&str>,
    finish: bool,
) -> SenderMessageInput {
    let command = format!("FROM:<{envelope}>");
    let mut message = SenderMessageInput::from_mail_command(factory, &command, true, settings())
        .await
        .unwrap_or_else(|_| panic!("concrete native synthetic message constructor"));
    message.reset_counter_after_354().unwrap();
    if let Some(from) = from {
        let line = format!("From: {from}\r\n");
        message
            .observe_framed_line(line.as_bytes(), 0)
            .await
            .unwrap();
        if finish {
            message.observe_framed_line(b"\r\n", 0).await.unwrap();
        }
    }
    if finish {
        message.observe_framed_line(b".\r\n", 0).await.unwrap();
        message.finish_reference_headers().await.unwrap();
    }
    message
}

async fn execute(owner: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(owner)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "sender preflight fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn grant(auth: &SmtpAuthenticator) -> SmtpAuthGrant {
    auth.authenticate_grant(ADDRESS, PASSWORD)
        .await
        .unwrap_or_else(|_| panic!("synthetic sender preflight authentication failed"))
        .unwrap_or_else(|| panic!("real synthetic credential did not yield a grant"))
}

async fn preflight<'a>(
    auth: &SmtpAuthenticator,
    grant: &SmtpAuthGrant,
    message: &'a SenderMessageInput,
) -> SenderPreflight<'a> {
    inspect_signature(auth, grant, message)
        .await
        .unwrap_or_else(|_| panic!("concrete sender preflight unexpectedly failed"))
}

fn policy(result: &SenderPreflight<'_>, expected: PolicyDecision) {
    match result.outcome() {
        SenderPreflightOutcome::Policy(actual) => assert_eq!(actual, expected),
        SenderPreflightOutcome::SourceHeaderFailure(_) => {
            panic!("source header failure was not an ordinary policy result")
        }
    }
    assert_eq!(result.context().account().address(), ADDRESS);
    assert_eq!(result.context().account().disabled(), Some(false));
    assert_eq!(
        result.context().settings().unwrap().address_profile(),
        "HarakaJavascriptV1"
    );
}

async fn policy_version(owner: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT policy_version FROM mailtron.smtp_sender_policy WHERE singleton")
        .fetch_one(owner)
        .await
        .expect("synthetic preflight policy version")
}

/// Existing ignored SMTP contract supplies the real disposable PG18 fixture.
/// App reads use independent committed connections. No constructor creates a
/// grant, header proof or alias permission. All legacy rows are restored below;
/// DB-issued auth/policy incarnations intentionally are not rewound.
pub async fn run(owner: &mut PgConnection, generation: i64) {
    let active: Option<i64> = sqlx::query_scalar(
        "SELECT generation_id FROM mailtron.identity_activation WHERE singleton",
    )
    .fetch_one(&mut *owner)
    .await
    .expect("active sender preflight fixture");
    assert_eq!(active, Some(generation));
    let policy_count: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.smtp_sender_policy")
        .fetch_one(&mut *owner)
        .await
        .expect("preflight starts after restored policy probe");
    assert_eq!(policy_count, 0);
    execute(owner, "BEGIN; CREATE TABLE mailtron.preflight_probe_users AS SELECT * FROM mailtron.identity_users; CREATE TABLE mailtron.preflight_probe_sessions AS SELECT * FROM mailtron.identity_webauthn; UPDATE mailtron.identity_users SET disabled=false,strict_from_disabled=false WHERE address='a@example.invalid'; UPDATE mailtron.identity_users SET disabled=true,redirect_only=true,redirect_to_legacy='a@example.invalid' WHERE address='z@example.invalid'; UPDATE mailtron.identity_users SET redirect_to_legacy='other@example.invalid' WHERE address='m@example.invalid'; UPDATE mailtron.identity_webauthn SET session_password=NULL; COMMIT").await;
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(HASH)
        .execute(&mut *owner)
        .await
        .expect("synthetic preflight main credential");
    let app_url =
        std::env::var("MAILTRON_TEST_APP_URL").expect("isolated sender preflight app URL");
    let auth = SmtpAuthenticator::new(&app_url, SmtpAuthPolicy::default())
        .expect("real sender preflight authenticator");
    let proof = grant(&auth).await;
    let factory = HeaderDecodeFactory::new()
        .await
        .unwrap_or_else(|_| panic!("concrete native sender preflight codec bundle required"));
    let mut own = message(&factory, ADDRESS, Some(ADDRESS), true).await;
    let mut alias = message(&factory, ALIAS, Some(ALIAS), true).await;
    let mut missing = message(&factory, ADDRESS, None, true).await;
    let mut malformed = message(&factory, ADDRESS, Some("broken@@example.invalid"), true).await;
    let mut group = message(&factory, ADDRESS, Some("Team: a@example.invalid;"), true).await;
    let mut mismatch = message(&factory, ALIAS, Some("m@example.invalid"), true).await;
    let mut dirty = message(&factory, ADDRESS, Some(ADDRESS), false).await;
    let mut null = message(&factory, "", Some(ADDRESS), true).await;

    assert!(matches!(
        inspect_signature(&auth, &proof, &own).await,
        Err(SenderPreflightError::MissingPolicy)
    ));
    assert!(matches!(
        inspect_signature(&auth, &proof, &dirty).await,
        Err(SenderPreflightError::MissingPolicy)
    ));
    execute(owner, "INSERT INTO mailtron.smtp_sender_policy(singleton,enabled,alias_profile,address_profile,source_key,policy_version) VALUES(true,false,'LegacySqliteLikeV1','HarakaJavascriptV1','synthetic-preflight',1)").await;
    // Disabled effective policy exits before candidate collection, parsing or
    // even HeaderLimits validation. A captured but unparsed From stays dirty.
    let before = (
        dirty.headers().raw_parse_count(),
        dirty.headers().header_revision(),
        dirty.headers().capture_generation(),
    );
    {
        let skipped = auth
            .inspect_sender(
                &proof,
                &dirty,
                HeaderLimits {
                    max_input_bytes: 0,
                    ..HeaderLimits::default()
                },
            )
            .await
            .unwrap_or_else(|_| panic!("disabled policy must skip without candidate evaluation"));
        policy(&skipped, PolicyDecision::Skip);
        assert!(skipped.candidate().is_none());
    }
    assert_eq!(
        before,
        (
            dirty.headers().raw_parse_count(),
            dirty.headers().header_revision(),
            dirty.headers().capture_generation(),
        )
    );
    {
        let skipped = preflight(&auth, &proof, &malformed).await;
        policy(&skipped, PolicyDecision::Skip);
        assert!(skipped.candidate().is_none());
    }
    execute(owner, "UPDATE mailtron.smtp_sender_policy SET enabled=true").await;
    assert!(matches!(
        inspect_signature(&auth, &proof, &dirty).await,
        Err(SenderPreflightError::Candidate(
            SenderCandidateError::UnparsedCapture
        ))
    ));
    {
        let result = preflight(&auth, &proof, &missing).await;
        policy(&result, PolicyDecision::Rejected(Rejection::MissingHeader));
        let candidate = result
            .candidate()
            .expect("missing-header candidate metadata");
        assert!(matches!(
            candidate.header_state(),
            SenderHeaderState::Missing
        ));
        assert!(candidate.envelope_comparison().is_none());
        assert!(candidate.header_comparison().is_none());
        assert!(candidate.profile_epoch().is_none());
        assert!(missing.headers().header_completion().is_none());
        assert_eq!(missing.headers().raw_parse_count(), 0);
    }
    {
        let result = preflight(&auth, &proof, &own).await;
        policy(&result, PolicyDecision::Allowed);
        let candidate = result.candidate().unwrap();
        assert!(matches!(
            candidate.header_state(),
            SenderHeaderState::Mailbox
        ));
        assert_eq!(candidate.envelope_comparison(), Some(ADDRESS));
        assert_eq!(candidate.header_comparison(), Some(ADDRESS));
        assert!(!candidate.is_null_reverse_path());
        assert_eq!(candidate.header_revision(), own.headers().header_revision());
        assert_eq!(
            candidate.capture_generation(),
            own.headers().capture_generation()
        );
        assert!(
            candidate
                .profile_epoch()
                .is_some_and(|value| !value.is_empty())
        );
        assert_eq!(
            result.context().settings().unwrap().source_key(),
            "synthetic-preflight"
        );
    }
    assert!(auth.revalidate(&proof).await.expect("same original grant"));
    // Oversize exact alias data is irrelevant before NeedAliases. In particular,
    // fast self, mismatch and the account override must not perform that lookup.
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy=repeat('x',65537) WHERE address IN ('a@example.invalid','z@example.invalid')").await;
    policy(
        &preflight(&auth, &proof, &own).await,
        PolicyDecision::Allowed,
    );
    policy(
        &preflight(&auth, &proof, &mismatch).await,
        PolicyDecision::Rejected(Rejection::HeaderEnvelopeMismatch),
    );
    assert!(matches!(
        inspect_signature(&auth, &proof, &alias).await,
        Err(SenderPreflightError::Auth(SmtpAuthError::LimitExceeded))
    ));
    execute(owner, "UPDATE mailtron.identity_users SET strict_from_disabled=true WHERE address='a@example.invalid'").await;
    policy(
        &preflight(&auth, &proof, &alias).await,
        PolicyDecision::Allowed,
    );
    execute(owner, "UPDATE mailtron.identity_users SET strict_from_disabled=false,redirect_to_legacy=NULL WHERE address='a@example.invalid'; UPDATE mailtron.identity_users SET redirect_to_legacy='a@example.invalid' WHERE address='z@example.invalid'").await;
    {
        let result = preflight(&auth.clone(), &proof, &alias).await;
        policy(&result, PolicyDecision::Allowed);
        assert_eq!(result.context().alias_address(), Some(ALIAS));
        assert_eq!(result.context().alias_redirect(), Some(ADDRESS));
        assert_eq!(result.context().account().address(), ADDRESS);
    }
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy='' WHERE address='z@example.invalid'").await;
    {
        let result = preflight(&auth, &proof, &alias).await;
        policy(
            &result,
            PolicyDecision::Rejected(Rejection::SenderNotAuthorized),
        );
        assert_eq!(result.context().alias_address(), Some(ALIAS));
        assert_eq!(result.context().alias_redirect(), Some(""));
    }
    // The other alias row still matches the login. It must never substitute for
    // the exact envelope candidate z@example.invalid selected in this snapshot.
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy='a@example.invalid' WHERE address='m@example.invalid'").await;
    policy(
        &preflight(&auth, &proof, &alias).await,
        PolicyDecision::Rejected(Rejection::SenderNotAuthorized),
    );
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy=NULL WHERE address='z@example.invalid'").await;
    {
        let result = preflight(&auth, &proof, &alias).await;
        policy(
            &result,
            PolicyDecision::Rejected(Rejection::SenderNotAuthorized),
        );
        assert_eq!(result.context().alias_address(), Some(ALIAS));
        assert!(result.context().alias_redirect().is_none());
    }
    // Legacy LIKE folds ASCII only inside its comma-list predicates; Literal
    // keeps complete member equality. These outcomes follow declared profiles.
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy='A@example.invalid,other@example.invalid' WHERE address='z@example.invalid'").await;
    {
        let result = preflight(&auth, &proof, &alias).await;
        policy(&result, PolicyDecision::Allowed);
        assert_eq!(
            result.context().settings().unwrap().alias_profile(),
            MatchProfile::LegacySqliteLike
        );
    }
    let old_version = policy_version(owner).await;
    execute(owner, "UPDATE mailtron.smtp_sender_policy SET alias_profile='LiteralListV1',source_key='synthetic-preflight-literal'").await;
    assert!(policy_version(owner).await > old_version);
    {
        let result = preflight(&auth, &proof, &alias).await;
        policy(
            &result,
            PolicyDecision::Rejected(Rejection::SenderNotAuthorized),
        );
        let settings = result.context().settings().unwrap();
        assert_eq!(settings.alias_profile(), MatchProfile::Literal);
        assert_eq!(settings.source_key(), "synthetic-preflight-literal");
        assert_eq!(settings.version(), policy_version(owner).await);
    }
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy='a@example.invalid' WHERE address='z@example.invalid'").await;
    policy(
        &preflight(&auth, &proof, &alias).await,
        PolicyDecision::Allowed,
    );
    policy(
        &preflight(&auth, &proof, &mismatch).await,
        PolicyDecision::Rejected(Rejection::HeaderEnvelopeMismatch),
    );
    for (message, want_group) in [(&malformed, false), (&group, true)] {
        let result = preflight(&auth, &proof, message).await;
        match result.outcome() {
            SenderPreflightOutcome::SourceHeaderFailure(SenderHeaderState::FirstGroup) => {
                assert!(want_group);
            }
            SenderPreflightOutcome::SourceHeaderFailure(SenderHeaderState::ParseFailure(_)) => {
                assert!(!want_group);
            }
            _ => panic!("source parser/group failure must remain distinct from normal rejection"),
        }
        assert!(result.candidate().unwrap().header_comparison().is_none());
        assert_eq!(result.context().account().address(), ADDRESS);
    }
    {
        let result = preflight(&auth, &proof, &null).await;
        policy(
            &result,
            PolicyDecision::Rejected(Rejection::HeaderEnvelopeMismatch),
        );
        let candidate = result.candidate().unwrap();
        assert!(candidate.is_null_reverse_path());
        assert_eq!(candidate.envelope_comparison(), Some("@"));
    }
    execute(owner, "UPDATE mailtron.identity_users SET strict_from_disabled=true WHERE address='a@example.invalid'").await;
    policy(
        &preflight(&auth, &proof, &mismatch).await,
        PolicyDecision::Allowed,
    );
    // Per-account override follows actual From parsing; it does not heal a
    // missing header, a Group, or the source's parse-then-throw behavior.
    policy(
        &preflight(&auth, &proof, &missing).await,
        PolicyDecision::Rejected(Rejection::MissingHeader),
    );
    assert!(matches!(
        preflight(&auth, &proof, &group).await.outcome(),
        SenderPreflightOutcome::SourceHeaderFailure(SenderHeaderState::FirstGroup)
    ));
    execute(owner, "UPDATE mailtron.identity_users SET strict_from_disabled=false WHERE address='a@example.invalid'").await;

    let foreign = SmtpAuthenticator::new(&app_url, SmtpAuthPolicy::default())
        .expect("independent concrete preflight issuer");
    assert!(matches!(
        inspect_signature(&foreign, &proof, &own).await,
        Err(SenderPreflightError::MissingGrant)
    ));
    assert!(matches!(
        inspect_signature(&foreign, &proof, &dirty).await,
        Err(SenderPreflightError::MissingGrant)
    ));
    policy(
        &preflight(&auth, &proof, &own).await,
        PolicyDecision::Allowed,
    );
    execute(
        owner,
        "REVOKE SELECT ON mailtron.smtp_sender_policy_settings FROM mailtron_app",
    )
    .await;
    let unavailable = inspect_signature(&auth, &proof, &own).await;
    execute(
        owner,
        "GRANT SELECT ON mailtron.smtp_sender_policy_settings TO mailtron_app",
    )
    .await;
    assert!(matches!(
        unavailable,
        Err(SenderPreflightError::Auth(SmtpAuthError::Unavailable))
    ));
    execute(
        owner,
        "REVOKE SELECT ON mailtron.identity_sender_aliases FROM mailtron_app",
    )
    .await;
    let unavailable = inspect_signature(&auth, &proof, &alias).await;
    execute(
        owner,
        "GRANT SELECT ON mailtron.identity_sender_aliases TO mailtron_app",
    )
    .await;
    assert!(matches!(
        unavailable,
        Err(SenderPreflightError::Auth(SmtpAuthError::Unavailable))
    ));

    // A second, genuinely verifiable credential may exist after main revocation.
    // The old opaque proof cannot switch origin or revive after main A-B-A.
    sqlx::query("UPDATE mailtron.identity_webauthn SET box_address='a@example.invalid',session_password=$1,session_password_expires_legacy='2099-01-01 00:00:00' WHERE id=15")
        .bind(HASH).execute(&mut *owner).await.expect("synthetic alternative credential");
    execute(
        owner,
        "UPDATE mailtron.identity_users SET password='' WHERE address='a@example.invalid'",
    )
    .await;
    assert!(matches!(
        inspect_signature(&auth, &proof, &own).await,
        Err(SenderPreflightError::MissingGrant)
    ));
    let alternative = grant(&auth).await;
    policy(
        &preflight(&auth, &alternative, &own).await,
        PolicyDecision::Allowed,
    );
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE address='a@example.invalid'")
        .bind(HASH)
        .execute(&mut *owner)
        .await
        .expect("main credential A-B-A restoration");
    assert!(matches!(
        inspect_signature(&auth, &proof, &own).await,
        Err(SenderPreflightError::MissingGrant)
    ));
    let fresh = grant(&auth).await;
    policy(
        &preflight(&auth, &fresh, &own).await,
        PolicyDecision::Allowed,
    );

    for message in [
        &mut own,
        &mut alias,
        &mut missing,
        &mut malformed,
        &mut group,
        &mut mismatch,
        &mut dirty,
        &mut null,
    ] {
        message.close().await.unwrap();
    }
    factory.close().await.unwrap();
    execute(owner, "BEGIN; DELETE FROM mailtron.smtp_sender_policy; DELETE FROM mailtron.identity_webauthn; INSERT INTO mailtron.identity_webauthn SELECT * FROM mailtron.preflight_probe_sessions; DELETE FROM mailtron.identity_users; INSERT INTO mailtron.identity_users SELECT * FROM mailtron.preflight_probe_users; DROP TABLE mailtron.preflight_probe_users,mailtron.preflight_probe_sessions; COMMIT").await;
}
