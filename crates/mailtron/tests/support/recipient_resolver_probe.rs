//! Actual isolated PostgreSQL recipient resolution; no SMTP/queue authority.
use mailtron::{
    envelope_address::{EnvelopeProfile, parse_envelope},
    smtp_auth::{
        RecipientError, RecipientLimits, RecipientPlan, RecipientResolution, RecipientTargetKind,
        SmtpAuthGrant, SmtpAuthPolicy, SmtpAuthenticator,
    },
};
use sqlx::PgConnection;

const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";

async fn execute(owner: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(owner)
        .await
        .expect("isolated recipient resolver fixture write");
}

async fn inspect_plan(
    auth: &SmtpAuthenticator,
    grant: &SmtpAuthGrant,
    text: &str,
) -> RecipientPlan {
    let input = parse_envelope(text, EnvelopeProfile::Strict).expect("synthetic recipient parse");
    let result = auth
        .inspect_recipient(
            grant,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await
        .expect("actual recipient plan inspection");
    let RecipientResolution::Resolved(plan) = result else {
        panic!("synthetic recipient did not resolve")
    };
    plan
}

async fn error(
    auth: &SmtpAuthenticator,
    grant: &SmtpAuthGrant,
    text: &str,
    limits: RecipientLimits,
    expected: RecipientError,
) {
    let input =
        parse_envelope(text, EnvelopeProfile::Strict).expect("synthetic bounded recipient parse");
    let actual = auth
        .inspect_recipient(grant, &input, EnvelopeProfile::Strict, limits)
        .await;
    assert!(
        matches!(actual, Err(error) if error == expected),
        "recipient failure must be exactly {expected:?}; no partial plan is allowed"
    );
}

pub async fn run(owner: &mut PgConnection, generation: i64) {
    execute(owner, "BEGIN; CREATE TABLE mailtron.recipient_resolver_users AS SELECT generation_id,address,password,disabled,redirect_only,redirect_to_legacy,discard,internal_only FROM mailtron.identity_users; CREATE TABLE mailtron.recipient_resolver_domains AS SELECT generation_id,name,disabled,forward,forward_domain,domain_bin,domain_bin_address,force_route,force_route_host FROM mailtron.identity_domains; UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'; DELETE FROM mailtron.smtp_recipient_policy; COMMIT").await;
    sqlx::query("UPDATE mailtron.identity_users SET password=$1 WHERE generation_id=$2 AND address='a@example.invalid'")
        .bind(HASH).bind(generation).execute(&mut *owner).await.expect("isolated recipient credential");
    let url = std::env::var("MAILTRON_TEST_APP_URL").expect("isolated recipient URL");
    let auth = SmtpAuthenticator::new(&url, SmtpAuthPolicy::default()).expect("recipient backend");
    let grant = auth
        .authenticate_grant("a@example.invalid", b"Mailtron-synthetic-login-42")
        .await
        .expect("recipient grant check")
        .expect("recipient grant");
    let input =
        parse_envelope("a@example.invalid", EnvelopeProfile::Strict).expect("recipient parse");
    assert!(
        matches!(
            auth.inspect_recipient(
                &grant,
                &input,
                EnvelopeProfile::Strict,
                RecipientLimits::default()
            )
            .await,
            Err(RecipientError::MissingPolicy)
        ),
        "missing policy must never become implicit relay permission"
    );
    execute(owner, "INSERT INTO mailtron.smtp_recipient_policy(singleton,enabled,profile,source_key,authenticated_relay,policy_version) VALUES(true,true,'LegacyRecipientV1','synthetic-recipient-resolver',false,1); UPDATE mailtron.identity_domains SET name='example.invalid',disabled=false,forward=false,domain_bin=false,force_route=false WHERE lower(name)='example.invalid'; UPDATE mailtron.identity_users SET redirect_only=false,discard=false,internal_only=false WHERE address='a@example.invalid'").await;
    let result = auth
        .inspect_recipient(
            &grant,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await
        .expect("actual local resolution");
    let RecipientResolution::Resolved(plan) = result else {
        panic!("local target did not resolve")
    };
    assert_eq!(plan.targets().len(), 1);
    assert_eq!(plan.targets()[0].address(), "a@example.invalid");
    assert_eq!(plan.targets()[0].kind(), RecipientTargetKind::LocalDomain);
    assert!(plan.routing_version() > 0 && plan.policy_version() > 0);
    assert!(
        auth.recipient_plan_is_current(&grant, &plan)
            .await
            .expect("fresh local plan")
    );
    let remote =
        parse_envelope("outside@remote.invalid", EnvelopeProfile::Strict).expect("remote parse");
    assert!(
        matches!(
            auth.inspect_recipient(
                &grant,
                &remote,
                EnvelopeProfile::Strict,
                RecipientLimits::default()
            )
            .await,
            Ok(RecipientResolution::NotLocal)
        ),
        "valid AUTH with relay disabled must preserve NotLocal"
    );
    execute(
        owner,
        "UPDATE mailtron.smtp_recipient_policy SET authenticated_relay=true",
    )
    .await;
    assert!(
        !auth
            .recipient_plan_is_current(&grant, &plan)
            .await
            .expect("policy version recheck"),
        "an effective policy edit must invalidate an earlier plan"
    );
    let result = auth
        .inspect_recipient(
            &grant,
            &remote,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await
        .expect("explicit relay policy");
    let RecipientResolution::Resolved(plan) = result else {
        panic!("explicit remote relay did not resolve")
    };
    assert_eq!(plan.targets()[0].kind(), RecipientTargetKind::Remote);
    assert!(
        auth.recipient_plan_is_current(&grant, &plan)
            .await
            .expect("fresh explicit relay plan")
    );
    let foreign =
        SmtpAuthenticator::new(&url, SmtpAuthPolicy::default()).expect("independent issuer");
    assert!(
        matches!(
            foreign
                .inspect_recipient(
                    &grant,
                    &remote,
                    EnvelopeProfile::Strict,
                    RecipientLimits::default()
                )
                .await,
            Err(RecipientError::InvalidGrant)
        ),
        "foreign issuer must not consume a grant"
    );
    assert!(
        !foreign
            .recipient_plan_is_current(&grant, &plan)
            .await
            .expect("foreign plan issuer")
    );
    // Routing-only changes do not revoke AUTH but do invalidate observations.
    execute(owner, "UPDATE mailtron.identity_users SET redirect_to_legacy='changed@remote.invalid' WHERE address='z@example.invalid'").await;
    assert!(
        !auth
            .recipient_plan_is_current(&grant, &plan)
            .await
            .expect("routing mutation recheck")
    );
    assert!(
        auth.revalidate(&grant)
            .await
            .expect("independent AUTH after route edit")
    );
    execute(
        owner,
        "UPDATE mailtron.smtp_recipient_policy SET enabled=false",
    )
    .await;
    error(
        &auth,
        &grant,
        "outside@remote.invalid",
        RecipientLimits::default(),
        RecipientError::PolicyDisabled,
    )
    .await;
    execute(
        owner,
        "UPDATE mailtron.smtp_recipient_policy SET enabled=true",
    )
    .await;
    assert!(
        !auth
            .recipient_plan_is_current(&grant, &plan)
            .await
            .expect("policy ABA recheck")
    );
    for limits in [
        RecipientLimits {
            work_units: 1,
            ..Default::default()
        },
        RecipientLimits {
            max_queries: 1,
            ..Default::default()
        },
        RecipientLimits {
            max_text_bytes: 4,
            ..Default::default()
        },
        RecipientLimits {
            max_allocation_bytes: 1,
            ..Default::default()
        },
        RecipientLimits {
            max_nodes: 1,
            ..Default::default()
        },
    ] {
        error(
            &auth,
            &grant,
            "a@example.invalid",
            limits,
            RecipientError::LimitExceeded,
        )
        .await;
    }
    error(
        &auth,
        &grant,
        "a@example.invalid",
        RecipientLimits {
            max_targets: 0,
            ..Default::default()
        },
        RecipientError::InvalidLimits,
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_users SET redirect_only=true,redirect_to_legacy='duplicate@remote.invalid,duplicate@remote.invalid' WHERE address='a@example.invalid'").await;
    let duplicates = inspect_plan(&auth, &grant, "a@example.invalid").await;
    assert_eq!(
        duplicates
            .targets()
            .iter()
            .map(|t| t.address())
            .collect::<Vec<_>>(),
        ["duplicate@remote.invalid", "duplicate@remote.invalid"],
        "duplicate expansions must remain in source order"
    );
    error(
        &auth,
        &grant,
        "a@example.invalid",
        RecipientLimits {
            max_targets: 1,
            ..Default::default()
        },
        RecipientError::LimitExceeded,
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_users SET disabled=false,redirect_only=true,redirect_to_legacy='last@remote.invalid' WHERE address='z@example.invalid'; UPDATE mailtron.identity_users SET redirect_to_legacy='z@example.invalid' WHERE address='a@example.invalid'").await;
    error(
        &auth,
        &grant,
        "a@example.invalid",
        RecipientLimits {
            max_depth: 1,
            ..Default::default()
        },
        RecipientError::LimitExceeded,
    )
    .await;
    let chain = inspect_plan(&auth, &grant, "a@example.invalid").await;
    assert_eq!(chain.targets()[0].address(), "last@remote.invalid");
    // Actual oversized stored values are checked in SQL before transfer. A
    // valid prefix must not become a truncated route or redirect destination.
    execute(owner, "UPDATE mailtron.identity_domains SET force_route=true,force_route_host='mx.invalid'||repeat('x',65536) WHERE name='example.invalid'").await;
    let stored: i64 = sqlx::query_scalar("SELECT octet_length(force_route_host)::bigint FROM mailtron.identity_domains WHERE generation_id=$1 AND name='example.invalid'")
        .bind(generation).fetch_one(&mut *owner).await.expect("actual oversized route length");
    assert!(stored > RecipientLimits::default().max_text_bytes as i64);
    error(
        &auth,
        &grant,
        "a@example.invalid",
        RecipientLimits::default(),
        RecipientError::LimitExceeded,
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_domains SET force_route=false,force_route_host=NULL WHERE name='example.invalid'; UPDATE mailtron.identity_users SET redirect_to_legacy='valid@remote.invalid'||repeat('x',65536) WHERE address='a@example.invalid'").await;
    error(
        &auth,
        &grant,
        "a@example.invalid",
        RecipientLimits::default(),
        RecipientError::LimitExceeded,
    )
    .await;
    execute(owner, "UPDATE mailtron.identity_users SET redirect_only=false,redirect_to_legacy=NULL WHERE address='a@example.invalid'").await;
    let current = inspect_plan(&auth, &grant, "outside@remote.invalid").await;
    assert!(
        auth.recipient_plan_is_current(&grant, &current)
            .await
            .expect("fresh plan before revocation")
    );
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=true WHERE address='a@example.invalid'",
    )
    .await;
    assert!(
        !auth
            .recipient_plan_is_current(&grant, &current)
            .await
            .expect("revoked account plan check")
    );
    error(
        &auth,
        &grant,
        "outside@remote.invalid",
        RecipientLimits::default(),
        RecipientError::InvalidGrant,
    )
    .await;
    execute(
        owner,
        "UPDATE mailtron.identity_users SET disabled=false WHERE address='a@example.invalid'",
    )
    .await;
    assert!(
        !auth
            .recipient_plan_is_current(&grant, &current)
            .await
            .expect("account ABA plan check")
    );
    error(
        &auth,
        &grant,
        "outside@remote.invalid",
        RecipientLimits::default(),
        RecipientError::InvalidGrant,
    )
    .await;
    execute(owner, "BEGIN; UPDATE mailtron.identity_users u SET password=p.password,disabled=p.disabled,redirect_only=p.redirect_only,redirect_to_legacy=p.redirect_to_legacy,discard=p.discard,internal_only=p.internal_only FROM mailtron.recipient_resolver_users p WHERE u.generation_id=p.generation_id AND u.address=p.address; UPDATE mailtron.identity_domains d SET name=p.name,disabled=p.disabled,forward=p.forward,forward_domain=p.forward_domain,domain_bin=p.domain_bin,domain_bin_address=p.domain_bin_address,force_route=p.force_route,force_route_host=p.force_route_host FROM mailtron.recipient_resolver_domains p WHERE d.generation_id=p.generation_id AND lower(d.name)=lower(p.name); DELETE FROM mailtron.smtp_recipient_policy; DROP TABLE mailtron.recipient_resolver_users; DROP TABLE mailtron.recipient_resolver_domains; COMMIT").await;
}
