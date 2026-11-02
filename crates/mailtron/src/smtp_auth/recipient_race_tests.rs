//! Real two-connection PostgreSQL snapshot, freshness and cancellation contracts.
use super::*;
use crate::envelope_address::{EnvelopeProfile, parse_envelope};
use recipient::{RecipientError, RecipientLimits, RecipientResolution};
use std::sync::atomic::{AtomicBool, Ordering};

const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";
const PASSWORD: &[u8] = b"Mailtron-synthetic-login-42";

async fn execute(db: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "recipient race fixture failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn grant(auth: &SmtpAuthenticator) -> SmtpAuthGrant {
    auth.authenticate_grant("owner@auth.invalid", PASSWORD)
        .await
        .expect("recipient race credential check")
        .expect("recipient race grant")
}

async fn no_open_app_transaction(owner: &mut PgConnection) {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='mailtron_app' AND xact_start IS NOT NULL")
            .fetch_one(&mut *owner).await.expect("actual recipient transaction cleanup observation");
        if count == 0 {
            return;
        }
        assert!(
            Instant::now() < until,
            "cancelled/timed-out recipient transaction remains on PostgreSQL"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn plan(result: Result<RecipientResolution, RecipientError>) -> recipient::RecipientPlan {
    match result.expect("recipient snapshot inspection") {
        RecipientResolution::Resolved(plan) => plan,
        _ => panic!("recipient snapshot did not resolve"),
    }
}

async fn interleave(
    auth: &SmtpAuthenticator,
    grant: &SmtpAuthGrant,
    owner: &mut PgConnection,
    change: &'static str,
) -> recipient::RecipientPlan {
    let input = parse_envelope("alias@local.invalid", EnvelopeProfile::Strict).unwrap();
    let reached = AtomicBool::new(false);
    let output = auth
        .inspect_recipient_after_snapshot(
            grant,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
            async {
                reached.store(true, Ordering::Release);
                execute(owner, change).await;
            },
        )
        .await;
    assert!(
        reached.load(Ordering::Acquire),
        "actual repeatable-read snapshot was not reached"
    );
    plan(output)
}

#[tokio::test]
async fn recipient_busy_foreign_issuer_and_invalid_limits_precede_connection() {
    let auth = SmtpAuthenticator::new(
        "postgres://synthetic:unused@127.0.0.1:1/unused",
        SmtpAuthPolicy {
            max_inflight: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let own = SmtpAuthGrant {
        address: "owner@auth.invalid".into(),
        identity: GrantIdentity {
            generation_id: 1,
            account_version: 2,
            generation_version: 3,
            activation_version: 4,
        },
        origin: CredentialOrigin {
            source: CredentialSource::Main,
            version: 5,
        },
        issuer: auth.issuer.clone(),
    };
    let input = parse_envelope("alias@local.invalid", EnvelopeProfile::Strict).unwrap();
    let held = auth.permits.clone().acquire_owned().await.unwrap();
    assert!(matches!(
        auth.inspect_recipient(
            &own,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default()
        )
        .await,
        Err(RecipientError::Busy)
    ));
    let other = SmtpAuthenticator::new(
        "postgres://synthetic:unused@127.0.0.1:1/unused",
        SmtpAuthPolicy::default(),
    )
    .unwrap();
    assert!(matches!(
        other
            .inspect_recipient(
                &own,
                &input,
                EnvelopeProfile::Strict,
                RecipientLimits::default()
            )
            .await,
        Err(RecipientError::InvalidGrant)
    ));
    drop(held);
    assert!(matches!(
        auth.inspect_recipient(
            &own,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits {
                max_depth: 0,
                ..Default::default()
            }
        )
        .await,
        Err(RecipientError::InvalidLimits)
    ));
}

#[tokio::test]
#[ignore = "requires scripts/test-identity-import.ps1 -Contract smtp-recipient-race and disposable PostgreSQL"]
async fn recipient_snapshot_postgres_contract() {
    let owner_url =
        std::env::var("MAILTRON_TEST_MIGRATOR_URL").expect("isolated recipient owner URL");
    crate::migration::run(&owner_url)
        .await
        .expect("recipient race migrations");
    let options = owner_url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    let mut owner = PgConnection::connect_with(&options)
        .await
        .expect("recipient race owner");
    // A separate bootstrap observer can see another role's transaction state;
    // the ordinary migrator cannot, so a NULL state must not fake cleanup.
    let observer_url =
        std::env::var("MAILTRON_TEST_BOOTSTRAP_URL").expect("isolated recipient stats observer");
    let observer_options = observer_url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("statement_timeout", "5000")])
        .disable_statement_logging();
    let mut observer = PgConnection::connect_with(&observer_options)
        .await
        .expect("recipient stats observer connection");
    let privileged: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname=current_user")
            .fetch_one(&mut observer)
            .await
            .expect("recipient stats observer role check");
    assert!(
        privileged,
        "cross-role transaction observation requires the isolated bootstrap role"
    );
    execute(&mut owner, "INSERT INTO mailtron.identity_imports(source_key,codec_version,descriptor,fingerprint,table_count,row_count) VALUES('recipient-race',1,decode('00','hex'),decode(repeat('00',32),'hex'),2,4); INSERT INTO mailtron.identity_import_rows(import_id,table_ordinal,ordinal,payload) SELECT i.id,0,n,decode('00','hex') FROM mailtron.identity_imports i CROSS JOIN generate_series(0,3) n WHERE i.source_key='recipient-race'; INSERT INTO mailtron.identity_generations(import_id,mapping,projection_version,domain_count,user_count,status) SELECT id,decode('00','hex'),1,2,2,'active' FROM mailtron.identity_imports WHERE source_key='recipient-race'; INSERT INTO mailtron.identity_domains(generation_id,import_id,source_table_ordinal,source_row_ordinal,name,disabled,forward,domain_bin,force_route) SELECT g.id,g.import_id,0,n,name,false,false,false,false FROM mailtron.identity_generations g CROSS JOIN (VALUES(0,'auth.invalid'),(1,'local.invalid')) d(n,name); INSERT INTO mailtron.identity_users(generation_id,import_id,source_table_ordinal,source_row_ordinal,address,username,password,home,uid,domain_name,disabled,redirect_only,redirect_to_legacy,internal_only,discard) SELECT g.id,g.import_id,0,n,address,username,'pending','/synthetic',10001,domain_name,false,redirect_only,redirect_to,false,false FROM mailtron.identity_generations g CROSS JOIN (VALUES(2,'owner@auth.invalid','owner','auth.invalid',false,NULL::text),(3,'alias@local.invalid','alias','local.invalid',true,'before@remote.invalid')) u(n,address,username,domain_name,redirect_only,redirect_to); UPDATE mailtron.identity_activation SET generation_id=(SELECT id FROM mailtron.identity_generations); INSERT INTO mailtron.smtp_recipient_policy(singleton,enabled,profile,source_key,authenticated_relay,policy_version) VALUES(true,true,'LegacyRecipientV1','recipient-race',false,1)").await;
    sqlx::query(
        "UPDATE mailtron.identity_users SET password=$1 WHERE address='owner@auth.invalid'",
    )
    .bind(HASH)
    .execute(&mut owner)
    .await
    .unwrap();
    let app_url = std::env::var("MAILTRON_TEST_APP_URL").expect("isolated recipient app URL");
    // A repeatable-read server default would hide a regression from the
    // resolver's explicit RR transaction to an ordinary begin(). Observe the
    // same app URL without supplying any isolation override ourselves.
    let app_options = app_url
        .parse::<PgConnectOptions>()
        .unwrap()
        .disable_statement_logging();
    let mut app_probe = PgConnection::connect_with(&app_options)
        .await
        .expect("recipient ambient-isolation probe connection");
    let ambient: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&mut app_probe)
        .await
        .expect("recipient app default isolation observation");
    assert_eq!(
        ambient, "read committed",
        "the harness must not supply the resolver's repeatable-read guarantee"
    );
    drop(app_probe);
    let auth = SmtpAuthenticator::new(&app_url, SmtpAuthPolicy::default()).unwrap();
    let selected = grant(&auth).await;

    // The writer commits after the first RR snapshot and before domain/user
    // reads. Every lookup must still observe the old graph, not a mixed graph.
    let old = interleave(&auth, &selected, &mut owner,
        "UPDATE mailtron.identity_users SET redirect_to_legacy='after@remote.invalid' WHERE address='alias@local.invalid'").await;
    assert_eq!(old.targets()[0].address(), "before@remote.invalid");
    assert_eq!(auth.revalidate(&selected).await, Ok(true));
    assert_eq!(
        auth.recipient_plan_is_current(&selected, &old).await,
        Ok(false)
    );
    let input = parse_envelope("alias@local.invalid", EnvelopeProfile::Strict).unwrap();
    let fresh = plan(
        auth.inspect_recipient(
            &selected,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
        )
        .await,
    );
    assert_eq!(fresh.targets()[0].address(), "after@remote.invalid");
    assert_eq!(
        auth.recipient_plan_is_current(&selected, &fresh).await,
        Ok(true)
    );
    execute(&mut owner, "UPDATE mailtron.identity_domains SET forward=true WHERE name='local.invalid'; UPDATE mailtron.identity_domains SET forward=false WHERE name='local.invalid'").await;
    assert_eq!(auth.revalidate(&selected).await, Ok(true));
    assert_eq!(
        auth.recipient_plan_is_current(&selected, &fresh).await,
        Ok(false),
        "routing ABA must invalidate an old plan"
    );

    let policy_old = interleave(
        &auth,
        &selected,
        &mut owner,
        "UPDATE mailtron.smtp_recipient_policy SET source_key='recipient-race-changed'",
    )
    .await;
    assert_eq!(
        auth.recipient_plan_is_current(&selected, &policy_old).await,
        Ok(false)
    );
    let revoked = interleave(
        &auth,
        &selected,
        &mut owner,
        "UPDATE mailtron.identity_users SET password='revoked' WHERE address='owner@auth.invalid'",
    )
    .await;
    assert_eq!(
        auth.recipient_plan_is_current(&selected, &revoked).await,
        Ok(false)
    );
    assert_eq!(auth.revalidate(&selected).await, Ok(false));
    sqlx::query(
        "UPDATE mailtron.identity_users SET password=$1 WHERE address='owner@auth.invalid'",
    )
    .bind(HASH)
    .execute(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        auth.recipient_plan_is_current(&selected, &revoked).await,
        Ok(false),
        "credential ABA must not revive the original grant"
    );

    // Timeout while a genuine read transaction exists must release its shared
    // admission slot; a later independent request can still use the backend.
    let timed = SmtpAuthenticator::new(
        &app_url,
        SmtpAuthPolicy {
            max_inflight: 1,
            total_timeout: Duration::from_secs(1),
            ..Default::default()
        },
    )
    .unwrap();
    let timed_grant = grant(&timed).await;
    let entered = AtomicBool::new(false);
    let result = timed
        .inspect_recipient_after_snapshot(
            &timed_grant,
            &input,
            EnvelopeProfile::Strict,
            RecipientLimits::default(),
            async {
                entered.store(true, Ordering::Release);
                tokio::time::sleep(Duration::from_millis(1100)).await;
            },
        )
        .await;
    assert!(
        entered.load(Ordering::Acquire),
        "timeout must occur after the actual database snapshot"
    );
    assert!(matches!(result, Err(RecipientError::Timeout)));
    assert!(
        timed.permits.clone().try_acquire_owned().is_ok(),
        "recipient timeout leaked shared capacity"
    );
    no_open_app_transaction(&mut observer).await;
    assert!(matches!(
        timed
            .inspect_recipient(
                &timed_grant,
                &input,
                EnvelopeProfile::Strict,
                RecipientLimits::default()
            )
            .await,
        Ok(RecipientResolution::Resolved(_))
    ));

    // Cancellation drops the live transaction, not a detached lookup task.
    let cancel_auth = auth.clone();
    let cancel_grant = grant(&cancel_auth).await;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let pending = tokio::spawn(async move {
        let input = parse_envelope("alias@local.invalid", EnvelopeProfile::Strict).unwrap();
        cancel_auth
            .inspect_recipient_after_snapshot(
                &cancel_grant,
                &input,
                EnvelopeProfile::Strict,
                RecipientLimits::default(),
                async {
                    let _ = ready_tx.send(());
                    std::future::pending::<()>().await;
                },
            )
            .await
    });
    timeout_at(Instant::now() + Duration::from_secs(3), ready_rx)
        .await
        .expect("cancel snapshot timeout")
        .unwrap();
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='mailtron_app' AND state='idle in transaction'")
        .fetch_one(&mut observer).await.expect("held recipient transaction observation");
    assert!(
        open >= 1,
        "the actual paused recipient transaction must be visible before cancellation"
    );
    pending.abort();
    assert!(matches!(pending.await, Err(error) if error.is_cancelled()));
    let all = auth
        .permits
        .clone()
        .try_acquire_many_owned(auth.policy.max_inflight as u32)
        .expect("cancelled recipient lookup retained admission capacity");
    drop(all);
    no_open_app_transaction(&mut observer).await;
}
