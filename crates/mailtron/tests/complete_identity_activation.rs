//! Complete activation requires the exact separately staged credential projection.
#[path = "support/projection_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "support/webauthn_fixture.rs"]
mod webauthn_fixture;

use mailtron::{
    identity_import::{ImportLimits, capture_identity_snapshot},
    identity_projection::{
        ActivationOutcome, ActivationPolicy, ProjectionStoreError, StageLimits, StageOutcome,
        activate_initial_identity_generation,
        activate_initial_identity_generation_with_credentials, stage_identity_projection,
    },
    webauthn_projection::stage_webauthn_projection,
};
use mailtron_legacy::{
    descriptor::{DescriptorLimits, validate_descriptor},
    identity_projection::{
        PreparedIdentityProjection, ProjectionLimits, RawOnlyTable, prepare_identity_projection,
    },
    snapshot::SqliteValue,
    webauthn_projection::{
        PreparedWebauthnProjection, WebauthnProjectionLimits, prepare_webauthn_projection,
    },
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::time::Duration;

const SOURCE: &str = "complete-activation-fixture";
const RAW: [RawOnlyTable<'static>; 2] = [
    RawOnlyTable {
        name: "other",
        reason: "unrelated synthetic source",
    },
    RawOnlyTable {
        name: "webauthn",
        reason: "separately required credential projection",
    },
];

fn limits() -> StageLimits {
    StageLimits {
        batch_rows: 2,
        ..StageLimits::default()
    }
}

fn policy() -> ActivationPolicy<'static> {
    ActivationPolicy {
        min_uid: 8,
        max_uid: 1004,
        min_gid: 8,
        max_gid: 1004,
        home_root: "/data/domains",
        allow_empty: false,
    }
}

async fn complete(
    url: &str,
    source: &str,
    identities: &PreparedIdentityProjection<'_>,
    credentials: &PreparedWebauthnProjection<'_>,
    revision: i64,
) -> Result<ActivationOutcome, ProjectionStoreError> {
    activate_initial_identity_generation_with_credentials(
        url,
        source,
        identities,
        credentials,
        revision,
        policy(),
        limits(),
    )
    .await
}

fn required(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("isolated complete activation fixture missing {name}"))
}

async fn connect(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated DB configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated connect timeout")
        .unwrap_or_else(|_| panic!("isolated connect failed"))
}

async fn execute(db: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|_| panic!("isolated fixture SQL failed"));
}

async fn inactive(db: &mut PgConnection) {
    let unchanged: bool = sqlx::query_scalar("SELECT generation_id IS NULL AND revision=1 AND activation_intent IS NULL FROM mailtron.identity_activation WHERE singleton")
        .fetch_one(&mut *db).await.unwrap_or_else(|_| panic!("activation visibility query failed"));
    assert!(
        unchanged,
        "failed complete activation changed the active pointer"
    );
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mailtron.identity_generations WHERE status='active'",
    )
    .fetch_one(&mut *db)
    .await
    .unwrap_or_else(|_| panic!("generation visibility query failed"));
    assert_eq!(
        active, 0,
        "failed complete activation left a generation active"
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_passdb_session")
        .fetch_one(db)
        .await
        .unwrap_or_else(|_| panic!("session visibility query failed"));
    assert_eq!(sessions, 0, "failed complete activation exposed sessions");
}

#[tokio::test]
#[ignore = "requires scripts/test-identity-import.ps1 -Contract complete-activation and disposable PostgreSQL"]
async fn complete_identity_activation_postgres_contract() {
    let url = required("MAILTRON_TEST_MIGRATOR_URL");
    mailtron::migration::run(&url)
        .await
        .expect("isolated migrations");
    let mut owner = connect(&url).await;
    let mut bootstrap = connect(&required("MAILTRON_TEST_BOOTSTRAP_URL")).await;
    let snapshot = webauthn_fixture::candidate();
    let descriptor = webauthn_fixture::expected();
    let validated =
        validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let mut mapping = fixture::mapping(&descriptor);
    mapping.raw_only = &RAW;
    let identities =
        prepare_identity_projection(&validated, &mapping, ProjectionLimits::default()).unwrap();
    let credential_mapping = webauthn_fixture::mapping(&descriptor);
    let credentials = prepare_webauthn_projection(
        &validated,
        &credential_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    capture_identity_snapshot(&url, SOURCE, &validated, ImportLimits::default())
        .await
        .expect("capture full source");
    let generation = match stage_identity_projection(&url, SOURCE, &identities, limits())
        .await
        .expect("stage identities")
    {
        StageOutcome::Staged { generation_id, .. } => generation_id,
        _ => panic!("expected new generation"),
    };
    // RED: the former user/domain-only activation succeeds here while silently
    // omitting existing WebAuthn material from the independently approved source.
    assert!(
        complete(&url, SOURCE, &identities, &credentials, 1)
            .await
            .is_err(),
        "complete activation accepted a missing credential projection"
    );
    inactive(&mut owner).await;
    stage_webauthn_projection(&url, SOURCE, &credentials, limits())
        .await
        .expect("stage required credentials");

    let mut other_mapping = webauthn_fixture::mapping(&descriptor);
    other_mapping.columns.session_password.null_allowed = false;
    let other_credentials = prepare_webauthn_projection(
        &validated,
        &other_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    assert!(
        complete(&url, SOURCE, &identities, &other_credentials, 1)
            .await
            .is_err(),
        "activation ignored the credential mapping"
    );
    inactive(&mut owner).await;
    let mut different_snapshot = webauthn_fixture::candidate();
    different_snapshot
        .tables
        .iter_mut()
        .find(|table| table.name == "webauthn")
        .unwrap()
        .rows[0]
        .values[3] = SqliteValue::Text(b"different-public-key".to_vec());
    let different_validated = validate_descriptor(
        &different_snapshot,
        &descriptor,
        DescriptorLimits::default(),
    )
    .unwrap();
    let different_credentials = prepare_webauthn_projection(
        &different_validated,
        &credential_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    assert!(
        complete(&url, SOURCE, &identities, &different_credentials, 1)
            .await
            .is_err(),
        "activation mixed identity and credential snapshots"
    );
    inactive(&mut owner).await;
    assert!(
        complete(
            &url,
            "unknown-complete-source",
            &identities,
            &credentials,
            1
        )
        .await
        .is_err(),
        "activation ignored source identity"
    );
    assert!(
        complete(&url, SOURCE, &identities, &credentials, 2)
            .await
            .is_err(),
        "activation ignored expected revision"
    );
    inactive(&mut owner).await;

    execute(&mut owner,"CREATE TABLE mailtron.original_complete_webauthn AS SELECT * FROM mailtron.identity_webauthn; UPDATE mailtron.identity_webauthn SET session_password=NULL,revision=2 WHERE id=11").await;
    assert!(
        complete(&url, SOURCE, &identities, &credentials, 1)
            .await
            .is_err(),
        "activation ignored staged credential edits"
    );
    inactive(&mut owner).await;
    execute(&mut owner,"UPDATE mailtron.identity_webauthn w SET session_password=o.session_password,revision=o.revision FROM mailtron.original_complete_webauthn o WHERE w.generation_id=o.generation_id AND w.id=o.id; DROP TABLE mailtron.original_complete_webauthn").await;
    execute(
        &mut owner,
        "UPDATE mailtron.identity_webauthn_projections SET credential_count=credential_count+1",
    )
    .await;
    assert!(
        complete(&url, SOURCE, &identities, &credentials, 1)
            .await
            .is_err(),
        "activation ignored credential marker mismatch"
    );
    inactive(&mut owner).await;
    execute(
        &mut owner,
        "UPDATE mailtron.identity_webauthn_projections SET credential_count=credential_count-1",
    )
    .await;

    // A late update failure must roll back both generation and visibility pointer.
    execute(&mut bootstrap,"CREATE FUNCTION mailtron.reject_complete_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.generation_id IS NOT NULL THEN RAISE EXCEPTION 'synthetic activation failure'; END IF; RETURN NEW; END; $$; CREATE TRIGGER reject_complete_fixture BEFORE UPDATE ON mailtron.identity_activation FOR EACH ROW EXECUTE FUNCTION mailtron.reject_complete_fixture()").await;
    assert!(
        complete(&url, SOURCE, &identities, &credentials, 1)
            .await
            .is_err(),
        "activation ignored a failing visibility update"
    );
    inactive(&mut owner).await;
    execute(&mut bootstrap,"DROP TRIGGER reject_complete_fixture ON mailtron.identity_activation; DROP FUNCTION mailtron.reject_complete_fixture()").await;
    let (left, right) = tokio::join!(
        complete(&url, SOURCE, &identities, &credentials, 1),
        complete(&url, SOURCE, &identities, &credentials, 1)
    );
    let activated = Ok(ActivationOutcome::Activated {
        generation_id: generation,
        revision: 2,
    });
    let already = Ok(ActivationOutcome::AlreadyActive {
        generation_id: generation,
        revision: 2,
    });
    assert!(
        (left == activated && right == already) || (right == activated && left == already),
        "concurrent complete activation did not converge"
    );

    execute(&mut owner,"UPDATE mailtron.identity_webauthn SET session_password=NULL,session_password_expires_legacy='2000-01-01 00:00:00',sign_count=42,revision=7 WHERE id=11").await;
    assert_eq!(
        complete(&url, SOURCE, &identities, &credentials, 1).await,
        already
    );
    let preserved:bool=sqlx::query_scalar("SELECT session_password IS NULL AND session_password_expires_legacy='2000-01-01 00:00:00' AND sign_count=42 AND revision=7 FROM mailtron.identity_webauthn WHERE generation_id=$1 AND id=11")
        .bind(generation).fetch_one(&mut owner).await.unwrap_or_else(|_|panic!("active credential preservation query failed"));
    assert!(
        preserved,
        "complete replay reset an operational credential change"
    );
    assert!(
        complete(&url, SOURCE, &identities, &other_credentials, 1)
            .await
            .is_err(),
        "active replay ignored different credential mapping"
    );
    assert!(
        complete(&url, SOURCE, &identities, &different_credentials, 1)
            .await
            .is_err(),
        "active replay ignored different credential source"
    );
    assert_eq!(
        complete(&url, SOURCE, &identities, &credentials, 2).await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    assert_eq!(
        activate_initial_identity_generation(&url, SOURCE, &identities, 1, policy(), limits())
            .await,
        Err(ProjectionStoreError::ReplayConflict),
        "weak activation intent matched complete activation intent"
    );
    assert_eq!(
        complete(&url, SOURCE, &identities, &credentials, 1).await,
        already
    );

    // Only this disposable fixture is reset, allowing another first-activation
    // scenario without creating an implicit reset path in the production API.
    execute(&mut owner,"UPDATE mailtron.identity_activation SET generation_id=NULL,revision=1,activation_intent=NULL; UPDATE mailtron.identity_generations SET status='staged'").await;
    const RACE: &str = "complete-race-fixture";
    capture_identity_snapshot(&url, RACE, &validated, ImportLimits::default())
        .await
        .expect("capture race fixture");
    let race_generation = match stage_identity_projection(&url, RACE, &identities, limits())
        .await
        .expect("stage race identities")
    {
        StageOutcome::Staged { generation_id, .. } => generation_id,
        _ => panic!("expected fresh race generation"),
    };
    // Hold the common entry lock, prove both operations are waiting for it,
    // then permit either ordering. Activation may reject a not-yet-staged marker
    // or succeed after staging; it must never expose only part of the projection.
    const LOCK: i64 = 0x4d54_524f_4e41_5554;
    sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
        .bind(LOCK)
        .execute(&mut bootstrap)
        .await
        .unwrap_or_else(|_| panic!("fixture barrier lock failed"));
    let release = async {
        tokio::time::timeout(Duration::from_secs(5),async {
            loop {
                let waiting:i64=sqlx::query_scalar("SELECT count(*) FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid WHERE l.locktype='advisory' AND l.mode='ExclusiveLock' AND NOT l.granted AND l.classid::bigint=$1 AND l.objid::bigint=$2 AND l.objsubid=1 AND a.datname=pg_catalog.current_database() AND a.usename='mailtron_migrator'")
                    .bind(LOCK >> 32).bind(LOCK & 0xffff_ffff)
                    .fetch_one(&mut bootstrap).await.unwrap_or_else(|_|panic!("fixture lock observation failed"));
                if waiting==2{break;}
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.expect("staging and complete activation must wait for the same transaction lock");
        let unlocked: bool = sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1)")
            .bind(LOCK)
            .fetch_one(&mut bootstrap)
            .await
            .unwrap_or_else(|_| panic!("fixture barrier unlock failed"));
        assert!(unlocked, "fixture barrier was not owned");
    };
    let (stage_result, activation_result, ()) = tokio::join!(
        stage_webauthn_projection(&url, RACE, &credentials, limits()),
        complete(&url, RACE, &identities, &credentials, 1),
        release
    );
    assert!(stage_result.is_ok(), "serialized credential staging failed");
    match activation_result {
        Ok(value) => assert_eq!(
            value,
            ActivationOutcome::Activated {
                generation_id: race_generation,
                revision: 2
            }
        ),
        Err(_) => {
            inactive(&mut owner).await;
            assert_eq!(
                complete(&url, RACE, &identities, &credentials, 1).await,
                Ok(ActivationOutcome::Activated {
                    generation_id: race_generation,
                    revision: 2
                })
            );
        }
    }
    let all_present:bool=sqlx::query_scalar("SELECT (SELECT count(*) FROM mailtron.identity_webauthn WHERE generation_id=$1)=6 AND (SELECT generation_id=$1 AND revision=2 FROM mailtron.identity_activation WHERE singleton)")
        .bind(race_generation).fetch_one(&mut owner).await.unwrap_or_else(|_|panic!("race visibility query failed"));
    assert!(
        all_present,
        "activation exposed incomplete credential staging"
    );

    execute(&mut owner,"UPDATE mailtron.identity_activation SET generation_id=NULL,revision=1,activation_intent=NULL; UPDATE mailtron.identity_generations SET status='staged'").await;
    let mut empty_snapshot = webauthn_fixture::candidate();
    empty_snapshot
        .tables
        .iter_mut()
        .find(|table| table.name == "webauthn")
        .unwrap()
        .rows
        .clear();
    let empty_validated =
        validate_descriptor(&empty_snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let empty_identities =
        prepare_identity_projection(&empty_validated, &mapping, ProjectionLimits::default())
            .unwrap();
    let empty_credentials = prepare_webauthn_projection(
        &empty_validated,
        &credential_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    const EMPTY: &str = "complete-empty-fixture";
    capture_identity_snapshot(&url, EMPTY, &empty_validated, ImportLimits::default())
        .await
        .expect("capture empty credential fixture");
    let empty_generation = match stage_identity_projection(&url, EMPTY, &empty_identities, limits())
        .await
        .expect("stage empty credential identities")
    {
        StageOutcome::Staged { generation_id, .. } => generation_id,
        _ => panic!("expected fresh empty generation"),
    };
    assert!(
        complete(&url, EMPTY, &empty_identities, &empty_credentials, 1)
            .await
            .is_err(),
        "empty credential source bypassed marker requirement"
    );
    inactive(&mut owner).await;
    stage_webauthn_projection(&url, EMPTY, &empty_credentials, limits())
        .await
        .expect("stage explicit empty credential projection");
    assert_eq!(
        complete(&url, EMPTY, &empty_identities, &empty_credentials, 1).await,
        Ok(ActivationOutcome::Activated {
            generation_id: empty_generation,
            revision: 2
        })
    );
    let empty_visible:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailtron.identity_webauthn_projections WHERE generation_id=$1 AND credential_count=0) AND (SELECT count(*)=0 FROM mailtron.identity_passdb_session)")
        .bind(empty_generation).fetch_one(&mut owner).await.unwrap_or_else(|_|panic!("empty projection visibility query failed"));
    assert!(
        empty_visible,
        "empty source did not receive an explicit completed credential projection"
    );

    // Reverse the intent direction as well: a genuinely committed legacy V1
    // activation must not become a completed V2 activation through replay, even
    // when the credential marker exists and its source has no credential rows.
    // Reset only the explicitly disposable owner-controlled fixture state.
    execute(&mut owner,"UPDATE mailtron.identity_activation SET generation_id=NULL,revision=1,activation_intent=NULL; UPDATE mailtron.identity_generations SET status='staged'").await;
    assert_eq!(
        activate_initial_identity_generation(&url, EMPTY, &empty_identities, 1, policy(), limits())
            .await,
        Ok(ActivationOutcome::Activated {
            generation_id: empty_generation,
            revision: 2
        })
    );
    assert_eq!(
        complete(&url, EMPTY, &empty_identities, &empty_credentials, 1).await,
        Err(ProjectionStoreError::ReplayConflict),
        "complete replay accepted an activation committed with legacy V1 intent"
    );
    assert_eq!(
        activate_initial_identity_generation(&url, EMPTY, &empty_identities, 1, policy(), limits())
            .await,
        Ok(ActivationOutcome::AlreadyActive {
            generation_id: empty_generation,
            revision: 2
        }),
        "rejected complete replay changed the previously committed legacy intent"
    );
}
