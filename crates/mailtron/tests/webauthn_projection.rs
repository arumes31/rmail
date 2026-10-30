//! Synthetic WebAuthn capture-to-operative-view contract on disposable PostgreSQL.
#[path = "support/projection_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "support/webauthn_fixture.rs"]
mod webauthn_fixture;

use mailtron::{
    identity_import::{ImportLimits, capture_identity_snapshot},
    identity_projection::{
        ActivationPolicy, ProjectionStoreError as Error, StageLimits, StageOutcome,
        activate_initial_identity_generation, stage_identity_projection,
    },
    webauthn_projection::{WebauthnStageOutcome as Outcome, stage_webauthn_projection},
};
use mailtron_legacy::{
    capture::{CaptureLimits, prepare_capture},
    descriptor::{DescriptorLimits, validate_descriptor},
    identity_projection::{ProjectionLimits, RawOnlyTable, prepare_identity_projection},
    snapshot::SqliteValue,
    webauthn_projection::{
        PreparedWebauthnProjection, WebauthnProjectionLimits, prepare_webauthn_projection,
    },
};
use sqlx::{
    AssertSqlSafe, ConnectOptions, Connection, PgConnection, Row, SqlSafeStr,
    postgres::PgConnectOptions,
};
use std::time::Duration;

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("isolated WebAuthn fixture missing {name}"))
}

async fn connect(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated database configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .expect("isolated database connect timeout")
        .unwrap_or_else(|_| panic!("isolated database connect failed"))
}

async fn execute(db: &mut PgConnection, sql: impl SqlSafeStr) {
    sqlx::raw_sql(sql.into_sql_str())
        .execute(db)
        .await
        .unwrap_or_else(|_| panic!("isolated WebAuthn fixture SQL failed"));
}

async fn count(db: &mut PgConnection, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(db)
        .await
        .unwrap_or_else(|_| panic!("isolated WebAuthn count failed"))
}

async fn denied(db: &mut PgConnection, sql: impl SqlSafeStr) {
    let error = match sqlx::raw_sql(sql.into_sql_str()).execute(db).await {
        Ok(_) => panic!("service role crossed private WebAuthn boundary"),
        Err(error) => error,
    };
    assert!(
        error
            .as_database_error()
            .and_then(|value| value.code())
            .as_deref()
            == Some("42501"),
        "expected privilege refusal, not another database error"
    );
}

fn limits() -> StageLimits {
    StageLimits {
        batch_rows: 2,
        ..StageLimits::default()
    }
}

async fn assert_exact_rows(
    owner: &mut PgConnection,
    prepared: &PreparedWebauthnProjection<'_>,
    generation: i64,
) {
    // Independently locate canonical capture ordinals; the fixture reverses
    // both tables and rows, so source vector positions cannot be stored as-is.
    let capture = prepare_capture(prepared.validated(), CaptureLimits::default()).unwrap();
    let table_ordinal = capture
        .tables()
        .iter()
        .position(|table| table.name() == "webauthn")
        .unwrap();
    let captured = &capture.tables()[table_ordinal];
    let source = prepared
        .validated()
        .snapshot()
        .tables
        .iter()
        .find(|table| table.name == "webauthn")
        .unwrap();
    for wanted in prepared.rows() {
        let canonical_ordinal = captured
            .rows()
            .iter()
            .position(|row| row.source_row_index() == wanted.source_row_index)
            .unwrap();
        let exact: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mailtron.identity_webauthn w
             JOIN mailtron.identity_generations g ON g.id=w.generation_id AND g.import_id=w.import_id
             JOIN mailtron.identity_import_rows r ON r.import_id=w.import_id AND r.table_ordinal=w.source_table_ordinal AND r.ordinal=w.source_row_ordinal
             WHERE w.generation_id=$1 AND w.id=$2 AND w.revision=1
             AND w.box_address IS NOT DISTINCT FROM $3 AND w.credential_id=$4 AND w.public_key=$5 AND w.sign_count=$6
             AND w.session_password IS NOT DISTINCT FROM $7 AND w.session_password_expires_legacy IS NOT DISTINCT FROM $8
             AND w.aaguid IS NOT DISTINCT FROM $9 AND w.created_legacy=$10
             AND w.updated_legacy IS NOT DISTINCT FROM $11 AND w.last_used_legacy IS NOT DISTINCT FROM $12
             AND w.source_table_ordinal=$13 AND w.source_row_ordinal=$14 AND r.rowid IS NOT DISTINCT FROM $15 AND r.payload=$16)"
        )
        .bind(generation).bind(wanted.id).bind(wanted.box_address).bind(wanted.credential_id)
        .bind(wanted.public_key).bind(wanted.sign_count).bind(wanted.session_password)
        .bind(wanted.session_password_expires_legacy).bind(wanted.aaguid).bind(wanted.created_legacy)
        .bind(wanted.updated_legacy).bind(wanted.last_used_legacy).bind(table_ordinal as i64)
        .bind(canonical_ordinal as i64).bind(source.rows[wanted.source_row_index].rowid)
        .bind(captured.rows()[canonical_ordinal].payload())
        .fetch_one(&mut *owner).await.unwrap_or_else(|_| panic!("typed/source comparison failed"));
        assert!(
            exact,
            "typed credential or canonical capture provenance changed"
        );
    }
    assert_eq!(
        count(owner, "SELECT count(*) FROM mailtron.identity_webauthn").await,
        6
    );
}

#[tokio::test]
#[ignore = "requires scripts/test-identity-import.ps1 and disposable internal-only PostgreSQL"]
async fn webauthn_projection_postgres_contract() {
    let url = required("MAILTRON_TEST_MIGRATOR_URL");
    let bootstrap_url = required("MAILTRON_TEST_BOOTSTRAP_URL");
    let app_url = required("MAILTRON_TEST_APP_URL");
    let dovecot_url = required("MAILTRON_TEST_DOVECOT_URL");
    mailtron::migration::run(&url)
        .await
        .expect("isolated migrations");
    let mut owner = connect(&url).await;
    let mut bootstrap = connect(&bootstrap_url).await;
    let mut app = connect(&app_url).await;
    let mut dovecot = connect(&dovecot_url).await;
    let snapshot = webauthn_fixture::candidate();
    let descriptor = webauthn_fixture::expected();
    let validated =
        validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let webauthn_mapping = webauthn_fixture::mapping(&descriptor);
    let credentials = prepare_webauthn_projection(
        &validated,
        &webauthn_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    let mut identity_mapping = fixture::mapping(&descriptor);
    identity_mapping.raw_only = &[
        RawOnlyTable {
            name: "other",
            reason: "synthetic unrelated payload",
        },
        RawOnlyTable {
            name: "webauthn",
            reason: "separately gated credential projection",
        },
    ];
    let identities =
        prepare_identity_projection(&validated, &identity_mapping, ProjectionLimits::default())
            .unwrap();
    const SOURCE: &str = "webauthn-store-fixture";

    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        Err(Error::CaptureNotFound)
    );
    assert_eq!(
        count(&mut owner, "SELECT count(*) FROM mailtron.identity_imports").await,
        0
    );
    capture_identity_snapshot(&url, SOURCE, &validated, ImportLimits::default())
        .await
        .expect("capture complete synthetic source");
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        Err(Error::InvalidInput)
    );
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM mailtron.identity_generations"
        )
        .await,
        0
    );
    let generation = match stage_identity_projection(&url, SOURCE, &identities, limits())
        .await
        .expect("stage identities first")
    {
        StageOutcome::Staged { generation_id, .. } => generation_id,
        _ => panic!("expected fresh identity generation"),
    };

    // Fail in the last batch, after the marker and earlier rows were inserted.
    execute(&mut bootstrap, "CREATE FUNCTION mailtron.reject_webauthn_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id=16 THEN RAISE EXCEPTION 'synthetic row failure'; END IF; RETURN NEW; END; $$; CREATE TRIGGER reject_webauthn_fixture BEFORE INSERT ON mailtron.identity_webauthn FOR EACH ROW EXECUTE FUNCTION mailtron.reject_webauthn_fixture()").await;
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        Err(Error::Database)
    );
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM mailtron.identity_webauthn_projections"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM mailtron.identity_webauthn"
        )
        .await,
        0
    );
    execute(&mut bootstrap, "DROP TRIGGER reject_webauthn_fixture ON mailtron.identity_webauthn; DROP FUNCTION mailtron.reject_webauthn_fixture()").await;

    let (left, right) = tokio::join!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()),
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()),
    );
    let staged = Ok(Outcome::Staged {
        generation_id: generation,
        credentials: 6,
    });
    let repeated = Ok(Outcome::AlreadyStaged {
        generation_id: generation,
    });
    assert!(
        (left == staged && right == repeated) || (right == staged && left == repeated),
        "concurrent staging did not converge atomically"
    );
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        repeated
    );
    assert_exact_rows(&mut owner, &credentials, generation).await;
    assert_eq!(
        count(
            &mut dovecot,
            "SELECT count(*) FROM mailtron.identity_passdb_session"
        )
        .await,
        0
    );

    // Every field matters, including NULL/empty values and raw timestamps.
    // The formatted SQL below is entirely composed of these source literals;
    // no fixture values, environment variables or user input enter SQL text.
    execute(
        &mut owner,
        "CREATE TABLE mailtron.original_webauthn AS SELECT * FROM mailtron.identity_webauthn",
    )
    .await;
    for (field, replacement) in [
        ("id", "1011"),
        ("box_address", "NULL"),
        ("credential_id", "'changed-credential'"),
        ("public_key", "'changed-public-key'"),
        ("sign_count", "-3"),
        ("session_password", "NULL"),
        ("session_password_expires_legacy", "NULL"),
        ("aaguid", "''"),
        ("created_legacy", "'changed-created'"),
        ("updated_legacy", "NULL"),
        ("last_used_legacy", "'changed-last-used'"),
        ("revision", "2"),
    ] {
        execute(
            &mut owner,
            AssertSqlSafe(format!(
                "UPDATE mailtron.identity_webauthn SET {field}={replacement} WHERE id=11"
            )),
        )
        .await;
        assert_eq!(
            stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
            Err(Error::ReplayConflict),
            "staged field change went unnoticed: {field}"
        );
        execute(&mut owner, AssertSqlSafe(format!("UPDATE mailtron.identity_webauthn stored SET {field}=original.{field} FROM original_webauthn original WHERE stored.generation_id=original.generation_id AND stored.source_table_ordinal=original.source_table_ordinal AND stored.source_row_ordinal=original.source_row_ordinal"))).await;
    }
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        repeated
    );
    let mut changed_mapping = webauthn_fixture::mapping(&descriptor);
    changed_mapping.columns.session_password.null_allowed = false;
    let changed_prepared = prepare_webauthn_projection(
        &validated,
        &changed_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &changed_prepared, limits()).await,
        Err(Error::ReplayConflict)
    );
    let mut changed_source = webauthn_fixture::candidate();
    let changed_table = changed_source
        .tables
        .iter_mut()
        .find(|table| table.name == "webauthn")
        .unwrap();
    changed_table.rows[0].values[3] = SqliteValue::Text(b"different-captured-public-key".to_vec());
    let changed_validated =
        validate_descriptor(&changed_source, &descriptor, DescriptorLimits::default()).unwrap();
    let changed_credentials = prepare_webauthn_projection(
        &changed_validated,
        &webauthn_mapping,
        WebauthnProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &changed_credentials, limits()).await,
        Err(Error::ReplayConflict)
    );

    for service in [&mut app, &mut dovecot] {
        // Only the two literal identifiers below are interpolated.
        for table in ["identity_webauthn", "identity_webauthn_projections"] {
            denied(
                service,
                AssertSqlSafe(format!("SELECT * FROM mailtron.{table}")),
            )
            .await;
            denied(
                service,
                AssertSqlSafe(format!("DELETE FROM mailtron.{table}")),
            )
            .await;
        }
    }
    denied(&mut app, "SELECT * FROM mailtron.identity_passdb_session").await;
    // Inspect write grants directly: a joined view can reject DML during query
    // rewriting before privilege checks, which is not evidence of the ACL.
    let rights: bool = sqlx::query_scalar("SELECT has_table_privilege('mailtron_dovecot','mailtron.identity_passdb_session','SELECT') AND NOT has_table_privilege('mailtron_dovecot','mailtron.identity_passdb_session','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')")
        .fetch_one(&mut bootstrap).await.unwrap_or_else(|_| panic!("service grants check failed"));
    assert!(rights, "session view grants are not read-only");

    activate_initial_identity_generation(
        &url,
        SOURCE,
        &identities,
        1,
        ActivationPolicy {
            min_uid: 8,
            max_uid: 1004,
            min_gid: 8,
            max_gid: 1004,
            home_root: "/data/domains",
            allow_empty: false,
        },
        limits(),
    )
    .await
    .expect("explicitly activate identities with staged credentials");
    assert_eq!(
        count(
            &mut dovecot,
            "SELECT count(*) FROM mailtron.identity_passdb_session"
        )
        .await,
        2
    );
    // Active replays must preserve operational changes, never resurrect sessions.
    execute(&mut owner, "UPDATE mailtron.identity_webauthn SET session_password=NULL,session_password_expires_legacy='2000-01-01 00:00:00',sign_count=42,revision=7 WHERE id=11").await;
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        Ok(Outcome::AlreadyActive {
            generation_id: generation
        })
    );
    let preserved: bool = sqlx::query_scalar("SELECT session_password IS NULL AND session_password_expires_legacy='2000-01-01 00:00:00' AND sign_count=42 AND revision=7 FROM mailtron.identity_webauthn WHERE generation_id=$1 AND id=11")
        .bind(generation).fetch_one(&mut owner).await.unwrap_or_else(|_| panic!("active replay preservation query failed"));
    assert!(
        preserved,
        "active replay reset operational credential state"
    );
    assert_eq!(
        count(
            &mut dovecot,
            "SELECT count(*) FROM mailtron.identity_passdb_session"
        )
        .await,
        1
    );
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &changed_prepared, limits()).await,
        Err(Error::ReplayConflict)
    );

    // Only disposable test-owned state is removed here. A missing marker must
    // never allow first-time credentials to appear on an already active view.
    execute(&mut owner, "DELETE FROM mailtron.identity_webauthn; DELETE FROM mailtron.identity_webauthn_projections").await;
    assert_eq!(
        stage_webauthn_projection(&url, SOURCE, &credentials, limits()).await,
        Err(Error::AlreadyInitialized)
    );
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM mailtron.identity_webauthn"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &mut owner,
            "SELECT count(*) FROM mailtron.identity_webauthn_projections"
        )
        .await,
        0
    );
    // The immutable origin remains complete throughout staging, edits and cleanup.
    let captured: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_import_rows WHERE import_id=(SELECT import_id FROM mailtron.identity_generations WHERE id=$1)")
        .bind(generation).fetch_one(&mut owner).await.unwrap_or_else(|_| panic!("raw capture preservation query failed"));
    let expected_rows: usize = snapshot.tables.iter().map(|table| table.rows.len()).sum();
    assert_eq!(captured, expected_rows as i64);
    let state = sqlx::query("SELECT g.status,a.revision FROM mailtron.identity_generations g JOIN mailtron.identity_activation a ON a.generation_id=g.id WHERE g.id=$1")
        .bind(generation).fetch_one(&mut owner).await.unwrap_or_else(|_| panic!("activation preservation query failed"));
    assert!(state.get::<String, _>("status") == "active");
    assert_eq!(state.get::<i64, _>("revision"), 2);
}
