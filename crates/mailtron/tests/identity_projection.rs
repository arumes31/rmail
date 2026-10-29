//! Real PostgreSQL contract; fixtures are synthetic and confined to the disposable lab.
#[path = "support/projection_fixture.rs"]
mod fixture;
use fixture::{candidate, expected, mapping, synthetic_hash};
use mailtron::identity_import::{CaptureOutcome, ImportLimits, capture_identity_snapshot};
use mailtron::identity_projection::{
    ActivationOutcome, ActivationPolicy, ProjectionStoreError, StageLimits, StageOutcome,
    activate_initial_identity_generation, stage_identity_projection,
};
use mailtron_legacy::capture::{CaptureLimits, decode_row};
use mailtron_legacy::descriptor::{DescriptorLimits, ExpectedDescriptor, validate_descriptor};
use mailtron_legacy::identity_projection::{
    PreparedIdentityProjection, ProjectionLimits, prepare_identity_projection,
};
use mailtron_legacy::snapshot::{DatabaseSnapshot, SqliteValue};
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::time::Duration;

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("required isolated lab configuration missing: {name}"))
}
async fn connect(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated lab configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    PgConnection::connect_with(&options)
        .await
        .unwrap_or_else(|_| panic!("isolated lab connection failed"))
}
async fn execute(db: &mut PgConnection, sql: &'static str) {
    sqlx::raw_sql(sql)
        .execute(db)
        .await
        .unwrap_or_else(|_| panic!("isolated fixture SQL failed"));
}
async fn count(db: &mut PgConnection, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(db)
        .await
        .unwrap_or_else(|_| panic!("isolated count failed"))
}
fn policy() -> ActivationPolicy<'static> {
    ActivationPolicy {
        min_uid: 8,
        max_uid: 65534,
        min_gid: 8,
        max_gid: 65534,
        home_root: "/data/domains",
        allow_empty: false,
    }
}
fn stage_id(outcome: StageOutcome) -> i64 {
    match outcome {
        StageOutcome::Staged { generation_id, .. }
        | StageOutcome::AlreadyStaged { generation_id }
        | StageOutcome::AlreadyActive { generation_id } => generation_id,
    }
}
fn set(snapshot: &mut DatabaseSnapshot, table: &str, field: &str, value: SqliteValue) {
    let table = snapshot
        .tables
        .iter_mut()
        .find(|t| t.name == table)
        .unwrap();
    let ordinal = table.columns.iter().position(|c| c.name == field).unwrap();
    table.rows[0].values[ordinal] = value;
}
async fn capture(
    url: &str,
    key: &str,
    snapshot: &DatabaseSnapshot,
    descriptor: &ExpectedDescriptor,
) -> i64 {
    let validated = validate_descriptor(snapshot, descriptor, DescriptorLimits::default()).unwrap();
    match capture_identity_snapshot(url, key, &validated, ImportLimits::default())
        .await
        .expect("synthetic capture before projection")
    {
        CaptureOutcome::Captured { import_id, .. }
        | CaptureOutcome::AlreadyCaptured { import_id } => import_id,
    }
}
async fn stage_snapshot(
    url: &str,
    key: &str,
    snapshot: &DatabaseSnapshot,
    descriptor: &ExpectedDescriptor,
) -> i64 {
    capture(url, key, snapshot, descriptor).await;
    let map = mapping(descriptor);
    let validated = validate_descriptor(snapshot, descriptor, DescriptorLimits::default()).unwrap();
    let prepared =
        prepare_identity_projection(&validated, &map, ProjectionLimits::default()).unwrap();
    stage_id(
        stage_identity_projection(url, key, &prepared, StageLimits::default())
            .await
            .expect("stage synthetic fixture"),
    )
}

async fn assert_typed_and_source_rows(
    db: &mut PgConnection,
    generation: i64,
    prepared: &PreparedIdentityProjection<'_>,
) {
    let domains = sqlx::query("SELECT d.*,r.rowid AS capture_rowid,r.payload AS capture_payload FROM mailtron.identity_domains d JOIN mailtron.identity_import_rows r ON r.import_id=d.import_id AND r.table_ordinal=d.source_table_ordinal AND r.ordinal=d.source_row_ordinal WHERE d.generation_id=$1 ORDER BY d.name")
        .bind(generation).fetch_all(&mut *db).await.unwrap_or_else(|_| panic!("domain source join failed"));
    assert_eq!(domains.len(), prepared.domains().len());
    let source_domains = prepared
        .validated()
        .snapshot()
        .tables
        .iter()
        .find(|t| t.name == "domains")
        .unwrap();
    for wanted in prepared.domains() {
        let row = domains
            .iter()
            .find(|r| r.get::<String, _>("name") == wanted.name)
            .unwrap();
        for (name, value) in [
            ("created_legacy", wanted.created_legacy),
            ("updated_legacy", wanted.updated_legacy),
            ("domain_bin_address", wanted.domain_bin_address),
            ("forward_domain", wanted.forward_domain),
            ("force_route_host", wanted.force_route_host),
            ("outbound_ip", wanted.outbound_ip),
            ("outbound_ehlo", wanted.outbound_ehlo),
            ("reference_id", wanted.reference_id),
        ] {
            assert!(
                row.get::<Option<String>, _>(name).as_deref() == value,
                "domain field mismatch: {name}"
            );
        }
        for (name, value) in [
            ("domain_bin", wanted.domain_bin),
            ("forward", wanted.forward),
            ("force_route", wanted.force_route),
            ("disabled", wanted.disabled),
        ] {
            assert_eq!(
                row.get::<Option<bool>, _>(name),
                value,
                "domain flag {name}"
            );
        }
        assert_eq!(row.get::<i64, _>("revision"), 1);
        let source = &source_domains.rows[wanted.source_row_index];
        assert_eq!(row.get::<Option<i64>, _>("capture_rowid"), source.rowid);
        let payload: Vec<u8> = row.get("capture_payload");
        let decoded = decode_row(&payload, CaptureLimits::default()).unwrap();
        assert!(
            decoded.values == source.values,
            "domain canonical provenance mismatch"
        );
    }
    let users = sqlx::query("SELECT u.*,r.rowid AS capture_rowid,r.payload AS capture_payload FROM mailtron.identity_users u JOIN mailtron.identity_import_rows r ON r.import_id=u.import_id AND r.table_ordinal=u.source_table_ordinal AND r.ordinal=u.source_row_ordinal WHERE u.generation_id=$1 ORDER BY u.address")
        .bind(generation).fetch_all(&mut *db).await.unwrap_or_else(|_| panic!("user source join failed"));
    assert_eq!(users.len(), prepared.users().len());
    let source_users = prepared
        .validated()
        .snapshot()
        .tables
        .iter()
        .find(|t| t.name == "users")
        .unwrap();
    assert!(source_users.without_rowid);
    for wanted in prepared.users() {
        let row = users
            .iter()
            .find(|r| r.get::<String, _>("address") == wanted.address)
            .unwrap();
        for (name, value) in [
            ("username", wanted.username),
            ("password", wanted.password),
            ("home", wanted.home),
        ] {
            assert!(
                row.get::<String, _>(name) == value,
                "user field mismatch: {name}"
            );
        }
        for (name, value) in [
            ("domain_name", wanted.domain_name),
            ("name", wanted.name),
            ("reference_id", wanted.reference_id),
            ("created_legacy", wanted.created_legacy),
            ("updated_legacy", wanted.updated_legacy),
            ("redirect_to_legacy", wanted.redirect_to_legacy),
            ("quota_legacy", wanted.quota_legacy),
        ] {
            assert!(
                row.get::<Option<String>, _>(name).as_deref() == value,
                "user optional field mismatch: {name}"
            );
        }
        for (name, value) in [
            ("disabled", wanted.disabled),
            ("domain_admin", wanted.domain_admin),
            ("super_admin", wanted.super_admin),
            ("strict_from_disabled", wanted.strict_from_disabled),
            ("redirect_only", wanted.redirect_only),
            ("discard", wanted.discard),
            ("internal_only", wanted.internal_only),
            ("copy_to_sent", wanted.copy_to_sent),
        ] {
            assert_eq!(row.get::<Option<bool>, _>(name), value, "user flag {name}");
        }
        assert_eq!(row.get::<i64, _>("uid"), wanted.uid);
        assert_eq!(row.get::<Option<i64>, _>("gid"), wanted.gid);
        assert_eq!(row.get::<i64, _>("revision"), 1);
        assert_eq!(row.get::<Option<i64>, _>("capture_rowid"), None);
        let payload: Vec<u8> = row.get("capture_payload");
        let decoded = decode_row(&payload, CaptureLimits::default()).unwrap();
        assert!(
            decoded.values == source_users.rows[wanted.source_row_index].values,
            "WITHOUT ROWID canonical provenance mismatch"
        );
    }
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL lab"]
async fn identity_projection_postgres_contract() {
    let url = env("MAILTRON_TEST_MIGRATOR_URL");
    let bootstrap_url = env("MAILTRON_TEST_BOOTSTRAP_URL");
    let app_url = env("MAILTRON_TEST_APP_URL");
    let dovecot_url = env("MAILTRON_TEST_DOVECOT_URL");
    mailtron::migration::run(&url)
        .await
        .expect("lab migrations");
    let mut db = connect(&bootstrap_url).await;
    let mut app = connect(&app_url).await;
    let mut dovecot = connect(&dovecot_url).await;
    assert_eq!(
        count(
            &mut db,
            "SELECT version FROM mailtron.identity_projection_schema"
        )
        .await,
        1
    );
    assert_eq!(
        count(&mut db, "SELECT revision FROM mailtron.identity_activation").await,
        1
    );
    let snapshot = candidate();
    let descriptor = expected();
    let map = mapping(&descriptor);
    let validated =
        validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let prepared =
        prepare_identity_projection(&validated, &map, ProjectionLimits::default()).unwrap();
    assert_eq!(
        stage_identity_projection(
            "not a database URL",
            "bounded-mapping",
            &prepared,
            StageLimits {
                max_mapping_bytes: 0,
                ..StageLimits::default()
            }
        )
        .await,
        Err(ProjectionStoreError::LimitExceeded)
    );
    assert_eq!(
        stage_identity_projection(&url, "missing-capture", &prepared, StageLimits::default()).await,
        Err(ProjectionStoreError::CaptureNotFound)
    );
    let import_id = capture(&url, "projection-main", &snapshot, &descriptor).await;
    let raw_before = capture_state(&mut db, import_id).await;
    let staged =
        stage_identity_projection(&url, "projection-main", &prepared, StageLimits::default()).await;
    assert!(
        matches!(
            staged,
            Ok(StageOutcome::Staged {
                domains: 2,
                users: 5,
                ..
            })
        ),
        "expected staged synthetic identities, got {staged:?}"
    );
    let generation = stage_id(staged.unwrap());
    assert_typed_and_source_rows(&mut db, generation, &prepared).await;
    for sql in [
        "SELECT count(*) FROM mailtron.identity_passdb_main",
        "SELECT count(*) FROM mailtron.identity_userdb",
        "SELECT count(*) FROM mailtron.identity_iteration",
    ] {
        let rows: i64 = sqlx::query_scalar(sql)
            .fetch_one(&mut dovecot)
            .await
            .unwrap_or_else(|_| panic!("Dovecot view denied"));
        assert_eq!(rows, 0, "staged identities became visible");
    }
    assert_eq!(
        stage_identity_projection(&url, "projection-main", &prepared, StageLimits::default()).await,
        Ok(StageOutcome::AlreadyStaged {
            generation_id: generation
        })
    );
    let mut permuted = candidate();
    permuted.tables.reverse();
    permuted.schema.reverse();
    for table in &mut permuted.tables {
        table.rows.reverse();
    }
    let pv = validate_descriptor(&permuted, &descriptor, DescriptorLimits::default()).unwrap();
    let pp = prepare_identity_projection(&pv, &map, ProjectionLimits::default()).unwrap();
    assert_eq!(
        stage_identity_projection(&url, "projection-main", &pp, StageLimits::default()).await,
        Ok(StageOutcome::AlreadyStaged {
            generation_id: generation
        })
    );
    let mut changed_map = mapping(&descriptor);
    changed_map.raw_only = &[mailtron_legacy::identity_projection::RawOnlyTable {
        name: "other",
        reason: "a different reviewed disposition",
    }];
    let changed_prepared =
        prepare_identity_projection(&validated, &changed_map, ProjectionLimits::default()).unwrap();
    assert_eq!(
        stage_identity_projection(
            &url,
            "projection-main",
            &changed_prepared,
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ReplayConflict)
    );

    // Owner-only synthetic mutations must be detected, never silently repaired.
    execute(
        &mut db,
        "UPDATE mailtron.identity_users SET name='tampered' WHERE address='a@example.invalid'",
    )
    .await;
    assert_eq!(
        stage_identity_projection(&url, "projection-main", &prepared, StageLimits::default()).await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    assert_eq!(
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &prepared,
            1,
            policy(),
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    execute(
        &mut db,
        "UPDATE mailtron.identity_users SET name='' WHERE address='a@example.invalid'",
    )
    .await;

    assert_eq!(
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &prepared,
            99,
            policy(),
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::RevisionConflict)
    );
    assert_eq!(
        count(&mut db, "SELECT revision FROM mailtron.identity_activation").await,
        1
    );
    assert_eq!(
        count(
            &mut dovecot,
            "SELECT count(*) FROM mailtron.identity_passdb_main"
        )
        .await,
        0
    );
    assert_private_permissions(&mut app, &mut dovecot).await;
    assert_runtime_ready(&app_url).await;
    exercise_stage_failures(&url, &bootstrap_url, &mut db, &snapshot, &descriptor).await;
    exercise_relational_contract(&url, &mut db, generation, &descriptor).await;
    exercise_rejected_admission(&url, &mut db, &descriptor).await;
    uncertain_activation_commit(&url, &mut db, &prepared).await;

    // Identical concurrent retries resolve the uncertain initial activation.
    // Either the first transaction committed, or one retry activates it; both
    // paths end at revision 2 exactly once. This is SQL-only synthetic policy,
    // not actual Dovecot login or the production UID contract.
    let (first, second) = tokio::join!(
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &prepared,
            1,
            policy(),
            StageLimits::default()
        ),
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &prepared,
            1,
            policy(),
            StageLimits::default()
        )
    );
    let activated = ActivationOutcome::Activated {
        generation_id: generation,
        revision: 2,
    };
    let replayed = ActivationOutcome::AlreadyActive {
        generation_id: generation,
        revision: 2,
    };
    assert!(
        (first == Ok(activated) && second == Ok(replayed))
            || (first == Ok(replayed) && second == Ok(activated))
            || (first == Ok(replayed) && second == Ok(replayed)),
        "identical concurrent activations did not converge: {first:?}, {second:?}"
    );
    assert_eq!(
        count(&mut db, "SELECT revision FROM mailtron.identity_activation").await,
        2
    );
    assert_eq!(
        count(
            &mut db,
            "SELECT count(*) FROM mailtron.identity_generations WHERE status='active'"
        )
        .await,
        1
    );
    assert_typed_and_source_rows(&mut db, generation, &prepared).await;
    assert_active_views(&mut dovecot).await;
    assert_runtime_ready(&app_url).await;

    assert_eq!(
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &prepared,
            2,
            policy(),
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    let changed_policy = ActivationPolicy {
        max_uid: 65533,
        ..policy()
    };
    assert_eq!(
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &prepared,
            1,
            changed_policy,
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    assert_eq!(
        activate_initial_identity_generation(
            &url,
            "concurrent-b",
            &prepared,
            2,
            policy(),
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::AlreadyInitialized)
    );
    assert_eq!(
        count(&mut db, "SELECT revision FROM mailtron.identity_activation").await,
        2
    );

    // Simulate a later authorized administrator edit through the trusted owner.
    // The import APIs are not allowed to reset this operational generation.
    let replacement_hash = synthetic_hash().replace("synthetic", "lateredit");
    sqlx::query("UPDATE mailtron.identity_users SET password=$1,domain_admin=false,super_admin=true,revision=5 WHERE generation_id=$2 AND address='a@example.invalid'")
        .bind(&replacement_hash).bind(generation).execute(&mut db).await.unwrap_or_else(|_| panic!("synthetic administrator edit failed"));
    execute(
        &mut db,
        "UPDATE mailtron.identity_activation SET revision=7",
    )
    .await;
    assert_eq!(
        stage_identity_projection(&url, "projection-main", &pp, StageLimits::default()).await,
        Ok(StageOutcome::AlreadyActive {
            generation_id: generation
        })
    );
    assert_eq!(
        activate_initial_identity_generation(
            &url,
            "projection-main",
            &pp,
            1,
            policy(),
            StageLimits::default()
        )
        .await,
        Ok(ActivationOutcome::AlreadyActive {
            generation_id: generation,
            revision: 7
        })
    );
    assert_eq!(
        stage_identity_projection(
            &url,
            "projection-main",
            &changed_prepared,
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    let row = sqlx::query("SELECT password,domain_admin,super_admin,revision FROM mailtron.identity_users WHERE generation_id=$1 AND address='a@example.invalid'")
        .bind(generation).fetch_one(&mut db).await.unwrap_or_else(|_| panic!("edited identity read failed"));
    assert!(
        row.get::<String, _>("password") == replacement_hash,
        "replay overwrote edited password"
    );
    assert_eq!(row.get::<Option<bool>, _>("domain_admin"), Some(false));
    assert_eq!(row.get::<Option<bool>, _>("super_admin"), Some(true));
    assert_eq!(row.get::<i64, _>("revision"), 5);
    assert_eq!(
        count(&mut db, "SELECT revision FROM mailtron.identity_activation").await,
        7
    );
    let hash_from_view: String = sqlx::query_scalar("SELECT password FROM mailtron.identity_passdb_main WHERE username='Active' AND domain='ExAmPle.invalid'")
        .fetch_one(&mut dovecot).await.unwrap_or_else(|_| panic!("active password view read failed"));
    assert!(
        hash_from_view == replacement_hash,
        "view did not expose current edited hash"
    );

    // Changed source bytes remain a conflict even after activation.
    let mut changed_snapshot = candidate();
    set(
        &mut changed_snapshot,
        "users",
        "name",
        SqliteValue::Text(b"changed source".to_vec()),
    );
    let changed_validated =
        validate_descriptor(&changed_snapshot, &descriptor, DescriptorLimits::default()).unwrap();
    let changed_rows =
        prepare_identity_projection(&changed_validated, &map, ProjectionLimits::default()).unwrap();
    assert_eq!(
        stage_identity_projection(
            &url,
            "projection-main",
            &changed_rows,
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ReplayConflict)
    );
    assert_eq!(
        count(&mut db, "SELECT revision FROM mailtron.identity_activation").await,
        7
    );
    assert_private_permissions(&mut app, &mut dovecot).await;
    assert!(
        capture_state(&mut db, import_id).await == raw_before,
        "projection or active replay changed immutable raw capture"
    );
}

async fn assert_private_permissions(app: &mut PgConnection, dovecot: &mut PgConnection) {
    for sql in [
        "SELECT 1 FROM mailtron.identity_passdb_main LIMIT 1",
        "SELECT 1 FROM mailtron.identity_userdb LIMIT 1",
        "SELECT 1 FROM mailtron.identity_iteration LIMIT 1",
    ] {
        assert!(
            sqlx::query(sql).fetch_all(&mut *app).await.is_err(),
            "app has unneeded auth view access"
        );
    }
    for connection in [app, dovecot] {
        for relation in [
            "identity_generations",
            "identity_domains",
            "identity_users",
            "identity_activation",
            "identity_imports",
            "identity_import_rows",
        ] {
            for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                let permitted: bool =
                    sqlx::query_scalar("SELECT has_table_privilege(current_user,$1,$2)")
                        .bind(format!("mailtron.{relation}"))
                        .bind(privilege)
                        .fetch_one(&mut *connection)
                        .await
                        .unwrap_or_else(|_| panic!("privilege check failed"));
                assert!(
                    !permitted,
                    "runtime role has {privilege} on private {relation}"
                );
            }
        }
        for sql in [
            "SELECT 1 FROM mailtron.identity_generations LIMIT 1",
            "SELECT 1 FROM mailtron.identity_domains LIMIT 1",
            "SELECT 1 FROM mailtron.identity_users LIMIT 1",
            "SELECT 1 FROM mailtron.identity_activation LIMIT 1",
            "SELECT 1 FROM mailtron.identity_imports LIMIT 1",
            "SELECT 1 FROM mailtron.identity_import_rows LIMIT 1",
        ] {
            assert!(
                sqlx::query(sql).fetch_all(&mut *connection).await.is_err(),
                "private SELECT succeeded"
            );
        }
        for view in [
            "identity_passdb_main",
            "identity_userdb",
            "identity_iteration",
        ] {
            for privilege in ["INSERT", "UPDATE", "DELETE"] {
                let permitted: bool =
                    sqlx::query_scalar("SELECT has_table_privilege(current_user,$1,$2)")
                        .bind(format!("mailtron.{view}"))
                        .bind(privilege)
                        .fetch_one(&mut *connection)
                        .await
                        .unwrap_or_else(|_| panic!("view privilege check failed"));
                assert!(!permitted, "runtime view permits writes");
            }
        }
        let sequence_allowed: bool = sqlx::query_scalar("SELECT has_sequence_privilege(current_user,'mailtron.identity_generations_id_seq','USAGE')")
            .fetch_one(&mut *connection).await.unwrap_or_else(|_| panic!("sequence privilege check failed"));
        assert!(
            !sequence_allowed,
            "runtime role may allocate private generations"
        );
    }
}

async fn exercise_stage_failures(
    url: &str,
    bootstrap_url: &str,
    db: &mut PgConnection,
    snapshot: &DatabaseSnapshot,
    descriptor: &ExpectedDescriptor,
) {
    let map = mapping(descriptor);
    let validated = validate_descriptor(snapshot, descriptor, DescriptorLimits::default()).unwrap();
    let prepared =
        prepare_identity_projection(&validated, &map, ProjectionLimits::default()).unwrap();
    capture(url, "concurrent-same", snapshot, descriptor).await;
    let (a, b) = tokio::join!(
        stage_identity_projection(url, "concurrent-same", &prepared, StageLimits::default()),
        stage_identity_projection(url, "concurrent-same", &prepared, StageLimits::default())
    );
    let a = a.expect("concurrent stage A");
    let b = b.expect("concurrent stage B");
    assert_eq!(stage_id(a), stage_id(b));
    assert!(
        matches!(
            (a, b),
            (
                StageOutcome::Staged { .. },
                StageOutcome::AlreadyStaged { .. }
            ) | (
                StageOutcome::AlreadyStaged { .. },
                StageOutcome::Staged { .. }
            )
        ),
        "same-source staging did not converge"
    );
    capture(url, "concurrent-a", snapshot, descriptor).await;
    capture(url, "concurrent-b", snapshot, descriptor).await;
    let (a, b) = tokio::join!(
        stage_identity_projection(url, "concurrent-a", &prepared, StageLimits::default()),
        stage_identity_projection(url, "concurrent-b", &prepared, StageLimits::default())
    );
    let a = a.expect("different source A");
    let b = b.expect("different source B");
    assert!(matches!(a, StageOutcome::Staged { .. }) && matches!(b, StageOutcome::Staged { .. }));
    assert_ne!(stage_id(a), stage_id(b));

    capture(url, "late-failure", snapshot, descriptor).await;
    execute(db,"CREATE SEQUENCE mailtron.projection_insert_witness; CREATE FUNCTION mailtron.projection_late_failure() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, mailtron AS $$ BEGIN IF nextval('mailtron.projection_insert_witness') > 1 THEN RAISE EXCEPTION 'synthetic failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER projection_late_failure BEFORE INSERT ON mailtron.identity_users FOR EACH ROW EXECUTE FUNCTION mailtron.projection_late_failure();").await;
    let one_row = StageLimits {
        batch_rows: 1,
        ..StageLimits::default()
    };
    let failed = stage_identity_projection(url, "late-failure", &prepared, one_row).await;
    assert_eq!(failed, Err(ProjectionStoreError::Database));
    assert_eq!(
        count(
            db,
            "SELECT last_value FROM mailtron.projection_insert_witness"
        )
        .await,
        2
    );
    assert_eq!(count(db,"SELECT count(*) FROM mailtron.identity_generations g JOIN mailtron.identity_imports i ON i.id=g.import_id WHERE i.source_key='late-failure'").await,0);
    execute(db,"DROP TRIGGER projection_late_failure ON mailtron.identity_users; DROP FUNCTION mailtron.projection_late_failure(); DROP SEQUENCE mailtron.projection_insert_witness;").await;
    assert!(
        matches!(
            stage_identity_projection(url, "late-failure", &prepared, one_row).await,
            Ok(StageOutcome::Staged { .. })
        ),
        "failed stage was not retryable"
    );

    capture(url, "lock-timeout", snapshot, descriptor).await;
    let mut blocker = connect(bootstrap_url).await;
    let mut tx = blocker
        .begin()
        .await
        .unwrap_or_else(|_| panic!("lock fixture begin failed"));
    sqlx::query("LOCK TABLE mailtron.identity_generations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .unwrap_or_else(|_| panic!("lock fixture failed"));
    let started = std::time::Instant::now();
    let timed = stage_identity_projection(
        url,
        "lock-timeout",
        &prepared,
        StageLimits {
            transaction_timeout: Duration::from_millis(250),
            ..StageLimits::default()
        },
    )
    .await;
    assert_eq!(timed, Err(ProjectionStoreError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(5));
    tx.rollback()
        .await
        .unwrap_or_else(|_| panic!("lock release failed"));
    assert_eq!(count(db,"SELECT count(*) FROM mailtron.identity_generations g JOIN mailtron.identity_imports i ON i.id=g.import_id WHERE i.source_key='lock-timeout'").await,0);

    execute(
        db,
        "ALTER VIEW mailtron.identity_projection_schema RENAME TO projection_schema_hidden",
    )
    .await;
    assert_eq!(
        stage_identity_projection(url, "projection-main", &prepared, StageLimits::default()).await,
        Err(ProjectionStoreError::StorageContractMismatch)
    );
    execute(
        db,
        "ALTER VIEW mailtron.projection_schema_hidden RENAME TO identity_projection_schema",
    )
    .await;
    // A v3 database still accepts the independent private-capture workflow.
    capture(url, "capture-after-v3", snapshot, descriptor).await;
    uncertain_stage_commit(url, db, snapshot, descriptor).await;
}

async fn exercise_rejected_admission(
    url: &str,
    db: &mut PgConnection,
    descriptor: &ExpectedDescriptor,
) {
    let cases = [
        ("uid", SqliteValue::Integer(0)),
        ("gid", SqliteValue::Integer(65535)),
        (
            "home",
            SqliteValue::Text(b"/data/domains/../outside".to_vec()),
        ),
        (
            "home",
            SqliteValue::Text(b"/data/domains-elsewhere/user".to_vec()),
        ),
        ("home", SqliteValue::Text(b"relative/path".to_vec())),
        ("password", SqliteValue::Text(b"$6$broken".to_vec())),
        ("quota_legacy", SqliteValue::Text(b"-1".to_vec())),
        (
            "quota_legacy",
            SqliteValue::Text(b"18446744073709551616".to_vec()),
        ),
    ];
    for (index, (field, value)) in cases.into_iter().enumerate() {
        let mut snapshot = candidate();
        set(&mut snapshot, "users", field, value);
        let key = format!("admission-{index}");
        stage_snapshot(url, &key, &snapshot, descriptor).await;
        let map = mapping(descriptor);
        let validated =
            validate_descriptor(&snapshot, descriptor, DescriptorLimits::default()).unwrap();
        let prepared =
            prepare_identity_projection(&validated, &map, ProjectionLimits::default()).unwrap();
        assert_eq!(
            activate_initial_identity_generation(
                url,
                &key,
                &prepared,
                1,
                policy(),
                StageLimits::default()
            )
            .await,
            Err(ProjectionStoreError::ActivationRejected),
            "admission case {index}"
        );
        assert_eq!(
            count(db, "SELECT revision FROM mailtron.identity_activation").await,
            1
        );
    }
    let mut empty = candidate();
    for table in &mut empty.tables {
        if table.name == "users" || table.name == "domains" {
            table.rows.clear();
        }
    }
    stage_snapshot(url, "empty-rejected", &empty, descriptor).await;
    let map = mapping(descriptor);
    let validated = validate_descriptor(&empty, descriptor, DescriptorLimits::default()).unwrap();
    let prepared =
        prepare_identity_projection(&validated, &map, ProjectionLimits::default()).unwrap();
    assert_eq!(
        activate_initial_identity_generation(
            url,
            "empty-rejected",
            &prepared,
            1,
            policy(),
            StageLimits::default()
        )
        .await,
        Err(ProjectionStoreError::ActivationRejected)
    );
}

async fn assert_active_views(dovecot: &mut PgConnection) {
    let logins = sqlx::query(
        "SELECT username,domain,password FROM mailtron.identity_passdb_main ORDER BY username",
    )
    .fetch_all(&mut *dovecot)
    .await
    .unwrap_or_else(|_| panic!("passdb view failed"));
    assert_eq!(
        logins.len(),
        3,
        "only explicit user disabled=false may be visible"
    );
    let expected_logins = [
        ("Active", Some("ExAmPle.invalid")),
        ("NoDomain", None),
        ("Orphan", Some("Missing.invalid")),
    ];
    for (row, (username, domain)) in logins.iter().zip(expected_logins) {
        assert!(row.get::<String, _>("username") == username);
        assert!(row.get::<Option<String>, _>("domain").as_deref() == domain);
        assert!(row.get::<String, _>("password") == synthetic_hash());
    }
    // Active is redirect-only and its domain is disabled; NoDomain has a NULL
    // relation and Orphan references no domain row. No implicit join/filter.
    let userdb = sqlx::query("SELECT username,domain,home,uid,gid,quota_storage_size FROM mailtron.identity_userdb ORDER BY username")
        .fetch_all(&mut *dovecot).await.unwrap_or_else(|_| panic!("userdb view failed"));
    assert_eq!(userdb.len(), 3);
    let expected_users = [
        (
            "Active",
            Some("ExAmPle.invalid"),
            "/data/domains/example.invalid/active",
            8,
            8,
            Some("00042B"),
        ),
        (
            "NoDomain",
            None,
            "/data/domains/null.invalid/nullable",
            1004,
            8,
            None,
        ),
        (
            "Orphan",
            Some("Missing.invalid"),
            "/data/domains/missing.invalid/orphan",
            1003,
            999,
            None,
        ),
    ];
    for (row, (username, domain, home, uid, gid, quota)) in userdb.iter().zip(expected_users) {
        assert!(row.get::<String, _>("username") == username);
        assert!(row.get::<Option<String>, _>("domain").as_deref() == domain);
        assert!(row.get::<String, _>("home") == home);
        assert_eq!(row.get::<i64, _>("uid"), uid);
        assert_eq!(row.get::<i64, _>("gid"), gid);
        assert!(
            row.get::<Option<String>, _>("quota_storage_size")
                .as_deref()
                == quota
        );
    }
    let iteration =
        sqlx::query("SELECT username,domain FROM mailtron.identity_iteration ORDER BY username")
            .fetch_all(&mut *dovecot)
            .await
            .unwrap_or_else(|_| panic!("iteration view failed"));
    assert_eq!(iteration.len(), 3);
    for (row, (username, domain)) in iteration.iter().zip(expected_logins) {
        assert!(row.get::<String, _>("username") == username);
        assert!(row.get::<Option<String>, _>("domain").as_deref() == domain);
    }
}

async fn assert_runtime_ready(url: &str) {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid app lab configuration"))
        .disable_statement_logging();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(options)
        .await
        .unwrap_or_else(|_| panic!("app readiness connection failed"));
    let response = mailtron::status_router(pool.clone())
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["database"], "ready");
    assert_eq!(
        json["production_ready"], false,
        "SQL activation is not production readiness"
    );
    pool.close().await;
}

async fn exercise_relational_contract(
    url: &str,
    db: &mut PgConnection,
    generation: i64,
    descriptor: &ExpectedDescriptor,
) {
    // Two distinct addresses with the same username and NULL domain remain
    // distinct. This proves storage semantics, not usable domainless logins.
    let mut nullable = candidate();
    let users = nullable
        .tables
        .iter_mut()
        .find(|table| table.name == "users")
        .unwrap();
    let orphan = users
        .rows
        .iter_mut()
        .find(|row| row.values[0] == SqliteValue::Text(b"o@missing.invalid".to_vec()))
        .unwrap();
    orphan.values[1] = SqliteValue::Text(b"NoDomain".to_vec());
    orphan.values[4] = SqliteValue::Null;
    let nullable_generation = stage_snapshot(url, "null-distinct", &nullable, descriptor).await;
    let duplicated_nulls: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_users WHERE generation_id=$1 AND username='NoDomain' AND domain_name IS NULL")
        .bind(nullable_generation).fetch_one(&mut *db).await.unwrap_or_else(|_| panic!("NULL-distinct contract read failed"));
    assert_eq!(duplicated_nulls, 2);
    let wrong_case: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_users WHERE generation_id=$1 AND address='A@example.invalid'")
        .bind(generation).fetch_one(&mut *db).await.unwrap_or_else(|_| panic!("case comparison failed"));
    assert_eq!(wrong_case, 0);

    for sql in [
        "UPDATE mailtron.identity_users SET source_row_ordinal=999999 WHERE generation_id=$1 AND address='a@example.invalid'",
        "UPDATE mailtron.identity_users SET import_id=(SELECT id FROM mailtron.identity_imports WHERE source_key='concurrent-a') WHERE generation_id=$1 AND address='a@example.invalid'",
        "DELETE FROM mailtron.identity_import_rows WHERE (import_id,table_ordinal,ordinal) IN (SELECT import_id,source_table_ordinal,source_row_ordinal FROM mailtron.identity_users WHERE generation_id=$1 AND address='a@example.invalid')",
    ] {
        let result = sqlx::query(sql).bind(generation).execute(&mut *db).await;
        match result {
            Err(sqlx::Error::Database(error)) => assert_eq!(
                error.code().as_deref(),
                Some("23503"),
                "expected provenance foreign-key refusal"
            ),
            _ => panic!("provenance protection did not reject mutation"),
        }
    }
}

#[derive(PartialEq)]
struct CaptureState {
    header: (String, i32, Vec<u8>, Vec<u8>, i64, i64, String, String),
    rows: Vec<(i64, i64, Option<i64>, Vec<u8>)>,
}
async fn capture_state(db: &mut PgConnection, id: i64) -> CaptureState {
    let header = sqlx::query_as("SELECT source_key,codec_version,descriptor,fingerprint,table_count,row_count,status,created_at::text FROM mailtron.identity_imports WHERE id=$1")
        .bind(id).fetch_one(&mut *db).await.unwrap_or_else(|_| panic!("capture header read failed"));
    let rows = sqlx::query_as("SELECT table_ordinal,ordinal,rowid,payload FROM mailtron.identity_import_rows WHERE import_id=$1 ORDER BY table_ordinal,ordinal")
        .bind(id).fetch_all(&mut *db).await.unwrap_or_else(|_| panic!("capture row read failed"));
    CaptureState { header, rows }
}

async fn uncertain_stage_commit(
    url: &str,
    db: &mut PgConnection,
    snapshot: &DatabaseSnapshot,
    descriptor: &ExpectedDescriptor,
) {
    capture(url, "stage-uncertain-commit", snapshot, descriptor).await;
    let mapping = mapping(descriptor);
    let validated = validate_descriptor(snapshot, descriptor, DescriptorLimits::default()).unwrap();
    let prepared =
        prepare_identity_projection(&validated, &mapping, ProjectionLimits::default()).unwrap();
    execute(db,"CREATE SEQUENCE mailtron.stage_commit_seen;
        CREATE FUNCTION mailtron.stage_delay_commit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,mailtron AS $$
        BEGIN PERFORM nextval('mailtron.stage_commit_seen'); PERFORM pg_sleep(5); RETURN NEW; END $$;
        CREATE CONSTRAINT TRIGGER stage_delay_commit AFTER INSERT ON mailtron.identity_generations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION mailtron.stage_delay_commit();").await;
    let outcome = stage_identity_projection(
        url,
        "stage-uncertain-commit",
        &prepared,
        StageLimits {
            transaction_timeout: Duration::from_secs(2),
            ..StageLimits::default()
        },
    )
    .await;
    let reached: bool = sqlx::query_scalar("SELECT is_called FROM mailtron.stage_commit_seen")
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|_| panic!("stage COMMIT witness unavailable"));
    // DDL waits for the timed-out backend to release its relation. The cleanup
    // is bounded independently; no still-running COMMIT is assumed rolled back.
    execute(
        db,
        "SET lock_timeout='8000'; SET statement_timeout='10000';
        DROP TRIGGER stage_delay_commit ON mailtron.identity_generations;
        DROP FUNCTION mailtron.stage_delay_commit(); DROP SEQUENCE mailtron.stage_commit_seen;
        SET lock_timeout='3000'; SET statement_timeout='5000';",
    )
    .await;
    assert!(reached, "stage deadline did not enter deferred COMMIT");
    assert_eq!(outcome, Err(ProjectionStoreError::CommitOutcomeUnknown));
    let retry = stage_identity_projection(
        url,
        "stage-uncertain-commit",
        &prepared,
        StageLimits::default(),
    )
    .await
    .expect("stage COMMIT uncertainty not resolved by retry");
    assert!(matches!(
        retry,
        StageOutcome::Staged {
            domains: 2,
            users: 5,
            ..
        } | StageOutcome::AlreadyStaged { .. }
    ));
    assert_eq!(count(db,"SELECT count(*) FROM mailtron.identity_generations g JOIN mailtron.identity_imports i ON i.id=g.import_id WHERE i.source_key='stage-uncertain-commit'").await,1);
    assert_typed_and_source_rows(db, stage_id(retry), &prepared).await;
    // This demonstrates an actual deadline during COMMIT, not deliberately
    // lost ACK after an independently known successful server-side commit.
}

async fn uncertain_activation_commit(
    url: &str,
    db: &mut PgConnection,
    prepared: &PreparedIdentityProjection<'_>,
) {
    execute(db,"CREATE SEQUENCE mailtron.activation_commit_seen;
        CREATE FUNCTION mailtron.activation_delay_commit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,mailtron AS $$
        BEGIN PERFORM nextval('mailtron.activation_commit_seen'); PERFORM pg_sleep(5); RETURN NEW; END $$;
        CREATE CONSTRAINT TRIGGER activation_delay_commit AFTER UPDATE ON mailtron.identity_activation DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION mailtron.activation_delay_commit();").await;
    let outcome = activate_initial_identity_generation(
        url,
        "projection-main",
        prepared,
        1,
        policy(),
        StageLimits {
            transaction_timeout: Duration::from_secs(2),
            ..StageLimits::default()
        },
    )
    .await;
    let reached: bool = sqlx::query_scalar("SELECT is_called FROM mailtron.activation_commit_seen")
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|_| panic!("activation COMMIT witness unavailable"));
    execute(db,"SET lock_timeout='8000'; SET statement_timeout='10000';
        DROP TRIGGER activation_delay_commit ON mailtron.identity_activation;
        DROP FUNCTION mailtron.activation_delay_commit(); DROP SEQUENCE mailtron.activation_commit_seen;
        SET lock_timeout='3000'; SET statement_timeout='5000';").await;
    assert!(reached, "activation deadline did not enter deferred COMMIT");
    assert_eq!(outcome, Err(ProjectionStoreError::CommitOutcomeUnknown));
    // The caller resolves this uncertainty with simultaneous identical retries,
    // then checks exactly one active generation and a single revision increment.
}
