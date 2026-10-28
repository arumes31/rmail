//! Destructive fixtures are confined to the explicitly configured disposable
//! PostgreSQL lab. An explicitly selected ignored test fails on missing config.
use mailtron::identity_import::{
    CaptureOutcome, ImportError, ImportLimits, capture_identity_snapshot,
};
use mailtron_legacy::capture::{
    CaptureLimits, PreparedCapture, decode_descriptor, decode_row, prepare_capture,
};
use mailtron_legacy::descriptor::{
    DescriptorLimits, ExpectedDescriptor, TableDescriptor, validate_descriptor,
};
use mailtron_legacy::snapshot::{
    ColumnSnapshot, DatabaseSnapshot, RowSnapshot, SchemaDefinition, SqliteValue, TableSnapshot,
};
use sqlx::{ConnectOptions, Connection, PgConnection, Row, postgres::PgConnectOptions};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn required_env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("required isolated PostgreSQL lab environment missing: {name}"))
}

async fn assert_app_runtime_readiness(url: &str) {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid app readiness lab configuration"))
        .disable_statement_logging();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(options)
        .await
        .unwrap_or_else(|_| panic!("app readiness lab connection failed"));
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
    assert_eq!(json["production_ready"], false);
    pool.close().await;
}

async fn connect(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap_or_else(|_| panic!("invalid isolated lab connection configuration"))
        .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
        .disable_statement_logging();
    PgConnection::connect_with(&options)
        .await
        .unwrap_or_else(|_| panic!("isolated lab connection failed"))
}

fn column(name: &str, declared_type: &str, pk: i64) -> ColumnSnapshot {
    ColumnSnapshot {
        name: name.into(),
        declared_type: declared_type.into(),
        not_null: pk > 0,
        default_sql: None,
        primary_key_position: pk,
    }
}

fn object(name: &str, sql: &str) -> SchemaDefinition {
    SchemaDefinition {
        kind: "table".into(),
        name: name.into(),
        table_name: name.into(),
        sql: Some(sql.into()),
    }
}

// This contract is supplied independently, before constructing the candidate.
// It is a synthetic logical fixture, not a claimed production Legacy schema.
fn expected() -> ExpectedDescriptor {
    ExpectedDescriptor {
        descriptor_version: 1,
        profile: "pg-test-v1".into(),
        provenance: "independent synthetic review".into(),
        snapshot_format_version: 1,
        user_version: 42,
        application_id: 123,
        schema: vec![
            object("", "CREATE TABLE \"\"(a,b,c,d,e,f,g)"),
            object("empty", "CREATE TABLE empty(value)"),
            object(
                "pairs",
                "CREATE TABLE pairs(k TEXT,v BLOB,PRIMARY KEY(k,v)) WITHOUT ROWID",
            ),
            object("sqlite_sequence", "CREATE TABLE sqlite_sequence(name,seq)"),
        ],
        tables: vec![
            TableDescriptor {
                name: "".into(),
                without_rowid: false,
                strict: false,
                columns: vec![
                    column("a", "", 0),
                    column("b", "", 0),
                    column("c", "", 0),
                    column("d", "", 0),
                    column("e", "", 0),
                    column("f", "", 0),
                    column("g", "", 0),
                ],
            },
            TableDescriptor {
                name: "empty".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column("value", "", 0)],
            },
            TableDescriptor {
                name: "pairs".into(),
                without_rowid: true,
                strict: false,
                columns: vec![column("k", "TEXT", 1), column("v", "BLOB", 2)],
            },
            TableDescriptor {
                name: "sqlite_sequence".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column("name", "", 0), column("seq", "", 0)],
            },
        ],
    }
}

fn duplicate_pair() -> RowSnapshot {
    RowSnapshot {
        rowid: None,
        values: vec![
            SqliteValue::Text(b"same\0key".to_vec()),
            SqliteValue::Blob(vec![0, 255]),
        ],
    }
}

fn snapshot() -> DatabaseSnapshot {
    DatabaseSnapshot {
        format_version: 1,
        user_version: 42,
        application_id: 123,
        schema: vec![
            object("sqlite_sequence", "CREATE TABLE sqlite_sequence(name,seq)"),
            object(
                "pairs",
                "CREATE TABLE pairs(k TEXT,v BLOB,PRIMARY KEY(k,v)) WITHOUT ROWID",
            ),
            object("empty", "CREATE TABLE empty(value)"),
            object("", "CREATE TABLE \"\"(a,b,c,d,e,f,g)"),
        ],
        tables: vec![
            TableSnapshot {
                name: "".into(),
                without_rowid: false,
                strict: false,
                columns: vec![
                    column("a", "", 0),
                    column("b", "", 0),
                    column("c", "", 0),
                    column("d", "", 0),
                    column("e", "", 0),
                    column("f", "", 0),
                    column("g", "", 0),
                ],
                rows: vec![
                    RowSnapshot {
                        rowid: Some(i64::MIN),
                        values: vec![
                            SqliteValue::Null,
                            SqliteValue::Integer(i64::MAX),
                            SqliteValue::RealBits((-0.0f64).to_bits()),
                            SqliteValue::Text(vec![255, 0]),
                            SqliteValue::Blob(vec![0, 1, 255]),
                            SqliteValue::Text(vec![]),
                            SqliteValue::Blob(vec![]),
                        ],
                    },
                    RowSnapshot {
                        rowid: Some(42),
                        values: vec![
                            SqliteValue::Integer(i64::MIN),
                            SqliteValue::Null,
                            SqliteValue::RealBits(f64::INFINITY.to_bits()),
                            SqliteValue::Text(b"0000-00-00".to_vec()),
                            SqliteValue::Blob(vec![255]),
                            SqliteValue::Text(vec![0]),
                            SqliteValue::Null,
                        ],
                    },
                ],
            },
            TableSnapshot {
                name: "empty".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column("value", "", 0)],
                rows: vec![],
            },
            TableSnapshot {
                name: "pairs".into(),
                without_rowid: true,
                strict: false,
                columns: vec![column("k", "TEXT", 1), column("v", "BLOB", 2)],
                rows: vec![duplicate_pair(), duplicate_pair()],
            },
            TableSnapshot {
                name: "sqlite_sequence".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column("name", "", 0), column("seq", "", 0)],
                rows: vec![
                    RowSnapshot {
                        rowid: Some(1),
                        values: vec![
                            SqliteValue::Text(b"same".to_vec()),
                            SqliteValue::Integer(i64::MAX),
                        ],
                    },
                    RowSnapshot {
                        rowid: Some(2),
                        values: vec![SqliteValue::Text(b"same".to_vec()), SqliteValue::Integer(0)],
                    },
                    RowSnapshot {
                        rowid: Some(3),
                        values: vec![SqliteValue::Null, SqliteValue::Blob(vec![0, 255])],
                    },
                ],
            },
        ],
    }
}

fn captured_id(outcome: CaptureOutcome) -> i64 {
    match outcome {
        CaptureOutcome::Captured {
            import_id,
            tables,
            rows,
        } => {
            assert_eq!((tables, rows), (4, 7));
            import_id
        }
        _ => panic!("new source was not captured"),
    }
}

fn assert_replay(outcome: Result<CaptureOutcome, ImportError>, expected_id: i64) {
    match outcome {
        Ok(CaptureOutcome::AlreadyCaptured { import_id }) => assert_eq!(import_id, expected_id),
        _ => panic!("identical capture was not replayed"),
    }
}

fn assert_error(result: Result<CaptureOutcome, ImportError>, wanted: ImportError) {
    assert!(
        matches!(result, Err(error) if error == wanted),
        "unexpected redacted capture result"
    );
}

async fn verify_stored(db: &mut PgConnection, id: i64, prepared: &PreparedCapture) {
    let run = sqlx::query("SELECT descriptor,fingerprint,table_count,row_count,status FROM mailtron.identity_imports WHERE id=$1")
        .bind(id).fetch_one(&mut *db).await.unwrap_or_else(|_| panic!("cannot inspect captured run"));
    let descriptor: Vec<u8> = run.get("descriptor");
    let fingerprint: Vec<u8> = run.get("fingerprint");
    assert!(descriptor == prepared.descriptor_bytes());
    assert!(fingerprint.as_slice() == prepared.fingerprint().as_slice());
    assert_eq!(run.get::<i64, _>("table_count"), 4);
    assert_eq!(run.get::<i64, _>("row_count"), 7);
    assert_eq!(run.get::<String, _>("status"), "captured");
    let decoded = decode_descriptor(&descriptor, CaptureLimits::default()).unwrap();
    assert_eq!((decoded.user_version, decoded.application_id), (42, 123));
    assert_eq!(decoded.profile, "pg-test-v1");
    assert_eq!(decoded.provenance, "independent synthetic review");
    assert!(decoded.tables.iter().any(|t| t.name.is_empty()));
    assert!(decoded.tables.iter().any(|t| t.name == "empty"));
    assert!(
        decoded
            .schema
            .iter()
            .any(|o| o.name.is_empty()
                && o.sql.as_deref() == Some("CREATE TABLE \"\"(a,b,c,d,e,f,g)"))
    );
    let rows = sqlx::query("SELECT table_ordinal,ordinal,rowid,payload FROM mailtron.identity_import_rows WHERE import_id=$1 ORDER BY table_ordinal,ordinal")
        .bind(id).fetch_all(&mut *db).await.unwrap_or_else(|_| panic!("cannot inspect captured rows"));
    assert_eq!(rows.len(), 7);
    let mut stored = rows.iter();
    let original = snapshot();
    for (table_ordinal, table) in prepared.tables().iter().enumerate() {
        let original_table = original
            .tables
            .iter()
            .find(|t| t.name == table.name())
            .unwrap();
        assert_eq!(original_table.rows.len(), table.rows().len());
        for (ordinal, row) in table.rows().iter().enumerate() {
            let actual = stored.next().unwrap();
            assert_eq!(actual.get::<i64, _>("table_ordinal"), table_ordinal as i64);
            assert_eq!(actual.get::<i64, _>("ordinal"), ordinal as i64);
            assert_eq!(actual.get::<Option<i64>, _>("rowid"), row.rowid());
            let bytes: Vec<u8> = actual.get("payload");
            assert!(bytes == row.payload());
            let decoded_row = decode_row(&bytes, CaptureLimits::default()).unwrap();
            assert_eq!(decoded_row.rowid, row.rowid());
            // Compare typed values with the independently constructed logical
            // source, not only with a second copy of the codec output.
            assert!(
                original_table
                    .rows
                    .iter()
                    .any(|source_row| source_row.rowid == decoded_row.rowid
                        && source_row.values == decoded_row.values)
            );
        }
    }
}

async fn execute(db: &mut PgConnection, statement: &'static str) {
    sqlx::raw_sql(statement)
        .execute(db)
        .await
        .unwrap_or_else(|_| panic!("isolated fixture SQL failed"));
}

async fn assert_no_capture(db: &mut PgConnection, key: &str) {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_imports WHERE source_key=$1")
            .bind(key)
            .fetch_one(db)
            .await
            .unwrap_or_else(|_| panic!("cannot check rollback"));
    assert_eq!(count, 0, "unconfirmed capture retained a run");
}

async fn changed_data_and_descriptor_conflict(url: &str, key: &str) {
    let e = expected();
    let mut s = snapshot();
    s.tables[0].rows[0].values[0] = SqliteValue::Integer(314);
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    assert_error(
        capture_identity_snapshot(url, key, &token, ImportLimits::default()).await,
        ImportError::ReplayConflict,
    );
    let mut changed_descriptor = expected();
    changed_descriptor.provenance = "another independently reviewed synthetic artifact".into();
    let s = snapshot();
    let token = validate_descriptor(&s, &changed_descriptor, DescriptorLimits::default()).unwrap();
    assert_error(
        capture_identity_snapshot(url, key, &token, ImportLimits::default()).await,
        ImportError::ReplayConflict,
    );
}

async fn tampered_stored_material_is_not_replayed(url: &str, db: &mut PgConnection, prefix: &str) {
    let e = expected();
    let s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    for (case, statement) in [
        (
            "payload",
            "UPDATE mailtron.identity_import_rows SET payload=decode('00','hex') WHERE import_id=$1 AND table_ordinal=0 AND ordinal=0",
        ),
        (
            "rowid",
            "UPDATE mailtron.identity_import_rows SET rowid=-7 WHERE import_id=$1 AND table_ordinal=0 AND ordinal=0",
        ),
        (
            "missing",
            "DELETE FROM mailtron.identity_import_rows WHERE import_id=$1 AND table_ordinal=0 AND ordinal=1",
        ),
        (
            "extra",
            "INSERT INTO mailtron.identity_import_rows(import_id,table_ordinal,ordinal,rowid,payload) SELECT import_id,table_ordinal,900,rowid,payload FROM mailtron.identity_import_rows WHERE import_id=$1 AND table_ordinal=0 AND ordinal=0",
        ),
        (
            "ordinal",
            "UPDATE mailtron.identity_import_rows SET ordinal=999 WHERE import_id=$1 AND table_ordinal=0 AND ordinal=1",
        ),
        (
            "descriptor",
            "UPDATE mailtron.identity_imports SET descriptor=descriptor || decode('00','hex') WHERE id=$1",
        ),
        (
            "table-count",
            "UPDATE mailtron.identity_imports SET table_count=table_count+1 WHERE id=$1",
        ),
        (
            "row-count",
            "UPDATE mailtron.identity_imports SET row_count=row_count+1 WHERE id=$1",
        ),
    ] {
        let key = format!("{prefix}-tamper-{case}");
        let id = captured_id(
            capture_identity_snapshot(url, &key, &token, ImportLimits::default())
                .await
                .unwrap_or_else(|_| panic!("tamper fixture capture failed")),
        );
        sqlx::query(statement)
            .bind(id)
            .execute(&mut *db)
            .await
            .unwrap_or_else(|_| panic!("tamper fixture setup failed"));
        // Fingerprint intentionally remains unchanged: digest equality is not
        // an authorization to skip exact stored descriptor/row comparison.
        assert_error(
            capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await,
            ImportError::ReplayConflict,
        );
    }
}

async fn concurrent_captures_serialize(url: &str, db: &mut PgConnection, prefix: &str) {
    let e = expected();
    let s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let key = format!("{prefix}-concurrent-identical");
    let (one, two) = tokio::join!(
        capture_identity_snapshot(url, &key, &token, ImportLimits::default()),
        capture_identity_snapshot(url, &key, &token, ImportLimits::default())
    );
    match (one, two) {
        (
            Ok(CaptureOutcome::Captured {
                import_id: first, ..
            }),
            Ok(CaptureOutcome::AlreadyCaptured { import_id: second }),
        )
        | (
            Ok(CaptureOutcome::AlreadyCaptured { import_id: first }),
            Ok(CaptureOutcome::Captured {
                import_id: second, ..
            }),
        ) => assert_eq!(first, second),
        _ => panic!("concurrent identical captures did not converge"),
    }
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_imports WHERE source_key=$1")
            .bind(&key)
            .fetch_one(&mut *db)
            .await
            .unwrap_or_else(|_| panic!("cannot inspect concurrent capture"));
    assert_eq!(count, 1);
    let mut changed = snapshot();
    changed.tables[0].rows[0].values[0] = SqliteValue::Integer(315);
    let changed_token = validate_descriptor(&changed, &e, DescriptorLimits::default()).unwrap();
    let key = format!("{prefix}-concurrent-different");
    let (one, two) = tokio::join!(
        capture_identity_snapshot(url, &key, &token, ImportLimits::default()),
        capture_identity_snapshot(url, &key, &changed_token, ImportLimits::default())
    );
    assert!(
        matches!(
            (one, two),
            (
                Ok(CaptureOutcome::Captured { .. }),
                Err(ImportError::ReplayConflict)
            ) | (
                Err(ImportError::ReplayConflict),
                Ok(CaptureOutcome::Captured { .. })
            )
        ),
        "concurrent differing captures did not preserve one winner"
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_imports WHERE source_key=$1")
            .bind(&key)
            .fetch_one(db)
            .await
            .unwrap_or_else(|_| panic!("cannot inspect conflicting capture"));
    assert_eq!(count, 1);
}

async fn late_row_failure_rolls_back(url: &str, bootstrap: &mut PgConnection, prefix: &str) {
    execute(
        bootstrap,
        "CREATE SEQUENCE mailtron.identity_capture_test_seen;
        GRANT USAGE ON SEQUENCE mailtron.identity_capture_test_seen TO mailtron_migrator;
        CREATE FUNCTION mailtron.identity_capture_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF NEW.table_ordinal=3 AND NEW.ordinal=1 AND EXISTS
            (SELECT 1 FROM mailtron.identity_import_rows WHERE import_id=NEW.import_id) THEN
            PERFORM nextval('mailtron.identity_capture_test_seen');
            RAISE EXCEPTION 'synthetic late-row failure';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER identity_capture_test_fail BEFORE INSERT ON mailtron.identity_import_rows
        FOR EACH ROW EXECUTE FUNCTION mailtron.identity_capture_test_fail();",
    )
    .await;
    let e = expected();
    let s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let key = format!("{prefix}-late-row-failure");
    let result = capture_identity_snapshot(
        url,
        &key,
        &token,
        ImportLimits {
            batch_rows: 1,
            ..ImportLimits::default()
        },
    )
    .await;
    // Sequence changes survive transaction rollback. It proves the error was
    // reached after an earlier row existed, not merely rejected before writing.
    let reached: bool =
        sqlx::query_scalar("SELECT is_called FROM mailtron.identity_capture_test_seen")
            .fetch_one(&mut *bootstrap)
            .await
            .unwrap_or_else(|_| panic!("cannot inspect late failure witness"));
    execute(bootstrap,"DROP TRIGGER identity_capture_test_fail ON mailtron.identity_import_rows;
        DROP FUNCTION mailtron.identity_capture_test_fail(); DROP SEQUENCE mailtron.identity_capture_test_seen;").await;
    assert!(reached, "late-row rollback path was not reached");
    assert_error(result, ImportError::Database);
    assert_no_capture(bootstrap, &key).await;
    let orphans: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_import_rows r LEFT JOIN mailtron.identity_imports i ON i.id=r.import_id WHERE i.id IS NULL")
        .fetch_one(bootstrap).await.unwrap_or_else(|_| panic!("cannot inspect rollback rows"));
    assert_eq!(orphans, 0);
}

async fn storage_contract_is_required(url: &str, bootstrap: &mut PgConnection, prefix: &str) {
    let e = expected();
    let s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let key = format!("{prefix}-missing-ledger");
    execute(bootstrap,"CREATE TEMP TABLE identity_capture_test_ledger AS SELECT * FROM mailtron._sqlx_migrations WHERE version=2;
        DELETE FROM mailtron._sqlx_migrations WHERE version=2;").await;
    let result = capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await;
    execute(
        bootstrap,
        "INSERT INTO mailtron._sqlx_migrations SELECT * FROM identity_capture_test_ledger;
        DROP TABLE identity_capture_test_ledger;",
    )
    .await;
    assert_error(result, ImportError::StorageContractMismatch);
    assert_no_capture(bootstrap, &key).await;
    let key = format!("{prefix}-bad-ledger");
    execute(bootstrap,"UPDATE mailtron._sqlx_migrations SET checksum=set_byte(checksum,0,get_byte(checksum,0)#255) WHERE version=2").await;
    let result = capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await;
    execute(bootstrap,"UPDATE mailtron._sqlx_migrations SET checksum=set_byte(checksum,0,get_byte(checksum,0)#255) WHERE version=2").await;
    assert_error(result, ImportError::StorageContractMismatch);
    assert_no_capture(bootstrap, &key).await;
    let key = format!("{prefix}-missing-view");
    execute(
        bootstrap,
        "ALTER VIEW mailtron.identity_capture_schema RENAME TO identity_capture_test_hidden",
    )
    .await;
    let result = capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await;
    execute(
        bootstrap,
        "ALTER VIEW mailtron.identity_capture_test_hidden RENAME TO identity_capture_schema",
    )
    .await;
    assert_error(result, ImportError::StorageContractMismatch);
    assert_no_capture(bootstrap, &key).await;
    let runtime: i64 = sqlx::query_scalar("SELECT version FROM mailtron.runtime_schema")
        .fetch_one(bootstrap)
        .await
        .unwrap_or_else(|_| panic!("cannot inspect runtime contract"));
    assert_eq!(
        runtime, 1,
        "capture must not change runtime readiness version"
    );
}

async fn advisory_lock_timeout_leaves_no_run(
    url: &str,
    bootstrap: &mut PgConnection,
    prefix: &str,
) {
    let e = expected();
    let s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let key = format!("{prefix}-lock-timeout");
    let mut held = bootstrap
        .begin()
        .await
        .unwrap_or_else(|_| panic!("cannot hold fixture transaction"));
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(0x4D54524F4E494443i64)
        .execute(&mut *held)
        .await
        .unwrap_or_else(|_| panic!("cannot hold fixture lock"));
    let bounded = tokio::time::timeout(
        Duration::from_secs(3),
        capture_identity_snapshot(
            url,
            &key,
            &token,
            ImportLimits {
                transaction_timeout: Duration::from_millis(250),
                ..ImportLimits::default()
            },
        ),
    )
    .await;
    held.rollback()
        .await
        .unwrap_or_else(|_| panic!("cannot release fixture lock"));
    let result = bounded.unwrap_or_else(|_| panic!("capture exceeded operation timeout"));
    assert_error(result, ImportError::Timeout);
    assert_no_capture(bootstrap, &key).await;
}

async fn empty_database_and_empty_tables_are_preserved(
    url: &str,
    db: &mut PgConnection,
    prefix: &str,
) {
    for no_tables in [false, true] {
        let mut e = expected();
        let mut s = snapshot();
        for table in &mut s.tables {
            table.rows.clear();
        }
        if no_tables {
            e.schema.clear();
            e.tables.clear();
            s.schema.clear();
            s.tables.clear();
        }
        let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
        let prepared = prepare_capture(&token, CaptureLimits::default()).unwrap();
        let key = format!(
            "{prefix}-empty-{}",
            if no_tables { "database" } else { "tables" }
        );
        let id = match capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await {
            Ok(CaptureOutcome::Captured {
                import_id,
                tables,
                rows,
            }) => {
                assert_eq!(tables, if no_tables { 0 } else { 4 });
                assert_eq!(rows, 0);
                import_id
            }
            _ => panic!("empty source was not captured"),
        };
        let stored = sqlx::query(
            "SELECT descriptor,table_count,row_count FROM mailtron.identity_imports WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|_| panic!("cannot inspect empty capture"));
        let bytes: Vec<u8> = stored.get("descriptor");
        assert!(bytes.as_slice() == prepared.descriptor_bytes());
        assert_eq!(
            stored.get::<i64, _>("table_count"),
            if no_tables { 0 } else { 4 }
        );
        assert_eq!(stored.get::<i64, _>("row_count"), 0);
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mailtron.identity_import_rows WHERE import_id=$1",
        )
        .bind(id)
        .fetch_one(&mut *db)
        .await
        .unwrap_or_else(|_| panic!("cannot inspect empty capture rows"));
        assert_eq!(count, 0);
        assert_replay(
            capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await,
            id,
        );
    }
}

async fn uncertain_commit_is_resolved_by_identical_retry(
    url: &str,
    bootstrap: &mut PgConnection,
    prefix: &str,
) {
    execute(bootstrap,"CREATE SEQUENCE mailtron.identity_capture_test_commit_seen;
        GRANT USAGE ON SEQUENCE mailtron.identity_capture_test_commit_seen TO mailtron_migrator;
        CREATE FUNCTION mailtron.identity_capture_test_delay_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM nextval('mailtron.identity_capture_test_commit_seen');
          PERFORM pg_sleep(5);
          RETURN NEW;
        END $$;
        CREATE CONSTRAINT TRIGGER identity_capture_test_delay_commit
        AFTER INSERT ON mailtron.identity_imports DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION mailtron.identity_capture_test_delay_commit();").await;
    let e = expected();
    let s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let prepared = prepare_capture(&token, CaptureLimits::default()).unwrap();
    let key = format!("{prefix}-uncertain-commit");
    let result = capture_identity_snapshot(
        url,
        &key,
        &token,
        ImportLimits {
            transaction_timeout: Duration::from_secs(2),
            ..ImportLimits::default()
        },
    )
    .await;
    let reached: bool =
        sqlx::query_scalar("SELECT is_called FROM mailtron.identity_capture_test_commit_seen")
            .fetch_one(&mut *bootstrap)
            .await
            .unwrap_or_else(|_| panic!("cannot inspect commit witness"));
    // The timed-out backend may still be leaving COMMIT. DDL waits, with its own
    // bounds, until that transaction has released the relation before retrying.
    execute(
        bootstrap,
        "SET lock_timeout='8000'; SET statement_timeout='10000';
        DROP TRIGGER identity_capture_test_delay_commit ON mailtron.identity_imports;
        DROP FUNCTION mailtron.identity_capture_test_delay_commit();
        DROP SEQUENCE mailtron.identity_capture_test_commit_seen;
        SET lock_timeout='3000'; SET statement_timeout='5000';",
    )
    .await;
    assert!(reached, "timeout did not reach the deferred COMMIT trigger");
    assert_error(result, ImportError::CommitOutcomeUnknown);
    let retried = capture_identity_snapshot(url, &key, &token, ImportLimits::default())
        .await
        .unwrap_or_else(|_| panic!("identical retry did not resolve uncertain commit"));
    let id = match retried {
        CaptureOutcome::Captured {
            import_id,
            tables,
            rows,
        } => {
            assert_eq!((tables, rows), (4, 7));
            import_id
        }
        CaptureOutcome::AlreadyCaptured { import_id } => import_id,
    };
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_imports WHERE source_key=$1")
            .bind(&key)
            .fetch_one(&mut *bootstrap)
            .await
            .unwrap_or_else(|_| panic!("cannot inspect uncertain commit resolution"));
    assert_eq!(count, 1);
    verify_stored(bootstrap, id, &prepared).await;
    assert_replay(
        capture_identity_snapshot(url, &key, &token, ImportLimits::default()).await,
        id,
    );
    // This proves a real deadline during COMMIT and its idempotent resolution.
    // It does not simulate a dropped ACK after a known successful server commit.
}

fn run_capture_cli(
    url: &str,
    database: &std::path::Path,
    descriptor: &std::path::Path,
    key: &str,
) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_mailtron"))
        .arg("capture-identities")
        .arg(database)
        .arg(descriptor)
        .arg(key)
        .env_remove("DATABASE_URL")
        .env_remove("RUST_LOG")
        .env_remove("RUST_BACKTRACE")
        .env_remove("MAILTRON_TEST_MIGRATOR_URL")
        .env_remove("MAILTRON_TEST_APP_URL")
        .env_remove("MAILTRON_TEST_DOVECOT_URL")
        .env_remove("MAILTRON_TEST_BOOTSTRAP_URL")
        .env("MIGRATION_DATABASE_URL", url)
        .output()
        .unwrap_or_else(|_| panic!("cannot execute isolated capture CLI"))
}

async fn real_sqlite_cli_pipeline(url: &str, db: &mut PgConnection, prefix: &str) {
    // Independent literal contract, specified before SQLite exists. Preparing
    // it below only encodes this approved artifact; no expected metadata is
    // inferred or approved from the candidate database.
    let approved = ExpectedDescriptor {
        descriptor_version: 1,
        profile: "sqlite-cli-v1".into(),
        provenance: "independent literal CLI integration fixture".into(),
        snapshot_format_version: 1,
        user_version: 0,
        application_id: 0,
        schema: vec![SchemaDefinition {
            kind: "table".into(),
            name: "items".into(),
            table_name: "items".into(),
            sql: Some("CREATE TABLE items(value)".into()),
        }],
        tables: vec![TableDescriptor {
            name: "items".into(),
            without_rowid: false,
            strict: false,
            columns: vec![ColumnSnapshot {
                name: "value".into(),
                declared_type: "".into(),
                not_null: false,
                default_sql: None,
                primary_key_position: 0,
            }],
        }],
    };
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("isolated.sqlite");
    let descriptor_path = directory.path().join("approved-descriptor.bin");
    let sqlite = rusqlite::Connection::open(&path).unwrap();
    sqlite
        .execute_batch(
            "CREATE TABLE items(value);
        INSERT INTO items VALUES(NULL),(CAST(x'610062' AS TEXT)),(CAST(x'ff0061' AS TEXT)),
        (x'00ff01'),(-9223372036854775808),('CLI_PRIVATE_PAYLOAD');",
        )
        .unwrap();
    drop(sqlite);
    let original_file = std::fs::read(&path).unwrap();
    let source = mailtron_legacy::snapshot::read_snapshot(
        &path,
        mailtron_legacy::snapshot::SnapshotLimits::default(),
    )
    .unwrap();
    let token = validate_descriptor(&source, &approved, DescriptorLimits::default()).unwrap();
    let prepared = prepare_capture(&token, CaptureLimits::default()).unwrap();
    std::fs::write(&descriptor_path, prepared.descriptor_bytes()).unwrap();
    assert!(
        std::fs::read(&path).unwrap() == original_file,
        "reader changed SQLite source bytes"
    );
    let key = format!("{prefix}-real-sqlite-cli");
    let first = run_capture_cli(url, &path, &descriptor_path, &key);
    assert!(
        first.status.success(),
        "initial real SQLite CLI capture failed"
    );
    assert!(
        first.stderr.is_empty(),
        "successful CLI emitted unexpected diagnostics"
    );
    let id: i64 =
        sqlx::query_scalar("SELECT id FROM mailtron.identity_imports WHERE source_key=$1")
            .bind(&key)
            .fetch_one(&mut *db)
            .await
            .unwrap_or_else(|_| panic!("cannot locate CLI capture"));
    assert!(
        first.stdout == format!("identity capture stored: id={id} tables=1 rows=6\n").as_bytes(),
        "CLI output was not aggregate-only status"
    );
    let replay = run_capture_cli(url, &path, &descriptor_path, &key);
    assert!(replay.status.success(), "real SQLite CLI replay failed");
    assert!(
        replay.stderr.is_empty(),
        "CLI replay emitted unexpected diagnostics"
    );
    assert!(
        replay.stdout == format!("identity capture already stored: id={id}\n").as_bytes(),
        "CLI replay output was not aggregate-only status"
    );
    assert!(
        std::fs::read(&path).unwrap() == original_file,
        "CLI reader changed SQLite source bytes"
    );
    let run = sqlx::query("SELECT descriptor,fingerprint,table_count,row_count FROM mailtron.identity_imports WHERE id=$1")
        .bind(id).fetch_one(&mut *db).await.unwrap_or_else(|_| panic!("cannot inspect CLI capture"));
    let descriptor: Vec<u8> = run.get("descriptor");
    let fingerprint: Vec<u8> = run.get("fingerprint");
    assert!(descriptor.as_slice() == prepared.descriptor_bytes());
    assert!(fingerprint.as_slice() == prepared.fingerprint().as_slice());
    assert_eq!(
        (
            run.get::<i64, _>("table_count"),
            run.get::<i64, _>("row_count")
        ),
        (1, 6)
    );

    let sqlite = rusqlite::Connection::open(&path).unwrap();
    sqlite
        .execute(
            "UPDATE items SET value=?1 WHERE rowid=1",
            ["CLI_CHANGED_PRIVATE_PAYLOAD"],
        )
        .unwrap();
    drop(sqlite);
    let changed_file = std::fs::read(&path).unwrap();
    let conflict = run_capture_cli(url, &path, &descriptor_path, &key);
    assert!(
        !conflict.status.success(),
        "changed SQLite data did not produce a CLI conflict"
    );
    assert!(
        conflict.stdout.is_empty(),
        "conflicting CLI capture emitted success output"
    );
    let diagnostic = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        diagnostic.contains("ReplayConflict"),
        "CLI conflict did not report its static category"
    );
    for forbidden in [url, "CLI_PRIVATE_PAYLOAD", "CLI_CHANGED_PRIVATE_PAYLOAD"] {
        assert!(
            !diagnostic.contains(forbidden),
            "CLI diagnostic disclosed private input"
        );
    }
    assert!(
        std::fs::read(&path).unwrap() == changed_file,
        "conflicting CLI read changed source bytes"
    );
    assert!(std::fs::read(&descriptor_path).unwrap().as_slice() == prepared.descriptor_bytes());
    let rows = sqlx::query("SELECT table_ordinal,ordinal,rowid,payload FROM mailtron.identity_import_rows WHERE import_id=$1 ORDER BY table_ordinal,ordinal")
        .bind(id).fetch_all(&mut *db).await.unwrap_or_else(|_| panic!("cannot inspect CLI payload preservation"));
    let expected_values = [
        SqliteValue::Null,
        SqliteValue::Text(vec![97, 0, 98]),
        SqliteValue::Text(vec![255, 0, 97]),
        SqliteValue::Blob(vec![0, 255, 1]),
        SqliteValue::Integer(i64::MIN),
        SqliteValue::Text(b"CLI_PRIVATE_PAYLOAD".to_vec()),
    ];
    assert_eq!(rows.len(), 6);
    for (ordinal, stored) in rows.iter().enumerate() {
        assert_eq!(stored.get::<i64, _>("table_ordinal"), 0);
        assert_eq!(stored.get::<i64, _>("ordinal"), ordinal as i64);
        assert_eq!(
            stored.get::<Option<i64>, _>("rowid"),
            Some(ordinal as i64 + 1)
        );
        let bytes: Vec<u8> = stored.get("payload");
        assert!(bytes.as_slice() == prepared.tables()[0].rows()[ordinal].payload());
        let decoded = decode_row(&bytes, CaptureLimits::default()).unwrap();
        assert_eq!(decoded.rowid, Some(ordinal as i64 + 1));
        assert!(decoded.values.as_slice() == std::slice::from_ref(&expected_values[ordinal]));
    }
    let unchanged: i64 = sqlx::query_scalar("SELECT count(*) FROM mailtron.identity_imports WHERE source_key=$1 AND id=$2 AND descriptor=$3 AND fingerprint=$4")
        .bind(&key).bind(id).bind(prepared.descriptor_bytes()).bind(prepared.fingerprint().as_slice())
        .fetch_one(db).await.unwrap_or_else(|_| panic!("cannot verify CLI conflict immutability"));
    assert_eq!(unchanged, 1);
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL lab"]
async fn identity_capture_postgres_contract() {
    let url = required_env("MAILTRON_TEST_MIGRATOR_URL");
    let app_url = required_env("MAILTRON_TEST_APP_URL");
    let dovecot_url = required_env("MAILTRON_TEST_DOVECOT_URL");
    let bootstrap_url = required_env("MAILTRON_TEST_BOOTSTRAP_URL");
    mailtron::migration::run(&url)
        .await
        .unwrap_or_else(|_| panic!("capture lab migration failed"));
    let mut db = connect(&url).await;
    let mut bootstrap = connect(&bootstrap_url).await;
    assert_app_runtime_readiness(&app_url).await;
    let prefix = format!(
        "capture-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let e = expected();
    let mut s = snapshot();
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let prepared = prepare_capture(&token, CaptureLimits::default()).unwrap();
    let key = format!("{prefix}-preservation");
    let id = captured_id(
        capture_identity_snapshot(&url, &key, &token, ImportLimits::default())
            .await
            .unwrap_or_else(|_| panic!("initial capture failed")),
    );
    verify_stored(&mut db, id, &prepared).await;
    assert_replay(
        capture_identity_snapshot(&url, &key, &token, ImportLimits::default()).await,
        id,
    );
    s.schema.reverse();
    s.tables.reverse();
    for table in &mut s.tables {
        table.rows.reverse();
    }
    let token = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    assert_replay(
        capture_identity_snapshot(&url, &key, &token, ImportLimits::default()).await,
        id,
    );
    assert_app_runtime_readiness(&app_url).await;
    changed_data_and_descriptor_conflict(&url, &key).await;
    // Conflict must not overwrite the previously confirmed source.
    verify_stored(&mut db, id, &prepared).await;
    tampered_stored_material_is_not_replayed(&url, &mut bootstrap, &prefix).await;
    concurrent_captures_serialize(&url, &mut db, &prefix).await;
    late_row_failure_rolls_back(&url, &mut bootstrap, &prefix).await;
    storage_contract_is_required(&url, &mut bootstrap, &prefix).await;
    advisory_lock_timeout_leaves_no_run(&url, &mut bootstrap, &prefix).await;
    empty_database_and_empty_tables_are_preserved(&url, &mut db, &prefix).await;
    uncertain_commit_is_resolved_by_identical_retry(&url, &mut bootstrap, &prefix).await;
    real_sqlite_cli_pipeline(&url, &mut db, &prefix).await;

    // Neither application role is permitted to read or write raw capture data.
    for role_url in [&app_url, &dovecot_url] {
        let mut role = connect(role_url).await;
        for table in ["mailtron.identity_imports", "mailtron.identity_import_rows"] {
            for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                let allowed: bool =
                    sqlx::query_scalar("SELECT has_table_privilege(current_user,$1,$2)")
                        .bind(table)
                        .bind(privilege)
                        .fetch_one(&mut role)
                        .await
                        .unwrap_or_else(|_| panic!("cannot inspect raw capture privileges"));
                assert!(!allowed, "raw capture privilege was granted");
            }
        }
        for sql in [
            "SELECT descriptor FROM mailtron.identity_imports LIMIT 1",
            "SELECT payload FROM mailtron.identity_import_rows LIMIT 1",
            "DELETE FROM mailtron.identity_imports WHERE false",
            "DELETE FROM mailtron.identity_import_rows WHERE false",
        ] {
            assert!(
                sqlx::query(sql).execute(&mut role).await.is_err(),
                "raw capture privileges leaked"
            );
        }
    }
    sqlx::query("DELETE FROM mailtron.identity_import_rows r USING mailtron.identity_imports i WHERE r.import_id=i.id AND i.source_key LIKE $1")
        .bind(format!("{prefix}%")).execute(&mut bootstrap).await
        .unwrap_or_else(|_| panic!("capture row fixture cleanup failed"));
    sqlx::query("DELETE FROM mailtron.identity_imports WHERE source_key LIKE $1")
        .bind(format!("{prefix}%"))
        .execute(&mut bootstrap)
        .await
        .unwrap_or_else(|_| panic!("capture fixture cleanup failed"));
}
