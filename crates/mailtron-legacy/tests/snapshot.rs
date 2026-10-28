use mailtron_legacy::snapshot::{SnapshotError, SnapshotLimits, SqliteValue, read_snapshot};
use rusqlite::{Connection, params_from_iter};
use std::fs;
use tempfile::tempdir;

#[test]
fn preserves_storage_classes_bytes_rowids_and_roundtrips_values() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("typed.db");
    let source = Connection::open(&path).unwrap();
    source
        .execute_batch(
            "PRAGMA user_version=17; PRAGMA application_id=123;
        CREATE TABLE cells(a,b,c,d,e,f,g,h,i,j);
        INSERT INTO cells(rowid,a,b,c,d,e,f,g,h,i,j) VALUES
        (-23,NULL,-9223372036854775808,9223372036854775807,1.125,
         CAST(x'66ff006f' AS TEXT),x'66ff006f','',x'','0000-00-00 00:00:00',1e999);",
        )
        .unwrap();
    drop(source);
    let before = fs::read(&path).unwrap();
    let captured = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    assert_eq!(captured.format_version, 1);
    assert_eq!(captured.user_version, 17);
    assert_eq!(captured.application_id, 123);
    let table = captured.tables.iter().find(|t| t.name == "cells").unwrap();
    assert_eq!(table.rows[0].rowid, Some(-23));
    let expected = vec![
        SqliteValue::Null,
        SqliteValue::Integer(i64::MIN),
        SqliteValue::Integer(i64::MAX),
        SqliteValue::RealBits(1.125f64.to_bits()),
        SqliteValue::Text(vec![0x66, 0xff, 0, 0x6f]),
        SqliteValue::Blob(vec![0x66, 0xff, 0, 0x6f]),
        SqliteValue::Text(vec![]),
        SqliteValue::Blob(vec![]),
        SqliteValue::Text(b"0000-00-00 00:00:00".to_vec()),
        SqliteValue::RealBits(f64::INFINITY.to_bits()),
    ];
    assert!(table.rows[0].values == expected);
    let target_path = dir.path().join("restored.db");
    let target = Connection::open(&target_path).unwrap();
    target
        .execute_batch("CREATE TABLE cells(a,b,c,d,e,f,g,h,i,j)")
        .unwrap();
    target
        .execute(
            "INSERT INTO cells VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params_from_iter(table.rows[0].values.iter()),
        )
        .unwrap();
    drop(target);
    let restored = read_snapshot(&target_path, SnapshotLimits::default()).unwrap();
    assert!(restored.tables[0].rows[0].values == expected);
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn captures_schema_expressions_constraints_and_sequence_highwater() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("schema.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE parent(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT);
        INSERT INTO parent VALUES(900,'deleted'); DELETE FROM parent;
        INSERT INTO parent VALUES(2,'present');
        CREATE TABLE child(code TEXT COLLATE BINARY NOT NULL DEFAULT 'x', parent INTEGER,
          PRIMARY KEY(code), FOREIGN KEY(parent) REFERENCES parent(id)
          ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED) WITHOUT ROWID;
        CREATE INDEX expression_index ON child(lower(code)) WHERE parent IS NOT NULL;
        CREATE VIEW dangerous_view AS SELECT missing_function(label) FROM parent;
        CREATE TRIGGER dangerous_trigger AFTER INSERT ON parent BEGIN SELECT missing_function(new.label); END;
        CREATE TABLE strict_table(n INTEGER) STRICT;
        INSERT INTO child VALUES('X',2);").unwrap();
    drop(conn);
    let s = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let child = s.tables.iter().find(|t| t.name == "child").unwrap();
    assert!(child.without_rowid);
    assert_eq!(child.rows[0].rowid, None);
    assert!(child.columns[0].not_null);
    assert_eq!(child.columns[0].default_sql.as_deref(), Some("'x'"));
    assert_eq!(child.columns[0].primary_key_position, 1);
    assert_eq!(child.columns[1].declared_type, "INTEGER");
    assert!(
        s.tables
            .iter()
            .find(|t| t.name == "strict_table")
            .unwrap()
            .strict
    );
    let seq = s
        .tables
        .iter()
        .find(|t| t.name == "sqlite_sequence")
        .unwrap();
    assert!(
        seq.rows[0].values
            == vec![
                SqliteValue::Text(b"parent".to_vec()),
                SqliteValue::Integer(900)
            ]
    );
    let index = s
        .schema
        .iter()
        .find(|o| o.name == "expression_index")
        .unwrap();
    assert!(index.sql.as_ref().unwrap().contains("lower(code)"));
    assert!(
        index
            .sql
            .as_ref()
            .unwrap()
            .contains("WHERE parent IS NOT NULL")
    );
    assert!(
        s.schema
            .iter()
            .any(|o| o.kind == "trigger" && o.name == "dangerous_trigger")
    );
    assert!(
        s.schema
            .iter()
            .any(|o| o.kind == "view" && o.name == "dangerous_view")
    );
    assert!(!s.tables.iter().any(|t| t.name == "dangerous_view"));
}

#[test]
fn handles_quoted_identifiers_and_shadowed_rowid_alias() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("quoted.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE \"odd'\"\";DROP TABLE sentinel;--\"(\"RoWiD\" TEXT, \"x\"\"y\" BLOB);
        INSERT INTO \"odd'\"\";DROP TABLE sentinel;--\"(_rowid_,\"RoWiD\",\"x\"\"y\") VALUES(42,'value',x'ff');
        CREATE TABLE sentinel(n INTEGER);").unwrap();
    drop(conn);
    let s = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let odd = s.tables.iter().find(|t| t.name.starts_with("odd")).unwrap();
    assert_eq!(odd.rows[0].rowid, Some(42));
    assert!(odd.rows[0].values[0] == SqliteValue::Text(b"value".to_vec()));
    assert_eq!(odd.columns[1].name, "x\"y");
    assert!(s.tables.iter().any(|t| t.name == "sentinel"));
}

#[test]
fn reads_committed_wal_and_sequence_without_writing_database_or_wal() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wal.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, value BLOB);
        INSERT INTO users VALUES(31,x'00ff'); PRAGMA user_version=9;
        BEGIN IMMEDIATE; INSERT INTO users VALUES(900,x'11'); PRAGMA user_version=10;",
    )
    .unwrap();
    let before = fs::read(&path).unwrap();
    let wal_path = dir.path().join("wal.db-wal");
    let wal_before = fs::read(&wal_path).unwrap();
    let s = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    assert_eq!(s.user_version, 9);
    let users = s.tables.iter().find(|t| t.name == "users").unwrap();
    assert_eq!(users.rows.len(), 1);
    assert!(users.rows[0].values[0] == SqliteValue::Integer(31));
    let seq = s
        .tables
        .iter()
        .find(|t| t.name == "sqlite_sequence")
        .unwrap();
    assert!(seq.rows[0].values[1] == SqliteValue::Integer(31));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read(&wal_path).unwrap(), wal_before);
    conn.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn rejects_structures_that_cannot_be_read_without_execution_or_identity_loss() {
    for ddl in [
        "CREATE TABLE generated(a INTEGER,b INTEGER GENERATED ALWAYS AS (a+1) VIRTUAL)",
        "CREATE TABLE generated(a INTEGER,b INTEGER GENERATED ALWAYS AS (a+1) STORED)",
        "CREATE TABLE hidden(rowid TEXT, _ROWID_ TEXT, OID TEXT)",
        "CREATE VIRTUAL TABLE v USING fts5(content)",
    ] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("unsupported.db");
        Connection::open(&path).unwrap().execute_batch(ddl).unwrap();
        assert_eq!(
            read_snapshot(&path, SnapshotLimits::default()).err(),
            Some(SnapshotError::UnsupportedSchema)
        );
    }
}

#[test]
fn rejects_utf16_instead_of_claiming_original_utf8_bytes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("utf16.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA encoding='UTF-16le'; CREATE TABLE t(value TEXT); INSERT INTO t VALUES('Ä');",
        )
        .unwrap();
    assert_eq!(
        read_snapshot(&path, SnapshotLimits::default()).err(),
        Some(SnapshotError::UnsupportedEncoding)
    );
}

#[test]
fn enforces_global_row_byte_metadata_and_work_budgets() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bounded.db");
    Connection::open(&path).unwrap().execute_batch("CREATE TABLE first(a,b,c); CREATE TABLE second(a);
        INSERT INTO first VALUES(NULL,NULL,NULL),(NULL,NULL,NULL); INSERT INTO second VALUES(zeroblob(4096));").unwrap();
    assert!(
        read_snapshot(
            &path,
            SnapshotLimits {
                max_rows: 3,
                max_tables: 2,
                max_schema_objects: 2,
                max_columns_per_table: 3,
                ..Default::default()
            }
        )
        .is_ok()
    );
    for limits in [
        SnapshotLimits {
            max_rows: 2,
            ..Default::default()
        },
        SnapshotLimits {
            max_bytes: 200,
            ..Default::default()
        },
        SnapshotLimits {
            max_value_bytes: 256,
            ..Default::default()
        },
        SnapshotLimits {
            max_schema_objects: 1,
            ..Default::default()
        },
        SnapshotLimits {
            max_tables: 1,
            ..Default::default()
        },
        SnapshotLimits {
            max_columns_per_table: 2,
            ..Default::default()
        },
        SnapshotLimits {
            max_vm_steps: 1,
            ..Default::default()
        },
    ] {
        assert_eq!(
            read_snapshot(&path, limits).err(),
            Some(SnapshotError::LimitExceeded)
        );
    }
}

#[test]
fn errors_are_redacted_and_missing_files_are_not_created() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("PATH_SECRET.db");
    let error = read_snapshot(&missing, SnapshotLimits::default())
        .err()
        .unwrap();
    assert!(!format!("{error:?} {error}").contains("PATH_SECRET"));
    assert!(!missing.exists());
    fs::write(&missing, b"not a SQLite database ROW_SECRET").unwrap();
    let error = read_snapshot(&missing, SnapshotLimits::default())
        .err()
        .unwrap();
    assert!(!format!("{error:?} {error}").contains("ROW_SECRET"));
    assert_eq!(error, SnapshotError::NotDatabase);
}

#[test]
fn preserves_unusual_sequence_rows_but_does_not_export_statistics_samples() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("sequences.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT,value TEXT);
        INSERT INTO t VALUES(5,'STATISTICS_SECRET'); CREATE INDEX by_value ON t(value);
        INSERT INTO sqlite_sequence(name,seq) VALUES('t','legacy-text'),(NULL,NULL);
        ANALYZE;",
    )
    .unwrap();
    drop(conn);
    let s = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let seq = s
        .tables
        .iter()
        .find(|t| t.name == "sqlite_sequence")
        .unwrap();
    assert_eq!(seq.rows.len(), 3);
    assert!(
        seq.rows
            .iter()
            .any(|r| r.values == vec![SqliteValue::Null, SqliteValue::Null])
    );
    assert!(seq.rows.iter().any(|r| r.values
        == vec![
            SqliteValue::Text(b"t".to_vec()),
            SqliteValue::Text(b"legacy-text".to_vec())
        ]));
    assert!(s.schema.iter().any(|o| o.name == "sqlite_stat1"));
    assert!(!s.tables.iter().any(|t| t.name.starts_with("sqlite_stat")));
}

#[test]
fn counts_null_cells_toward_memory_budget() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("nulls.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TABLE t(a,b,c,d,e,f,g,h);
        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<2000)
        INSERT INTO t SELECT NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM n;",
    )
    .unwrap();
    drop(conn);
    assert_eq!(
        read_snapshot(
            &path,
            SnapshotLimits {
                max_bytes: 32_000,
                ..Default::default()
            }
        )
        .err(),
        Some(SnapshotError::LimitExceeded)
    );
}

#[test]
fn does_not_expose_diagnostics_from_corrupt_schema() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bad-schema.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE t(value TEXT); PRAGMA writable_schema=ON;
        UPDATE sqlite_schema SET sql='CREATE TABLE t(SECRET_SCHEMA invalid invalid !!!)' WHERE name='t';").unwrap();
    drop(conn);
    let err = read_snapshot(&path, SnapshotLimits::default())
        .err()
        .unwrap();
    assert!(!format!("{err:?} {err}").contains("SECRET_SCHEMA"));
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn storage_classes_win_over_declared_affinities() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("affinities.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE typed(a INTEGER,b BLOB,c REAL,d TEXT);
         INSERT INTO typed VALUES('not-an-integer','text-in-blob',17,x'ff00');",
        )
        .unwrap();
    let s = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    assert!(
        s.tables[0].rows[0].values
            == vec![
                SqliteValue::Text(b"not-an-integer".to_vec()),
                SqliteValue::Text(b"text-in-blob".to_vec()),
                SqliteValue::RealBits(17.0f64.to_bits()),
                SqliteValue::Blob(vec![0xff, 0]),
            ]
    );
}

#[test]
fn metadata_alone_consumes_snapshot_budget() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("metadata.db");
    let conn = Connection::open(&path).unwrap();
    let ddl = format!("CREATE TABLE empty(a TEXT DEFAULT '{}')", "x".repeat(4000));
    conn.execute_batch(&ddl).unwrap();
    drop(conn);
    assert!(read_snapshot(&path, SnapshotLimits::default()).is_ok());
    assert_eq!(
        read_snapshot(
            &path,
            SnapshotLimits {
                max_bytes: 6000,
                ..Default::default()
            }
        )
        .err(),
        Some(SnapshotError::LimitExceeded)
    );
}

#[test]
fn native_result_column_limit_includes_preserved_rowid() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wide.db");
    let conn = Connection::open(&path).unwrap();
    let native = conn
        .limit(rusqlite::limits::Limit::SQLITE_LIMIT_COLUMN)
        .unwrap() as usize;
    let fields = (0..native)
        .map(|n| format!("c{n}"))
        .collect::<Vec<_>>()
        .join(",");
    conn.execute_batch(&format!("CREATE TABLE wide({fields})"))
        .unwrap();
    drop(conn);
    assert_eq!(
        read_snapshot(
            &path,
            SnapshotLimits {
                max_columns_per_table: native,
                ..Default::default()
            }
        )
        .err(),
        Some(SnapshotError::LimitExceeded)
    );
}
