use mailtron_legacy::{
    capture::{CaptureLimits, decode_descriptor, decode_row, prepare_capture},
    descriptor::{
        DescriptorError, DescriptorLimits, ExpectedDescriptor, TableDescriptor, validate_descriptor,
    },
    snapshot::{ColumnSnapshot, SchemaDefinition, SnapshotLimits, SqliteValue, read_snapshot},
};
use rusqlite::Connection;
use tempfile::tempdir;

const USERS_SQL: &str = "CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT COLLATE BINARY NOT NULL UNIQUE, quota VARCHAR(255) DEFAULT NULL, password BLOB)";
const CELLS_SQL: &str = "CREATE TABLE cells(k TEXT PRIMARY KEY, value) WITHOUT ROWID";

fn column(name: &str, ty: &str, not_null: bool, default: Option<&str>, pk: i64) -> ColumnSnapshot {
    ColumnSnapshot {
        name: name.into(),
        declared_type: ty.into(),
        not_null,
        default_sql: default.map(str::to_owned),
        primary_key_position: pk,
    }
}

fn schema(kind: &str, name: &str, table: &str, sql: Option<&str>) -> SchemaDefinition {
    SchemaDefinition {
        kind: kind.into(),
        name: name.into(),
        table_name: table.into(),
        sql: sql.map(str::to_owned),
    }
}

// This manifest is explicit synthetic test input, never inferred from the
// candidate, its SQL query results, or a production schema claim.
fn approved_fixture() -> ExpectedDescriptor {
    ExpectedDescriptor {
        descriptor_version: 1,
        profile: "synthetic-pipeline-v1".into(),
        provenance: "reviewed test fixture".into(),
        snapshot_format_version: 1,
        user_version: 17,
        application_id: 23,
        schema: vec![
            schema("table", "users", "users", Some(USERS_SQL)),
            schema("index", "sqlite_autoindex_users_1", "users", None),
            schema(
                "table",
                "sqlite_sequence",
                "sqlite_sequence",
                Some("CREATE TABLE sqlite_sequence(name,seq)"),
            ),
            schema("table", "cells", "cells", Some(CELLS_SQL)),
        ],
        tables: vec![
            TableDescriptor {
                name: "users".into(),
                without_rowid: false,
                strict: false,
                columns: vec![
                    column("id", "INTEGER", false, None, 1),
                    column("address", "TEXT", true, None, 0),
                    column("quota", "VARCHAR(255)", false, Some("NULL"), 0),
                    column("password", "BLOB", false, None, 0),
                ],
            },
            TableDescriptor {
                name: "sqlite_sequence".into(),
                without_rowid: false,
                strict: false,
                columns: vec![
                    column("name", "", false, None, 0),
                    column("seq", "", false, None, 0),
                ],
            },
            TableDescriptor {
                name: "cells".into(),
                without_rowid: true,
                strict: false,
                columns: vec![
                    column("k", "TEXT", true, None, 1),
                    column("value", "", false, None, 0),
                ],
            },
        ],
    }
}

#[test]
fn actual_sqlite_reader_gate_and_codec_preserve_rows_and_sequence_multiplicity() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("source.db");
    let source = Connection::open(&path).unwrap();
    source
        .execute_batch("PRAGMA user_version=17; PRAGMA application_id=23;")
        .unwrap();
    source.execute_batch(USERS_SQL).unwrap();
    source.execute_batch(CELLS_SQL).unwrap();
    source
        .execute_batch(
            "INSERT INTO users VALUES(900,'deleted@example.invalid',NULL,x'');
        DELETE FROM users;
        INSERT INTO users VALUES(-8,'negative@example.invalid','00012',x'ff0061');
        INSERT INTO users VALUES(2,'current@example.invalid',NULL,x'');
        INSERT INTO sqlite_sequence VALUES('users',NULL);
        INSERT INTO cells VALUES('invalid-text',CAST(x'ff0061' AS TEXT));
        INSERT INTO cells VALUES('empty-text','');
        INSERT INTO cells VALUES('empty-blob',x'');
        INSERT INTO cells VALUES('real',1.125);
        INSERT INTO cells VALUES('integer',-9223372036854775808);
        INSERT INTO cells VALUES('null',NULL);",
        )
        .unwrap();
    drop(source);

    let original_bytes = std::fs::read(&path).unwrap();
    let expected = approved_fixture();
    let snapshot = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let validated = validate_descriptor(&snapshot, &expected, DescriptorLimits::default()).unwrap();
    let captured = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let decoded_descriptor =
        decode_descriptor(captured.descriptor_bytes(), CaptureLimits::default()).unwrap();
    assert!(
        validate_descriptor(&snapshot, &decoded_descriptor, DescriptorLimits::default()).is_ok()
    );
    assert_eq!(captured.tables().len(), snapshot.tables.len());

    for table in &snapshot.tables {
        let restored = captured
            .tables()
            .iter()
            .find(|t| t.name() == table.name)
            .unwrap();
        assert_eq!(restored.rows().len(), table.rows.len());
        let rows = restored
            .rows()
            .iter()
            .map(|r| decode_row(r.payload(), CaptureLimits::default()).unwrap())
            .collect::<Vec<_>>();
        let mut unmatched = rows.iter().collect::<Vec<_>>();
        for original in &table.rows {
            let index = unmatched
                .iter()
                .position(|r| r.rowid == original.rowid && r.values == original.values)
                .expect("typed row missing");
            unmatched.remove(index);
        }
        assert!(unmatched.is_empty());
    }
    let sequences = snapshot
        .tables
        .iter()
        .find(|t| t.name == "sqlite_sequence")
        .unwrap();
    assert_eq!(sequences.rows.len(), 2);
    assert!(
        sequences
            .rows
            .iter()
            .any(|r| r.values[1] == SqliteValue::Integer(900))
    );
    assert!(
        sequences
            .rows
            .iter()
            .any(|r| r.values[1] == SqliteValue::Null)
    );
    assert_eq!(std::fs::read(&path).unwrap(), original_bytes);

    let writer = Connection::open(&path).unwrap();
    writer
        .execute("UPDATE users SET quota='00013' WHERE id=-8", [])
        .unwrap();
    drop(writer);
    let changed = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let changed_validated =
        validate_descriptor(&changed, &expected, DescriptorLimits::default()).unwrap();
    let changed_capture = prepare_capture(&changed_validated, CaptureLimits::default()).unwrap();
    assert_ne!(captured.fingerprint(), changed_capture.fingerprint());

    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch("ALTER TABLE users ADD COLUMN unexpected INTEGER DEFAULT 0")
        .unwrap();
    drop(writer);
    let drifted = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    assert!(matches!(
        validate_descriptor(&drifted, &expected, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    ));
}

#[test]
fn real_sqlite_empty_quoted_identifiers_survive_descriptor_roundtrip() {
    const SQL: &str = r#"CREATE TABLE ""("" TEXT)"#;
    let dir = tempdir().unwrap();
    let path = dir.path().join("empty-names.db");
    let source = Connection::open(&path).unwrap();
    source.execute_batch(SQL).unwrap();
    source
        .execute_batch(r#"INSERT INTO "" VALUES(CAST(x'ff0061' AS TEXT))"#)
        .unwrap();
    drop(source);
    let expected = ExpectedDescriptor {
        descriptor_version: 1,
        profile: "synthetic-empty-identifier".into(),
        provenance: "independent quoted-identifier fixture".into(),
        snapshot_format_version: 1,
        user_version: 0,
        application_id: 0,
        schema: vec![schema("table", "", "", Some(SQL))],
        tables: vec![TableDescriptor {
            name: "".into(),
            without_rowid: false,
            strict: false,
            columns: vec![column("", "TEXT", false, None, 0)],
        }],
    };
    let snapshot = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    let validated = validate_descriptor(&snapshot, &expected, DescriptorLimits::default()).unwrap();
    let captured = prepare_capture(&validated, CaptureLimits::default()).unwrap();
    let descriptor =
        decode_descriptor(captured.descriptor_bytes(), CaptureLimits::default()).unwrap();
    assert!(validate_descriptor(&snapshot, &descriptor, DescriptorLimits::default()).is_ok());
    assert_eq!(captured.tables()[0].name(), "");
    let row = decode_row(
        captured.tables()[0].rows()[0].payload(),
        CaptureLimits::default(),
    )
    .unwrap();
    assert!(row.values == snapshot.tables[0].rows[0].values);
}
