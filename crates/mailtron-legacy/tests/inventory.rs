use mailtron_legacy::inspect_sqlite;
use rusqlite::Connection;
use std::fs;
use tempfile::tempdir;

#[test]
fn inventories_schema_and_collation_without_record_values_or_writes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("users.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "PRAGMA user_version=42;
         CREATE TABLE domains (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE);
         CREATE TABLE users (
           domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
           name TEXT NOT NULL DEFAULT '',
           secret TEXT,
           active INTEGER NOT NULL DEFAULT 1,
           PRIMARY KEY(domain_id,name));
         CREATE UNIQUE INDEX user_names ON users(name COLLATE BINARY DESC,domain_id);
         INSERT INTO domains(name) VALUES ('synthetic.invalid');
         INSERT INTO users VALUES (1,'fixture-user','ROW_SECRET_MUST_NOT_LEAK',1);",
    )
    .unwrap();
    drop(conn);
    let before = fs::read(&path).unwrap();
    let inventory = inspect_sqlite(&path).unwrap();
    assert_eq!(inventory.user_version, 42);
    assert_eq!(inventory.tables.len(), 2);
    assert_eq!(inventory.internal_table_names, ["sqlite_sequence"]);
    let users = inventory.tables.iter().find(|t| t.name == "users").unwrap();
    let name = users.columns.iter().find(|c| c.name == "name").unwrap();
    assert_eq!(name.declared_type, "TEXT");
    assert!(name.not_null);
    assert_eq!(name.default_sql.as_deref(), Some("''"));
    assert_eq!(name.primary_key_position, 2);
    assert_eq!(users.foreign_keys[0].target_table, "domains");
    assert_eq!(users.foreign_keys[0].to_column.as_deref(), Some("id"));
    assert_eq!(users.foreign_keys[0].on_delete, "CASCADE");
    let index = users
        .indexes
        .iter()
        .find(|i| i.name == "user_names")
        .unwrap();
    assert!(index.unique);
    let keys: Vec<_> = index.columns.iter().filter(|c| c.key).collect();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].name.as_deref(), Some("name"));
    assert_eq!(keys[0].collation, "BINARY");
    assert!(keys[0].descending);
    assert_eq!(keys[1].name.as_deref(), Some("domain_id"));
    let json = serde_json::to_string(&inventory).unwrap();
    assert!(!json.contains("ROW_SECRET_MUST_NOT_LEAK"));
    assert!(!json.contains("fixture-user"));
    assert!(!json.contains("synthetic.invalid"));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn reads_committed_wal_schema_without_checkpointing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("wal.db");
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
         CREATE TABLE wal_only (id INTEGER PRIMARY KEY, payload TEXT);
         INSERT INTO wal_only VALUES (1,'WAL_SECRET'); PRAGMA user_version=7;",
        )
        .unwrap();
    let main_before = fs::read(&path).unwrap();
    let wal_path = dir.path().join("wal.db-wal");
    let wal_before = fs::read(&wal_path).unwrap();
    let inventory = inspect_sqlite(&path).unwrap();
    assert_eq!(inventory.user_version, 7);
    assert_eq!(inventory.tables[0].name, "wal_only");
    assert!(
        !serde_json::to_string(&inventory)
            .unwrap()
            .contains("WAL_SECRET")
    );
    assert_eq!(fs::read(&path).unwrap(), main_before);
    assert_eq!(fs::read(&wal_path).unwrap(), wal_before);
    assert_eq!(
        writer
            .query_row("SELECT count(*) FROM wal_only", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn handles_quoted_identifiers_as_bound_data() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("quoted.db");
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch(
        "CREATE TABLE \"odd'\"\"; DROP TABLE sentinel;--\" (\"quoted'\"\"column\" TEXT);
         CREATE TABLE sentinel (id INTEGER);
         CREATE INDEX \"idx'\"\";--\" ON \"odd'\"\"; DROP TABLE sentinel;--\" (\"quoted'\"\"column\");",
    ).unwrap();
    let inventory = inspect_sqlite(&path).unwrap();
    let table = inventory
        .tables
        .iter()
        .find(|t| t.name.starts_with("odd"))
        .unwrap();
    assert_eq!(table.columns[0].name, "quoted'\"column");
    assert_eq!(table.indexes[0].name, "idx'\";--");
    assert!(inventory.tables.iter().any(|t| t.name == "sentinel"));
}

#[test]
fn rejects_missing_and_invalid_files_without_creating_or_changing_them() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    assert!(inspect_sqlite(&missing).is_err());
    assert!(!missing.exists());
    let invalid = dir.path().join("invalid.db");
    fs::write(&invalid, b"PRIVATE_NOT_A_DATABASE").unwrap();
    let error = inspect_sqlite(&invalid).unwrap_err();
    assert!(!format!("{error:?}").contains("PRIVATE_NOT_A_DATABASE"));
    assert_eq!(fs::read(&invalid).unwrap(), b"PRIVATE_NOT_A_DATABASE");
}

#[test]
fn includes_generated_columns_and_expression_index_metadata() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("generated.db");
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch(
        "CREATE TABLE documents (body TEXT, len INTEGER GENERATED ALWAYS AS (length(body)) STORED);
         CREATE INDEX by_lower ON documents(lower(body)) WHERE body IS NOT NULL;",
    ).unwrap();
    let inventory = inspect_sqlite(&path).unwrap();
    let table = &inventory.tables[0];
    assert_eq!(table.columns[1].hidden, 3);
    assert!(table.indexes[0].partial);
    assert_eq!(table.indexes[0].columns[0].column_id, -2);
    assert_eq!(table.indexes[0].columns[0].name, None);
}

#[test]
fn reports_views_triggers_and_table_storage_flags_without_sql_bodies() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("schema.db");
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "CREATE TABLE flags (id TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID, STRICT;
         CREATE VIEW flag_names AS SELECT id FROM flags;
         CREATE TRIGGER insert_flag AFTER INSERT ON flags BEGIN
           UPDATE flags SET value='TRIGGER_LITERAL_NOT_EXPORTED' WHERE id=new.id;
         END;",
        )
        .unwrap();
    let inventory = inspect_sqlite(&path).unwrap();
    assert!(inventory.tables[0].without_rowid);
    assert!(inventory.tables[0].strict);
    assert!(
        inventory
            .schema_objects
            .iter()
            .any(|o| o.kind == "view" && o.name == "flag_names")
    );
    assert!(
        inventory
            .schema_objects
            .iter()
            .any(|o| o.kind == "trigger" && o.table_name == "flags")
    );
    assert!(
        !serde_json::to_string(&inventory)
            .unwrap()
            .contains("TRIGGER_LITERAL_NOT_EXPORTED")
    );
}

#[test]
fn rejects_empty_and_corrupt_schema_files_with_redacted_errors() {
    let dir = tempdir().unwrap();
    let empty = dir.path().join("empty.db");
    fs::write(&empty, []).unwrap();
    assert!(inspect_sqlite(&empty).is_err());
    let corrupt = dir.path().join("corrupt.db");
    let mut bytes = vec![0; 4096];
    bytes[..16].copy_from_slice(b"SQLite format 3\0");
    fs::write(&corrupt, &bytes).unwrap();
    let error = inspect_sqlite(&corrupt).unwrap_err();
    assert!(!error.to_string().contains("corrupt.db"));
    assert!(fs::read(&empty).unwrap().is_empty());
    assert_eq!(fs::read(&corrupt).unwrap(), bytes);
}
