use mailtron_legacy::descriptor::{
    DescriptorError, DescriptorLimits, ExpectedDescriptor, TableDescriptor, validate_descriptor,
};
use mailtron_legacy::snapshot::{
    ColumnSnapshot, DatabaseSnapshot, RowSnapshot, SchemaDefinition, SnapshotLimits, SqliteValue,
    read_snapshot,
};
use rusqlite::Connection;
use std::error::Error;
use tempfile::tempdir;

const DOMAIN_SQL: &str = "CREATE TABLE domains(id INTEGER PRIMARY KEY)";
const IDENTITY_SQL: &str = "CREATE TABLE identities(id INTEGER PRIMARY KEY AUTOINCREMENT,quota VARCHAR(255) DEFAULT NULL,block BOOLEAN DEFAULT 0,address TEXT COLLATE BINARY CHECK(length(address)>0),domain INTEGER REFERENCES domains(id) ON DELETE SET NULL)";
const INDEX_SQL: &str =
    "CREATE UNIQUE INDEX identity_address ON identities(address) WHERE block IS NOT 1";
const TRIGGER_SQL: &str =
    "CREATE TRIGGER identity_touch AFTER UPDATE ON identities BEGIN SELECT 1; END";
const VIEW_SQL: &str = "CREATE VIEW active AS SELECT address FROM identities WHERE block=0";

fn column(name: &str, declared_type: &str, default_sql: Option<&str>, pk: i64) -> ColumnSnapshot {
    ColumnSnapshot {
        name: name.into(),
        declared_type: declared_type.into(),
        not_null: false,
        default_sql: default_sql.map(str::to_owned),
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

// Independently specified fixture contract. This function never receives or
// inspects the candidate and does not derive expected xinfo from SQLite.
fn reviewed() -> ExpectedDescriptor {
    ExpectedDescriptor {
        descriptor_version: 1,
        profile: "synthetic-identity-v1".into(),
        provenance: "reviewed fixture; not a production Legacy descriptor".into(),
        snapshot_format_version: 1,
        user_version: 17,
        application_id: 123,
        schema: vec![
            schema("table", "domains", "domains", Some(DOMAIN_SQL)),
            schema("table", "identities", "identities", Some(IDENTITY_SQL)),
            schema(
                "table",
                "sqlite_sequence",
                "sqlite_sequence",
                Some("CREATE TABLE sqlite_sequence(name,seq)"),
            ),
            schema("index", "identity_address", "identities", Some(INDEX_SQL)),
            schema("trigger", "identity_touch", "identities", Some(TRIGGER_SQL)),
            schema("view", "active", "active", Some(VIEW_SQL)),
        ],
        tables: vec![
            TableDescriptor {
                name: "domains".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column("id", "INTEGER", None, 1)],
            },
            TableDescriptor {
                name: "identities".into(),
                without_rowid: false,
                strict: false,
                columns: vec![
                    column("id", "INTEGER", None, 1),
                    column("quota", "VARCHAR(255)", Some("NULL"), 0),
                    column("block", "BOOLEAN", Some("0"), 0),
                    column("address", "TEXT", None, 0),
                    column("domain", "INTEGER", None, 0),
                ],
            },
            TableDescriptor {
                name: "sqlite_sequence".into(),
                without_rowid: false,
                strict: false,
                columns: vec![column("name", "", None, 0), column("seq", "", None, 0)],
            },
        ],
    }
}

fn candidate() -> DatabaseSnapshot {
    let dir = tempdir().unwrap();
    let path = dir.path().join("synthetic.db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA user_version=17; PRAGMA application_id=123;")
        .unwrap();
    for ddl in [DOMAIN_SQL, IDENTITY_SQL, INDEX_SQL, TRIGGER_SQL, VIEW_SQL] {
        db.execute_batch(ddl).unwrap();
    }
    db.execute_batch("INSERT INTO domains VALUES(1); INSERT INTO identities VALUES(1,'0000',NULL,'synthetic@example.invalid',1);").unwrap();
    drop(db);
    read_snapshot(path, SnapshotLimits::default()).unwrap()
}

fn outcome(
    s: &DatabaseSnapshot,
    e: &ExpectedDescriptor,
    limits: DescriptorLimits,
) -> Result<(), DescriptorError> {
    validate_descriptor(s, e, limits).map(|_| ())
}

#[test]
fn accepts_independently_reviewed_schema_and_returns_borrowed_token() {
    let e = reviewed();
    let s = candidate();
    let validated = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    assert!(std::ptr::eq(validated.snapshot(), &s));
    assert!(std::ptr::eq(validated.descriptor(), &e));
}

#[test]
fn schema_and_table_enumeration_is_irrelevant_but_column_order_is_not() {
    let mut e = reviewed();
    let mut s = candidate();
    e.schema.reverse();
    e.tables.reverse();
    s.schema.rotate_left(2);
    s.tables.reverse();
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
    s.tables
        .iter_mut()
        .find(|t| t.name == "identities")
        .unwrap()
        .columns
        .reverse();
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
}

#[test]
fn quota_type_guard_nullability_defaults_and_pk_are_exact() {
    let edits: &[fn(&mut ColumnSnapshot)] = &[
        |c| c.declared_type = "bigint".into(),
        |c| c.declared_type = "varchar(255)".into(),
        |c| c.not_null = true,
        |c| c.default_sql = None,
        |c| c.default_sql = Some("null".into()),
        |c| c.primary_key_position = 1,
        |c| c.name = "QUOTA".into(),
    ];
    let e = reviewed();
    for edit in edits {
        let mut s = candidate();
        edit(
            &mut s
                .tables
                .iter_mut()
                .find(|t| t.name == "identities")
                .unwrap()
                .columns[1],
        );
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::Mismatch)
        );
    }
    let mut s = candidate();
    s.tables
        .iter_mut()
        .find(|t| t.name == "identities")
        .unwrap()
        .columns[2]
        .not_null = true;
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
}

#[test]
fn raw_constraints_collation_index_trigger_and_view_sql_are_not_normalized() {
    let e = reviewed();
    for (name, before, after) in [
        (
            "identities",
            "CHECK(length(address)>0)",
            "CHECK(length(address)>=0)",
        ),
        ("identities", "COLLATE BINARY", "COLLATE NOCASE"),
        ("identities", "ON DELETE SET NULL", "ON DELETE CASCADE"),
        ("identity_address", "IS NOT 1", "=0"),
        ("identity_touch", "SELECT 1", "SELECT 2"),
        ("active", "block=0", "block IS NOT 1"),
        ("active", "SELECT address", "SELECT  address"),
    ] {
        let mut s = candidate();
        let ddl = s
            .schema
            .iter_mut()
            .find(|o| o.name == name)
            .unwrap()
            .sql
            .as_mut()
            .unwrap();
        *ddl = ddl.replace(before, after);
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::Mismatch)
        );
    }
}

#[test]
fn missing_partial_upgrade_index_and_extra_schema_object_fail() {
    let e = reviewed();
    let mut s = candidate();
    s.schema.retain(|o| o.name != "identity_address");
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
    let mut s = candidate();
    s.schema.push(schema(
        "view",
        "extra",
        "extra",
        Some("CREATE VIEW extra AS SELECT 1"),
    ));
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
    let mut s = candidate();
    s.tables.retain(|t| t.name != "domains");
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::InvalidSnapshot)
    );
}

#[test]
fn schema_table_coverage_is_required_except_the_four_excluded_statistics_tables() {
    let s = candidate();
    let mut e = reviewed();
    e.tables.retain(|t| t.name != "domains");
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::InvalidExpected)
    );
    let e = reviewed();
    let mut s = candidate();
    s.schema.retain(|o| o.name != "domains");
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::InvalidSnapshot)
    );
    let mut e = reviewed();
    let mut s = candidate();
    for name in [
        "sqlite_stat1",
        "sqlite_stat2",
        "sqlite_stat3",
        "sqlite_stat4",
    ] {
        e.schema.push(schema("table", name, name, None));
        s.schema.push(schema("table", name, name, None));
    }
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
    s.schema
        .push(schema("table", "sqlite_stat5", "sqlite_stat5", None));
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::InvalidSnapshot)
    );
}

#[test]
fn sequence_values_duplicate_sequence_names_and_changed_data_are_not_schema() {
    let e = reviewed();
    let mut s = candidate();
    let seq = s
        .tables
        .iter_mut()
        .find(|t| t.name == "sqlite_sequence")
        .unwrap();
    seq.rows[0].values[1] = SqliteValue::Integer(i64::MAX);
    seq.rows.push(RowSnapshot {
        rowid: Some(2),
        values: vec![SqliteValue::Null, SqliteValue::Text(b"malformed".to_vec())],
    });
    seq.rows.push(RowSnapshot {
        rowid: Some(3),
        values: vec![
            SqliteValue::Text(b"identities".to_vec()),
            SqliteValue::Integer(0),
        ],
    });
    let table = s
        .tables
        .iter_mut()
        .find(|t| t.name == "identities")
        .unwrap();
    table.rows[0].values = vec![
        SqliteValue::Integer(99),
        SqliteValue::Blob(vec![255, 0]),
        SqliteValue::Null,
        SqliteValue::Text(vec![0, 255]),
        SqliteValue::Integer(-1),
    ];
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
}

#[test]
fn statistics_schema_is_part_of_the_descriptor_without_statistics_rows() {
    let mut e = reviewed();
    let mut s = candidate();
    s.schema.push(schema(
        "table",
        "sqlite_stat1",
        "sqlite_stat1",
        Some("CREATE TABLE sqlite_stat1(tbl,idx,stat)"),
    ));
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
    e.schema.push(schema(
        "table",
        "sqlite_stat1",
        "sqlite_stat1",
        Some("CREATE TABLE sqlite_stat1(tbl,idx,stat)"),
    ));
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
}

#[test]
fn schema_object_fields_and_table_flags_are_exact() {
    let e = reviewed();
    for change in 0..5 {
        let mut s = candidate();
        match change {
            0 => {
                s.schema
                    .iter_mut()
                    .find(|o| o.name == "active")
                    .unwrap()
                    .table_name = "identities".into()
            }
            1 => {
                s.schema
                    .iter_mut()
                    .find(|o| o.name == "active")
                    .unwrap()
                    .kind = "trigger".into()
            }
            2 => {
                s.schema
                    .iter_mut()
                    .find(|o| o.name == "active")
                    .unwrap()
                    .sql = None
            }
            3 => s.tables[0].strict = !s.tables[0].strict,
            _ => {
                s.tables[0].without_rowid = true;
                for r in &mut s.tables[0].rows {
                    r.rowid = None;
                }
            }
        }
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::Mismatch)
        );
    }
}

#[test]
fn versions_and_required_independent_provenance_fail_closed() {
    let s = candidate();
    for change in 0..4 {
        let mut e = reviewed();
        match change {
            0 => e.descriptor_version = 2,
            1 => e.snapshot_format_version = 2,
            2 => e.profile.clear(),
            _ => e.provenance.clear(),
        }
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::InvalidExpected)
        );
    }
    let e = reviewed();
    let mut s = candidate();
    s.format_version = 2;
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::InvalidSnapshot)
    );
    let mut s = candidate();
    s.user_version += 1;
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
    let mut s = candidate();
    s.application_id += 1;
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::Mismatch)
    );
}

#[test]
fn duplicate_schema_keys_tables_and_columns_are_invalid_on_either_side() {
    for change in 0..3 {
        let mut e = reviewed();
        let s = candidate();
        match change {
            0 => e
                .schema
                .push(schema("table", "DOMAINS", "domains", Some(DOMAIN_SQL))),
            1 => e.tables.push(TableDescriptor {
                name: "DOMAINS".into(),
                without_rowid: false,
                strict: false,
                columns: vec![],
            }),
            _ => e.tables[0].columns.push(column("ID", "INTEGER", None, 0)),
        }
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::InvalidExpected)
        );
        let e = reviewed();
        let mut s = candidate();
        match change {
            0 => s
                .schema
                .push(schema("table", "DOMAINS", "domains", Some(DOMAIN_SQL))),
            1 => s.tables[1].name = s.tables[0].name.to_ascii_uppercase(),
            _ => {
                s.tables
                    .iter_mut()
                    .find(|t| t.name == "identities")
                    .unwrap()
                    .columns[1]
                    .name = "ID".into()
            }
        }
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::InvalidSnapshot)
        );
    }
}

#[test]
fn different_schema_kinds_may_share_a_name_without_being_deduplicated() {
    let mut e = reviewed();
    let expected = e.schema.iter_mut().find(|o| o.kind == "trigger").unwrap();
    expected.name = "domains".into();
    expected.sql =
        Some("CREATE TRIGGER domains AFTER UPDATE ON identities BEGIN SELECT 1; END".into());
    let mut s = candidate();
    let actual = s.schema.iter_mut().find(|o| o.kind == "trigger").unwrap();
    actual.name = "domains".into();
    actual.sql =
        Some("CREATE TRIGGER domains AFTER UPDATE ON identities BEGIN SELECT 1; END".into());
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
}

#[test]
fn index_budget_accounts_for_both_inputs_and_all_columns() {
    let e = reviewed();
    let s = candidate();
    // Two indices per input (six schema + three table refs), plus eight
    // column refs per input. The documented budget is cumulative, not peak.
    let exact = 2 * (6 + 3 + 8) * std::mem::size_of::<usize>();
    assert_eq!(
        outcome(
            &s,
            &e,
            DescriptorLimits {
                max_index_bytes: exact,
                ..DescriptorLimits::default()
            }
        ),
        Ok(())
    );
    assert_eq!(
        outcome(
            &s,
            &e,
            DescriptorLimits {
                max_index_bytes: exact - 1,
                ..DescriptorLimits::default()
            }
        ),
        Err(DescriptorError::LimitExceeded)
    );
}

#[test]
fn row_width_and_rowid_presence_are_checked_without_interpreting_payload() {
    let e = reviewed();
    for change in 0..2 {
        let mut s = candidate();
        let row = &mut s
            .tables
            .iter_mut()
            .find(|t| t.name == "identities")
            .unwrap()
            .rows[0];
        if change == 0 {
            row.values.pop();
        } else {
            row.rowid = None;
        }
        assert_eq!(
            outcome(&s, &e, DescriptorLimits::default()),
            Err(DescriptorError::InvalidSnapshot)
        );
    }
    let mut e = reviewed();
    let mut s = candidate();
    e.tables
        .iter_mut()
        .find(|t| t.name == "identities")
        .unwrap()
        .without_rowid = true;
    let table = s
        .tables
        .iter_mut()
        .find(|t| t.name == "identities")
        .unwrap();
    table.without_rowid = true;
    assert_eq!(
        outcome(&s, &e, DescriptorLimits::default()),
        Err(DescriptorError::InvalidSnapshot)
    );
    s.tables
        .iter_mut()
        .find(|t| t.name == "identities")
        .unwrap()
        .rows[0]
        .rowid = None;
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
}

#[test]
fn counts_and_temporary_index_budget_have_explicit_limits() {
    let e = reviewed();
    let s = candidate();
    let exact = DescriptorLimits {
        max_schema_objects: 6,
        max_tables: 3,
        max_columns_per_table: 5,
        max_total_columns: 8,
        max_rows: 3,
        ..DescriptorLimits::default()
    };
    assert_eq!(outcome(&s, &e, exact), Ok(()));
    for change in 0..6 {
        let mut limits = exact;
        match change {
            0 => limits.max_schema_objects -= 1,
            1 => limits.max_tables -= 1,
            2 => limits.max_columns_per_table -= 1,
            3 => limits.max_total_columns -= 1,
            4 => limits.max_rows -= 1,
            _ => limits.max_index_bytes = 0,
        }
        assert_eq!(outcome(&s, &e, limits), Err(DescriptorError::LimitExceeded));
    }
}

fn metadata_bytes(e: &ExpectedDescriptor, s: &DatabaseSnapshot) -> usize {
    let schemas = |objects: &[SchemaDefinition]| {
        objects
            .iter()
            .map(|o| {
                o.kind.len()
                    + o.name.len()
                    + o.table_name.len()
                    + o.sql.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
    };
    let columns = |cols: &[ColumnSnapshot]| {
        cols.iter()
            .map(|c| {
                c.name.len() + c.declared_type.len() + c.default_sql.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
    };
    e.profile.len()
        + e.provenance.len()
        + schemas(&e.schema)
        + schemas(&s.schema)
        + e.tables
            .iter()
            .map(|t| t.name.len() + columns(&t.columns))
            .sum::<usize>()
        + s.tables
            .iter()
            .map(|t| t.name.len() + columns(&t.columns))
            .sum::<usize>()
}

#[test]
fn metadata_bytes_are_counted_on_both_sides_before_sorting_or_comparison() {
    let e = reviewed();
    let s = candidate();
    let exact = metadata_bytes(&e, &s);
    assert_eq!(
        outcome(
            &s,
            &e,
            DescriptorLimits {
                max_metadata_bytes: exact,
                ..DescriptorLimits::default()
            }
        ),
        Ok(())
    );
    assert_eq!(
        outcome(
            &s,
            &e,
            DescriptorLimits {
                max_metadata_bytes: exact - 1,
                ..DescriptorLimits::default()
            }
        ),
        Err(DescriptorError::LimitExceeded)
    );
    assert_eq!(
        outcome(
            &s,
            &e,
            DescriptorLimits {
                max_field_bytes: 4,
                ..DescriptorLimits::default()
            }
        ),
        Err(DescriptorError::LimitExceeded)
    );
}

#[test]
fn suspicious_schema_is_only_compared_and_errors_never_expose_it() {
    let mut e = reviewed();
    let mut s = candidate();
    let secret = "PRIVATE-SCHEMA-SECRET";
    e.schema[0].sql = Some(format!("DROP TABLE secret; SELECT '{secret}'"));
    s.schema
        .iter_mut()
        .find(|o| o.name == "domains")
        .unwrap()
        .sql = Some(format!("DROP TABLE secret; SELECT '{secret}'"));
    assert_eq!(outcome(&s, &e, DescriptorLimits::default()), Ok(()));
    e.schema[0].sql = None;
    let err = outcome(&s, &e, DescriptorLimits::default()).unwrap_err();
    assert_eq!(err, DescriptorError::Mismatch);
    assert!(!format!("{err:?} {err}").contains(secret));
    assert!(err.source().is_none());
}
