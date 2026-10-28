use mailtron_legacy::{
    descriptor::{DescriptorLimits, ExpectedDescriptor, TableDescriptor, validate_descriptor},
    identity_projection::*,
    snapshot::{
        ColumnSnapshot, DatabaseSnapshot, SchemaDefinition, SnapshotLimits, SqliteValue,
        read_snapshot,
    },
};
use rusqlite::Connection;
const DOMAIN_SQL: &str = "CREATE TABLE domains(name TEXT,created_legacy TEXT,updated_legacy TEXT,domain_bin INTEGER,forward INTEGER,force_route INTEGER,disabled INTEGER,domain_bin_address TEXT,forward_domain TEXT,force_route_host TEXT,outbound_ip TEXT,outbound_ehlo TEXT,reference_id TEXT)";
const USER_SQL: &str = "CREATE TABLE users(address TEXT,username TEXT,password TEXT,home TEXT,domain_name TEXT,uid INTEGER,gid INTEGER,name TEXT,reference_id TEXT,disabled INTEGER,domain_admin INTEGER,super_admin INTEGER,strict_from_disabled INTEGER,redirect_only INTEGER,discard INTEGER,internal_only INTEGER,copy_to_sent INTEGER,created_legacy TEXT,updated_legacy TEXT,redirect_to_legacy TEXT,quota_legacy TEXT)";
const DOMAIN_FIELDS: &[(&str, &str)] = &[
    ("name", "TEXT"),
    ("created_legacy", "TEXT"),
    ("updated_legacy", "TEXT"),
    ("domain_bin", "INTEGER"),
    ("forward", "INTEGER"),
    ("force_route", "INTEGER"),
    ("disabled", "INTEGER"),
    ("domain_bin_address", "TEXT"),
    ("forward_domain", "TEXT"),
    ("force_route_host", "TEXT"),
    ("outbound_ip", "TEXT"),
    ("outbound_ehlo", "TEXT"),
    ("reference_id", "TEXT"),
];
const USER_FIELDS: &[(&str, &str)] = &[
    ("address", "TEXT"),
    ("username", "TEXT"),
    ("password", "TEXT"),
    ("home", "TEXT"),
    ("domain_name", "TEXT"),
    ("uid", "INTEGER"),
    ("gid", "INTEGER"),
    ("name", "TEXT"),
    ("reference_id", "TEXT"),
    ("disabled", "INTEGER"),
    ("domain_admin", "INTEGER"),
    ("super_admin", "INTEGER"),
    ("strict_from_disabled", "INTEGER"),
    ("redirect_only", "INTEGER"),
    ("discard", "INTEGER"),
    ("internal_only", "INTEGER"),
    ("copy_to_sent", "INTEGER"),
    ("created_legacy", "TEXT"),
    ("updated_legacy", "TEXT"),
    ("redirect_to_legacy", "TEXT"),
    ("quota_legacy", "TEXT"),
];

// Independently authored synthetic contract: never derived from candidate.
fn expected() -> ExpectedDescriptor {
    ExpectedDescriptor {
        descriptor_version: 1,
        profile: "synthetic-identities-v1".into(),
        provenance: "independently reviewed test; no production DDL".into(),
        snapshot_format_version: 1,
        user_version: 0,
        application_id: 0,
        schema: [
            ("domains", DOMAIN_SQL),
            ("users", USER_SQL),
            ("other", "CREATE TABLE other(secret BLOB)"),
        ]
        .into_iter()
        .map(|(n, sql)| SchemaDefinition {
            kind: "table".into(),
            name: n.into(),
            table_name: n.into(),
            sql: Some(sql.into()),
        })
        .collect(),
        tables: [
            ("domains", DOMAIN_FIELDS),
            ("users", USER_FIELDS),
            ("other", &[("secret", "BLOB")][..]),
        ]
        .into_iter()
        .map(|(n, fields)| TableDescriptor {
            name: n.into(),
            without_rowid: false,
            strict: false,
            columns: fields
                .iter()
                .map(|(name, t)| ColumnSnapshot {
                    name: (*name).into(),
                    declared_type: (*t).into(),
                    not_null: false,
                    default_sql: None,
                    primary_key_position: 0,
                })
                .collect(),
        })
        .collect(),
    }
}
fn candidate() -> DatabaseSnapshot {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(DOMAIN_SQL).unwrap();
    db.execute_batch(USER_SQL).unwrap();
    db.execute_batch("CREATE TABLE other(secret BLOB); INSERT INTO other VALUES(X'FF00');")
        .unwrap();
    db.execute_batch("INSERT INTO domains(name,created_legacy,domain_bin,disabled,reference_id) VALUES('ExAmPle.invalid','0000-00-00',0,1,'same'); INSERT INTO users(address,username,password,home,domain_name,uid,gid,disabled,redirect_only,redirect_to_legacy,quota_legacy,reference_id) VALUES('Mismatch@ExAmPle.invalid','Unchanged',' HASH-secret ','/fixture/home','ExAmPle.invalid',8,NULL,0,1,'a,,a','0000','same');").unwrap();
    drop(db);
    read_snapshot(path, SnapshotLimits::default()).unwrap()
}
fn col(name: &'static str, ordinal: usize, null_allowed: bool) -> ColumnRef<'static> {
    ColumnRef {
        name,
        ordinal,
        null_allowed,
    }
}
fn mapping(e: &ExpectedDescriptor) -> IdentityMappingV1<'_> {
    IdentityMappingV1 {
        raw_only: &[RawOnlyTable {
            name: "other",
            reason: "synthetic unrelated payload",
        }],
        descriptor: e,
        domain_table: "domains",
        user_table: "users",
        domains: DomainColumns {
            name: col("name", 0, false),
            created_legacy: col("created_legacy", 1, true),
            updated_legacy: col("updated_legacy", 2, true),
            domain_bin: col("domain_bin", 3, true),
            forward: col("forward", 4, true),
            force_route: col("force_route", 5, true),
            disabled: col("disabled", 6, true),
            domain_bin_address: col("domain_bin_address", 7, true),
            forward_domain: col("forward_domain", 8, true),
            force_route_host: col("force_route_host", 9, true),
            outbound_ip: col("outbound_ip", 10, true),
            outbound_ehlo: col("outbound_ehlo", 11, true),
            reference_id: col("reference_id", 12, true),
        },
        users: UserColumns {
            address: col("address", 0, false),
            username: col("username", 1, false),
            password: col("password", 2, false),
            home: col("home", 3, false),
            domain_name: col("domain_name", 4, true),
            uid: col("uid", 5, false),
            gid: col("gid", 6, true),
            name: col("name", 7, true),
            reference_id: col("reference_id", 8, true),
            disabled: col("disabled", 9, true),
            domain_admin: col("domain_admin", 10, true),
            super_admin: col("super_admin", 11, true),
            strict_from_disabled: col("strict_from_disabled", 12, true),
            redirect_only: col("redirect_only", 13, true),
            discard: col("discard", 14, true),
            internal_only: col("internal_only", 15, true),
            copy_to_sent: col("copy_to_sent", 16, true),
            created_legacy: col("created_legacy", 17, true),
            updated_legacy: col("updated_legacy", 18, true),
            redirect_to_legacy: col("redirect_to_legacy", 19, true),
            quota_legacy: col("quota_legacy", 20, true),
        },
    }
}
fn result(
    s: &DatabaseSnapshot,
    e: &ExpectedDescriptor,
    m: &IdentityMappingV1<'_>,
    l: ProjectionLimits,
) -> Result<(), ProjectionError> {
    let v = validate_descriptor(s, e, DescriptorLimits::default()).unwrap();
    prepare_identity_projection(&v, m, l).map(|_| ())
}
fn set(s: &mut DatabaseSnapshot, table: &str, field: &str, value: SqliteValue) {
    let t = s.tables.iter_mut().find(|t| t.name == table).unwrap();
    let i = t.columns.iter().position(|c| c.name == field).unwrap();
    t.rows[0].values[i] = value;
}
#[test]
fn preserves_typed_values_and_borrows_source_without_normalization() {
    let s = candidate();
    let e = expected();
    let m = mapping(&e);
    let v = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let p = prepare_identity_projection(&v, &m, ProjectionLimits::default()).unwrap();
    assert_eq!(p.domains().len(), 1);
    assert_eq!(p.users().len(), 1);
    let d = &p.domains()[0];
    let u = &p.users()[0];
    assert_eq!(d.name, "ExAmPle.invalid");
    assert_eq!(d.created_legacy, Some("0000-00-00"));
    assert_eq!(d.disabled, Some(true));
    assert_eq!(u.address, "Mismatch@ExAmPle.invalid");
    assert_eq!(u.username, "Unchanged");
    assert_eq!(u.password, " HASH-secret ");
    assert_eq!(u.home, "/fixture/home");
    assert_eq!(u.gid, None);
    assert_eq!(u.uid, 8);
    assert_eq!(u.disabled, Some(false));
    assert_eq!(u.redirect_only, Some(true));
    assert_eq!(u.redirect_to_legacy, Some("a,,a"));
    assert_eq!(u.quota_legacy, Some("0000"));
    assert!(std::ptr::eq(p.validated(), &v));
    assert!(std::ptr::eq(p.mapping(), &m));
    let t = s.tables.iter().find(|t| t.name == "users").unwrap();
    if let SqliteValue::Text(bytes) = &t.rows[u.source_row_index].values[2] {
        assert_eq!(u.password.as_ptr(), bytes.as_ptr());
    } else {
        panic!("fixture");
    }
}
#[test]
fn descriptor_identity_and_complete_mapping_are_required() {
    let s = candidate();
    let e = expected();
    let other = expected();
    let m = mapping(&other);
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
    let mut m = mapping(&e);
    m.users.username.ordinal = 0;
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
    let mut m = mapping(&e);
    m.users.password.name = "wrong";
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
    let mut m = mapping(&e);
    m.user_table = "missing";
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
    let mut m = mapping(&e);
    m.users.address.null_allowed = true;
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
}
#[test]
fn strict_storage_types_and_utf8_no_nul() {
    for (field, value) in [
        ("password", SqliteValue::Blob(b"hash".to_vec())),
        ("password", SqliteValue::Text(vec![255])),
        ("password", SqliteValue::Text(b"a\0b".to_vec())),
        ("password", SqliteValue::Null),
        ("uid", SqliteValue::Text(b"8".to_vec())),
        ("uid", SqliteValue::RealBits(8f64.to_bits())),
        ("disabled", SqliteValue::Integer(2)),
        ("disabled", SqliteValue::Integer(-1)),
        ("disabled", SqliteValue::Text(b"0".to_vec())),
        ("quota_legacy", SqliteValue::Integer(0)),
    ] {
        let mut s = candidate();
        set(&mut s, "users", field, value);
        let e = expected();
        let m = mapping(&e);
        assert_eq!(
            result(&s, &e, &m, ProjectionLimits::default()),
            Err(ProjectionError::UnsupportedValue)
        );
    }
}
#[test]
fn null_permissions_and_integer_extremes() {
    let mut s = candidate();
    set(&mut s, "users", "uid", SqliteValue::Integer(i64::MIN));
    set(&mut s, "users", "gid", SqliteValue::Integer(i64::MAX));
    set(&mut s, "users", "domain_name", SqliteValue::Null);
    let e = expected();
    let m = mapping(&e);
    assert_eq!(result(&s, &e, &m, ProjectionLimits::default()), Ok(()));
    let mut m = mapping(&e);
    m.users.name.null_allowed = false;
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::UnsupportedValue)
    );
}
#[test]
fn duplicate_keys_fail_but_null_distinct_and_case_are_preserved() {
    for (table, field) in [("domains", "name"), ("users", "address")] {
        let mut s = candidate();
        let t = s.tables.iter_mut().find(|t| t.name == table).unwrap();
        let row = mailtron_legacy::snapshot::RowSnapshot {
            rowid: Some(99),
            values: t.rows[0].values.iter().map(copy_value).collect(),
        };
        t.rows.push(row);
        let e = expected();
        let m = mapping(&e);
        assert_eq!(
            result(&s, &e, &m, ProjectionLimits::default()),
            Err(ProjectionError::IdentityConflict),
            "{field}"
        );
    }
    let mut s = candidate();
    let t = s.tables.iter_mut().find(|t| t.name == "users").unwrap();
    let mut row = mailtron_legacy::snapshot::RowSnapshot {
        rowid: Some(99),
        values: t.rows[0].values.iter().map(copy_value).collect(),
    };
    row.values[0] = SqliteValue::Text(b"another".to_vec());
    t.rows.push(row);
    let e = expected();
    let m = mapping(&e);
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::IdentityConflict)
    );
    let t = s.tables.iter_mut().find(|t| t.name == "users").unwrap();
    t.rows[0].values[4] = SqliteValue::Null;
    t.rows[1].values[4] = SqliteValue::Null;
    assert_eq!(result(&s, &e, &m, ProjectionLimits::default()), Ok(()));
    let t = s.tables.iter_mut().find(|t| t.name == "users").unwrap();
    t.rows[0].values[4] = SqliteValue::Text(b"Case".to_vec());
    t.rows[1].values[4] = SqliteValue::Text(b"case".to_vec());
    assert_eq!(result(&s, &e, &m, ProjectionLimits::default()), Ok(()));
}
fn copy_value(v: &SqliteValue) -> SqliteValue {
    match v {
        SqliteValue::Null => SqliteValue::Null,
        SqliteValue::Integer(x) => SqliteValue::Integer(*x),
        SqliteValue::RealBits(x) => SqliteValue::RealBits(*x),
        SqliteValue::Text(x) => SqliteValue::Text(x.clone()),
        SqliteValue::Blob(x) => SqliteValue::Blob(x.clone()),
    }
}

#[test]
fn every_field_is_wired_exactly_even_with_reordered_columns() {
    let mut s = candidate();
    let mut e = expected();
    for (table, fields) in [("domains", DOMAIN_FIELDS), ("users", USER_FIELDS)] {
        for (i, (name, kind)) in fields.iter().enumerate() {
            let value = if *kind == "TEXT" {
                SqliteValue::Text(format!("{table}-{name}-sentinel").into_bytes())
            } else if *name == "uid" {
                SqliteValue::Integer(12345)
            } else if *name == "gid" {
                SqliteValue::Integer(23456)
            } else {
                SqliteValue::Integer((i % 2) as i64)
            };
            set(&mut s, table, name, value);
        }
    }
    // Hand-constructed permutation: both independently declared metadata and
    // source values move together. The mapping must use the supplied ordinals.
    for table in s.tables.iter_mut().filter(|t| t.name != "other") {
        table.columns.reverse();
        for row in &mut table.rows {
            row.values.reverse();
        }
    }
    for table in e.tables.iter_mut().filter(|t| t.name != "other") {
        table.columns.reverse();
    }
    let mut m = mapping(&e);
    m.domains.name.ordinal = 12;
    m.domains.created_legacy.ordinal = 11;
    m.domains.updated_legacy.ordinal = 10;
    m.domains.domain_bin.ordinal = 9;
    m.domains.forward.ordinal = 8;
    m.domains.force_route.ordinal = 7;
    m.domains.disabled.ordinal = 6;
    m.domains.domain_bin_address.ordinal = 5;
    m.domains.forward_domain.ordinal = 4;
    m.domains.force_route_host.ordinal = 3;
    m.domains.outbound_ip.ordinal = 2;
    m.domains.outbound_ehlo.ordinal = 1;
    m.domains.reference_id.ordinal = 0;
    m.users.address.ordinal = 20;
    m.users.username.ordinal = 19;
    m.users.password.ordinal = 18;
    m.users.home.ordinal = 17;
    m.users.domain_name.ordinal = 16;
    m.users.uid.ordinal = 15;
    m.users.gid.ordinal = 14;
    m.users.name.ordinal = 13;
    m.users.reference_id.ordinal = 12;
    m.users.disabled.ordinal = 11;
    m.users.domain_admin.ordinal = 10;
    m.users.super_admin.ordinal = 9;
    m.users.strict_from_disabled.ordinal = 8;
    m.users.redirect_only.ordinal = 7;
    m.users.discard.ordinal = 6;
    m.users.internal_only.ordinal = 5;
    m.users.copy_to_sent.ordinal = 4;
    m.users.created_legacy.ordinal = 3;
    m.users.updated_legacy.ordinal = 2;
    m.users.redirect_to_legacy.ordinal = 1;
    m.users.quota_legacy.ordinal = 0;
    let v = validate_descriptor(&s, &e, DescriptorLimits::default()).unwrap();
    let p = prepare_identity_projection(&v, &m, ProjectionLimits::default()).unwrap();
    let d = &p.domains()[0];
    let u = &p.users()[0];
    assert_eq!(d.name, "domains-name-sentinel");
    assert_eq!(d.created_legacy, Some("domains-created_legacy-sentinel"));
    assert_eq!(d.updated_legacy, Some("domains-updated_legacy-sentinel"));
    assert_eq!(d.domain_bin, Some(true));
    assert_eq!(d.forward, Some(false));
    assert_eq!(d.force_route, Some(true));
    assert_eq!(d.disabled, Some(false));
    assert_eq!(
        d.domain_bin_address,
        Some("domains-domain_bin_address-sentinel")
    );
    assert_eq!(d.forward_domain, Some("domains-forward_domain-sentinel"));
    assert_eq!(
        d.force_route_host,
        Some("domains-force_route_host-sentinel")
    );
    assert_eq!(d.outbound_ip, Some("domains-outbound_ip-sentinel"));
    assert_eq!(d.outbound_ehlo, Some("domains-outbound_ehlo-sentinel"));
    assert_eq!(d.reference_id, Some("domains-reference_id-sentinel"));
    assert_eq!(u.address, "users-address-sentinel");
    assert_eq!(u.username, "users-username-sentinel");
    assert_eq!(u.password, "users-password-sentinel");
    assert_eq!(u.home, "users-home-sentinel");
    assert_eq!(u.domain_name, Some("users-domain_name-sentinel"));
    assert_eq!(u.uid, 12345);
    assert_eq!(u.gid, Some(23456));
    assert_eq!(u.name, Some("users-name-sentinel"));
    assert_eq!(u.reference_id, Some("users-reference_id-sentinel"));
    assert_eq!(u.disabled, Some(true));
    assert_eq!(u.domain_admin, Some(false));
    assert_eq!(u.super_admin, Some(true));
    assert_eq!(u.strict_from_disabled, Some(false));
    assert_eq!(u.redirect_only, Some(true));
    assert_eq!(u.discard, Some(false));
    assert_eq!(u.internal_only, Some(true));
    assert_eq!(u.copy_to_sent, Some(false));
    assert_eq!(u.created_legacy, Some("users-created_legacy-sentinel"));
    assert_eq!(u.updated_legacy, Some("users-updated_legacy-sentinel"));
    assert_eq!(
        u.redirect_to_legacy,
        Some("users-redirect_to_legacy-sentinel")
    );
    assert_eq!(u.quota_legacy, Some("users-quota_legacy-sentinel"));
}
#[test]
fn not_null_cannot_be_weakened_and_extra_identity_columns_fail() {
    let mut s = candidate();
    let mut e = expected();
    s.tables
        .iter_mut()
        .find(|t| t.name == "users")
        .unwrap()
        .columns[7]
        .not_null = true;
    e.tables
        .iter_mut()
        .find(|t| t.name == "users")
        .unwrap()
        .columns[7]
        .not_null = true;
    let m = mapping(&e);
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
    let mut s = candidate();
    let mut e = expected();
    for columns in [
        &mut s
            .tables
            .iter_mut()
            .find(|t| t.name == "users")
            .unwrap()
            .columns,
        &mut e
            .tables
            .iter_mut()
            .find(|t| t.name == "users")
            .unwrap()
            .columns,
    ] {
        columns.push(ColumnSnapshot {
            name: "unmapped".into(),
            declared_type: "TEXT".into(),
            not_null: false,
            default_sql: None,
            primary_key_position: 0,
        });
    }
    s.tables
        .iter_mut()
        .find(|t| t.name == "users")
        .unwrap()
        .rows[0]
        .values
        .push(SqliteValue::Null);
    let m = mapping(&e);
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
}
#[test]
fn exact_budgets_and_empty_tables() {
    let mut s = candidate();
    let e = expected();
    let m = mapping(&e);
    let texts: Vec<_> = s
        .tables
        .iter()
        .filter(|t| t.name != "other")
        .flat_map(|t| &t.rows)
        .flat_map(|r| &r.values)
        .filter_map(|v| {
            if let SqliteValue::Text(b) = v {
                Some(b.len())
            } else {
                None
            }
        })
        .collect();
    let bytes = std::mem::size_of::<ProjectedDomain<'_>>()
        + std::mem::size_of::<ProjectedUser<'_>>()
        + 3 * std::mem::size_of::<usize>();
    let exact = ProjectionLimits {
        max_domains: 1,
        max_users: 1,
        max_field_bytes: *texts.iter().max().unwrap(),
        max_total_text_bytes: texts.iter().sum(),
        max_working_bytes: bytes,
        ..ProjectionLimits::default()
    };
    assert_eq!(result(&s, &e, &m, exact), Ok(()));
    for limits in [
        ProjectionLimits {
            max_field_bytes: exact.max_field_bytes - 1,
            ..exact
        },
        ProjectionLimits {
            max_total_text_bytes: exact.max_total_text_bytes - 1,
            ..exact
        },
        ProjectionLimits {
            max_working_bytes: exact.max_working_bytes - 1,
            ..exact
        },
    ] {
        assert_eq!(
            result(&s, &e, &m, limits),
            Err(ProjectionError::LimitExceeded)
        );
    }
    for table in &mut s.tables {
        table.rows.clear();
    }
    assert_eq!(
        result(
            &s,
            &e,
            &m,
            ProjectionLimits {
                max_domains: 0,
                max_users: 0,
                max_field_bytes: 0,
                max_total_text_bytes: 0,
                max_working_bytes: std::mem::size_of::<usize>(),
                ..ProjectionLimits::default()
            }
        ),
        Ok(())
    );
}

#[test]
fn limits_reject_before_unbounded_allocation_and_errors_are_redacted() {
    let s = candidate();
    let e = expected();
    let m = mapping(&e);
    for l in [
        ProjectionLimits {
            max_domains: 0,
            ..ProjectionLimits::default()
        },
        ProjectionLimits {
            max_users: 0,
            ..ProjectionLimits::default()
        },
        ProjectionLimits {
            max_field_bytes: 0,
            ..ProjectionLimits::default()
        },
        ProjectionLimits {
            max_total_text_bytes: 0,
            ..ProjectionLimits::default()
        },
        ProjectionLimits {
            max_working_bytes: 0,
            ..ProjectionLimits::default()
        },
    ] {
        assert_eq!(result(&s, &e, &m, l), Err(ProjectionError::LimitExceeded));
    }
    for e in [
        ProjectionError::MappingMismatch,
        ProjectionError::UnsupportedValue,
        ProjectionError::IdentityConflict,
        ProjectionError::LimitExceeded,
    ] {
        assert!(!format!("{e:?} {e}").contains("HASH-secret"));
    }
}

#[test]
fn raw_only_requires_complete_unique_reviewed_dispositions() {
    let s = candidate();
    let e = expected();
    for raw in [
        vec![],
        vec![RawOnlyTable {
            name: "missing",
            reason: "unrelated",
        }],
        vec![RawOnlyTable {
            name: "domains",
            reason: "unrelated",
        }],
        vec![RawOnlyTable {
            name: "users",
            reason: "unrelated",
        }],
        vec![RawOnlyTable {
            name: "other",
            reason: "",
        }],
        vec![RawOnlyTable {
            name: "other",
            reason: "   ",
        }],
        vec![
            RawOnlyTable {
                name: "other",
                reason: "first",
            },
            RawOnlyTable {
                name: "other",
                reason: "duplicate",
            },
        ],
    ] {
        let mut m = mapping(&e);
        m.raw_only = &raw;
        assert_eq!(
            result(&s, &e, &m, ProjectionLimits::default()),
            Err(ProjectionError::MappingMismatch)
        );
    }
    let mut s = candidate();
    let mut e = expected();
    // System tables do not receive an implicit exemption.
    for schema in [&mut s.schema, &mut e.schema] {
        let object = schema.iter_mut().find(|o| o.name == "other").unwrap();
        object.name = "sqlite_sequence".into();
        object.table_name = "sqlite_sequence".into();
    }
    s.tables
        .iter_mut()
        .find(|t| t.name == "other")
        .unwrap()
        .name = "sqlite_sequence".into();
    e.tables
        .iter_mut()
        .find(|t| t.name == "other")
        .unwrap()
        .name = "sqlite_sequence".into();
    let mut m = mapping(&e);
    m.raw_only = &[];
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
    m.raw_only = &[RawOnlyTable {
        name: "sqlite_sequence",
        reason: "raw sequence preserved",
    }];
    assert_eq!(result(&s, &e, &m, ProjectionLimits::default()), Ok(()));
}

#[test]
fn raw_only_counts_and_mapping_metadata_are_bounded() {
    let s = candidate();
    let e = expected();
    let m = mapping(&e);
    let metadata = "domains".len()
        + "users".len()
        + DOMAIN_FIELDS
            .iter()
            .chain(USER_FIELDS)
            .map(|(name, _)| name.len())
            .sum::<usize>()
        + "other".len()
        + "synthetic unrelated payload".len();
    let exact = ProjectionLimits {
        max_raw_tables: 1,
        max_mapping_metadata_bytes: metadata,
        ..ProjectionLimits::default()
    };
    assert_eq!(result(&s, &e, &m, exact), Ok(()));
    for limits in [
        ProjectionLimits {
            max_raw_tables: 0,
            ..exact
        },
        ProjectionLimits {
            max_mapping_metadata_bytes: metadata - 1,
            ..exact
        },
    ] {
        assert_eq!(
            result(&s, &e, &m, limits),
            Err(ProjectionError::LimitExceeded)
        );
    }
}

#[test]
fn raw_only_order_is_irrelevant_but_same_count_duplicates_fail() {
    let mut s = candidate();
    let mut e = expected();
    let column = || ColumnSnapshot {
        name: "data".into(),
        declared_type: "BLOB".into(),
        not_null: false,
        default_sql: None,
        primary_key_position: 0,
    };
    s.tables.push(mailtron_legacy::snapshot::TableSnapshot {
        name: "extra".into(),
        without_rowid: false,
        strict: false,
        columns: vec![column()],
        rows: vec![],
    });
    e.tables.push(TableDescriptor {
        name: "extra".into(),
        without_rowid: false,
        strict: false,
        columns: vec![column()],
    });
    for schema in [&mut s.schema, &mut e.schema] {
        schema.push(SchemaDefinition {
            kind: "table".into(),
            name: "extra".into(),
            table_name: "extra".into(),
            sql: Some("CREATE TABLE extra(data BLOB)".into()),
        });
    }
    for raw in [
        [
            RawOnlyTable {
                name: "other",
                reason: "first",
            },
            RawOnlyTable {
                name: "extra",
                reason: "second",
            },
        ],
        [
            RawOnlyTable {
                name: "extra",
                reason: "second",
            },
            RawOnlyTable {
                name: "other",
                reason: "first",
            },
        ],
    ] {
        let mut m = mapping(&e);
        m.raw_only = &raw;
        assert_eq!(result(&s, &e, &m, ProjectionLimits::default()), Ok(()));
    }
    let raw = [
        RawOnlyTable {
            name: "other",
            reason: "first",
        },
        RawOnlyTable {
            name: "other",
            reason: "duplicate",
        },
    ];
    let mut m = mapping(&e);
    m.raw_only = &raw;
    assert_eq!(
        result(&s, &e, &m, ProjectionLimits::default()),
        Err(ProjectionError::MappingMismatch)
    );
}
