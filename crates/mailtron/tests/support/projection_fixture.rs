use mailtron_legacy::{
    descriptor::{ExpectedDescriptor, TableDescriptor},
    identity_projection::*,
    snapshot::{ColumnSnapshot, DatabaseSnapshot, SchemaDefinition, SnapshotLimits, read_snapshot},
};
use rusqlite::Connection;
const DOMAIN_SQL: &str = "CREATE TABLE domains(name TEXT,created_legacy TEXT,updated_legacy TEXT,domain_bin INTEGER,forward INTEGER,force_route INTEGER,disabled INTEGER,domain_bin_address TEXT,forward_domain TEXT,force_route_host TEXT,outbound_ip TEXT,outbound_ehlo TEXT,reference_id TEXT)";
const USER_SQL: &str = "CREATE TABLE users(address TEXT PRIMARY KEY,username TEXT,password TEXT,home TEXT,domain_name TEXT,uid INTEGER,gid INTEGER,name TEXT,reference_id TEXT,disabled INTEGER,domain_admin INTEGER,super_admin INTEGER,strict_from_disabled INTEGER,redirect_only INTEGER,discard INTEGER,internal_only INTEGER,copy_to_sent INTEGER,created_legacy TEXT,updated_legacy TEXT,redirect_to_legacy TEXT,quota_legacy TEXT) WITHOUT ROWID";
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
pub fn expected() -> ExpectedDescriptor {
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
            without_rowid: n == "users",
            strict: false,
            columns: fields
                .iter()
                .map(|(name, t)| ColumnSnapshot {
                    name: (*name).into(),
                    declared_type: (*t).into(),
                    not_null: n == "users" && *name == "address",
                    default_sql: None,
                    primary_key_position: if n == "users" && *name == "address" {
                        1
                    } else {
                        0
                    },
                })
                .collect(),
        })
        .collect(),
    }
}
pub fn write_candidate(path: &std::path::Path) {
    let db = Connection::open(path).unwrap();
    db.execute_batch(DOMAIN_SQL).unwrap();
    db.execute_batch(USER_SQL).unwrap();
    db.execute_batch("CREATE TABLE other(secret BLOB); INSERT INTO other VALUES(X'FF00');")
        .unwrap();
    db.execute_batch("INSERT INTO domains VALUES('ExAmPle.invalid','0000-00-00','',0,1,NULL,1,'bin@example.invalid','target.invalid','relay.invalid','192.0.2.1','ehlo.invalid','same'); UPDATE domains SET rowid=9; INSERT INTO domains(rowid,name,created_legacy,updated_legacy,domain_bin,forward,force_route,disabled,domain_bin_address,forward_domain,force_route_host,outbound_ip,outbound_ehlo,reference_id) VALUES(-7,'Other.invalid',NULL,'2026-01-02',1,0,1,NULL,'',NULL,'','',NULL,'same');").unwrap();
    // A fixed synthetic SHA512-CRYPT-shaped value; never a production hash.
    // Admission checks its syntax, not whether this fixture has a known password.
    let password = synthetic_hash();
    for statement in [
        "INSERT INTO users VALUES('a@example.invalid','Active',?1,'/data/domains/example.invalid/active','ExAmPle.invalid',8,NULL,'','same',0,1,0,NULL,1,0,1,NULL,'0000-00-00','','a,,a','00042')",
        "INSERT INTO users VALUES('z@example.invalid','Disabled',?1,'/data/domains/example.invalid/disabled','ExAmPle.invalid',1001,1001,NULL,'',1,0,1,1,0,1,0,1,NULL,'2026-01-02',NULL,'0')",
        "INSERT INTO users VALUES('m@example.invalid','Unknown',?1,'/data/domains/example.invalid/unknown','ExAmPle.invalid',1002,1002,'Unknown',NULL,NULL,NULL,NULL,0,NULL,NULL,NULL,0,'','',NULL,NULL)",
        "INSERT INTO users VALUES('o@missing.invalid','Orphan',?1,'/data/domains/missing.invalid/orphan','Missing.invalid',1003,999,'Orphan','same',0,0,0,0,0,0,0,0,NULL,NULL,'',NULL)",
        "INSERT INTO users VALUES('n@null.invalid','NoDomain',?1,'/data/domains/null.invalid/nullable',NULL,1004,NULL,NULL,NULL,0,NULL,0,NULL,1,NULL,0,NULL,NULL,NULL,NULL,NULL)",
    ] {
        db.execute(statement, [&password]).unwrap();
    }
    drop(db);
}
#[allow(dead_code)] // Some consumers extend the SQLite file before reading it.
pub fn candidate() -> DatabaseSnapshot {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.db");
    write_candidate(&path);
    let before = std::fs::read(&path).unwrap();
    let mut snapshot = read_snapshot(&path, SnapshotLimits::default()).unwrap();
    assert!(
        before == std::fs::read(&path).unwrap(),
        "reader changed synthetic source bytes"
    );
    // Ensure capture canonicalization cannot use snapshot indices as ordinals.
    snapshot.tables.reverse();
    snapshot.schema.reverse();
    for table in &mut snapshot.tables {
        table.rows.reverse();
    }
    snapshot
}
pub fn synthetic_hash() -> String {
    format!("$6$synthetic${}.", "a".repeat(85))
}
fn col(name: &'static str, ordinal: usize, null_allowed: bool) -> ColumnRef<'static> {
    ColumnRef {
        name,
        ordinal,
        null_allowed,
    }
}
pub fn mapping(e: &ExpectedDescriptor) -> IdentityMappingV1<'_> {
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
