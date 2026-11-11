//! Read-only SQLite schema inventory for legacy migration planning.
//!
//! Inspect isolated, locally prepared copies, not the live the legacy server filesystem.
//! [`inspect_sqlite`] returns no application rows or original CREATE statements.
//! Column defaults are schema expressions and may contain sensitive literals;
//! treat the inventory as private migration input. The separate [`snapshot`]
//! module captures bounded logical rows and raw schema text as sensitive data.
//!
//! A deferred read transaction sees committed WAL schema without checkpointing or
//! changing journal mode. SQLite can coordinate readers through its SHM file even
//! with a read-only database connection: this is not a zero-filesystem-effect API.
//! This API does not use `immutable=1`, because it would invalidate live WAL reads.
//!
//! Index expression and partial predicate SQL, CHECK constraints, generated-column
//! expressions, and trigger bodies require a later dedicated schema review. This
//! inventory deliberately does not claim to be a complete migration definition or
//! a full database integrity check.
//!
//! References: <https://docs.rs/rusqlite/0.37.0/rusqlite/struct.Connection.html>,
//! <https://www.sqlite.org/pragma.html>, <https://www.sqlite.org/wal.html>.

pub mod capture;
pub mod descriptor;
pub mod identity_projection;
pub mod snapshot;
pub mod webauthn_projection;

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::{fmt, fs::File, io::Read, path::Path, time::Duration};

#[derive(Debug, Serialize)]
pub struct DatabaseInventory {
    pub user_version: i64,
    pub schema_objects: Vec<SchemaObject>,
    pub tables: Vec<TableInventory>,
    pub internal_table_names: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SchemaObject {
    pub kind: String,
    pub name: String,
    pub table_name: String,
}

#[derive(Debug, Serialize)]
pub struct TableInventory {
    pub name: String,
    pub kind: String,
    pub without_rowid: bool,
    pub strict: bool,
    pub columns: Vec<ColumnInventory>,
    pub foreign_keys: Vec<ForeignKeyInventory>,
    pub indexes: Vec<IndexInventory>,
}

#[derive(Debug, Serialize)]
pub struct ColumnInventory {
    pub name: String,
    pub declared_type: String,
    pub not_null: bool,
    pub default_sql: Option<String>,
    pub primary_key_position: i64,
    pub hidden: i64,
}

#[derive(Debug, Serialize)]
pub struct ForeignKeyInventory {
    pub id: i64,
    pub sequence: i64,
    pub target_table: String,
    pub from_column: String,
    pub to_column: Option<String>,
    pub on_update: String,
    pub on_delete: String,
    pub match_clause: String,
}

#[derive(Debug, Serialize)]
pub struct IndexInventory {
    pub name: String,
    pub unique: bool,
    pub origin: String,
    pub partial: bool,
    pub columns: Vec<IndexColumnInventory>,
}

#[derive(Debug, Serialize)]
pub struct IndexColumnInventory {
    pub sequence: i64,
    pub column_id: i64,
    pub name: Option<String>,
    pub descending: bool,
    pub collation: String,
    pub key: bool,
}

/// Errors omit database paths, SQL, row contents, and the underlying SQLite
/// diagnostic text, which can contain attacker-controlled schema literals.
#[derive(Debug)]
pub enum InventoryError {
    Input(std::io::ErrorKind),
    NotDatabase,
    Database(rusqlite::ErrorCode),
    SchemaRead,
}

impl fmt::Display for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(kind) => write!(f, "cannot read SQLite inventory input ({kind:?})"),
            Self::NotDatabase => f.write_str("input is not a SQLite database"),
            Self::Database(code) => write!(f, "SQLite schema inventory failed ({code:?})"),
            Self::SchemaRead => f.write_str("cannot decode SQLite schema metadata"),
        }
    }
}

impl std::error::Error for InventoryError {}

impl From<rusqlite::Error> for InventoryError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(code) => Self::Database(code),
            None => Self::SchemaRead,
        }
    }
}

/// Inventories the main schema of an existing SQLite file without querying its
/// application records. Only fixed SQL and bound metadata identifiers are used.
/// Internal `sqlite_*` tables are listed by name, but their columns/rows (including
/// AUTOINCREMENT sequence values and statistics samples) are not inspected.
pub fn inspect_sqlite(path: impl AsRef<Path>) -> Result<DatabaseInventory, InventoryError> {
    let path = path
        .as_ref()
        .canonicalize()
        .map_err(|e| InventoryError::Input(e.kind()))?;
    let mut input = File::open(&path).map_err(|e| InventoryError::Input(e.kind()))?;
    let mut signature = [0; 16];
    input.read_exact(&mut signature).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            InventoryError::NotDatabase
        } else {
            InventoryError::Input(e.kind())
        }
    })?;
    if &signature != b"SQLite format 3\0" {
        return Err(InventoryError::NotDatabase);
    }
    drop(input);
    // Deliberately omit URI and CREATE flags. Filenames cannot supply SQLite
    // connection options and a missing path cannot become a new database.
    let mut connection = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(Duration::from_secs(2))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let snapshot = connection.transaction()?;
    let user_version = snapshot.query_row("PRAGMA main.user_version", [], |r| r.get(0))?;
    let schema_objects = snapshot.prepare(
        "SELECT type,name,tbl_name FROM main.sqlite_schema WHERE substr(name,1,7) <> 'sqlite_' ORDER BY type,name COLLATE BINARY",
    )?.query_map([], |r| Ok(SchemaObject {
        kind: r.get(0)?, name: r.get(1)?, table_name: r.get(2)?,
    }))?.collect::<Result<Vec<_>, _>>()?;
    let names = snapshot
        .prepare(
            "SELECT name FROM main.sqlite_schema WHERE type='table' ORDER BY name COLLATE BINARY",
        )?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut tables = Vec::new();
    let mut internal_table_names = Vec::new();
    for name in names {
        if name.starts_with("sqlite_") {
            internal_table_names.push(name);
            continue;
        }
        tables.push(inspect_table(&snapshot, name)?);
    }
    snapshot.commit()?;
    Ok(DatabaseInventory {
        user_version,
        schema_objects,
        tables,
        internal_table_names,
    })
}

fn inspect_table(connection: &Connection, name: String) -> rusqlite::Result<TableInventory> {
    let (kind, without_rowid, strict) = connection.query_row(
        "SELECT type,wr,strict FROM pragma_table_list WHERE schema='main' AND name=?1",
        [&name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let columns = connection.prepare(
        "SELECT name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?1,'main') ORDER BY cid",
    )?.query_map([&name], |r| Ok(ColumnInventory {
        name: r.get(0)?, declared_type: r.get(1)?, not_null: r.get(2)?,
        default_sql: r.get(3)?, primary_key_position: r.get(4)?, hidden: r.get(5)?,
    }))?.collect::<Result<Vec<_>, _>>()?;
    let foreign_keys = connection.prepare(
        "SELECT id,seq,\"table\",\"from\",\"to\",on_update,on_delete,\"match\" FROM pragma_foreign_key_list(?1,'main') ORDER BY id,seq",
    )?.query_map([&name], |r| Ok(ForeignKeyInventory {
        id: r.get(0)?, sequence: r.get(1)?, target_table: r.get(2)?,
        from_column: r.get(3)?, to_column: r.get(4)?, on_update: r.get(5)?,
        on_delete: r.get(6)?, match_clause: r.get(7)?,
    }))?.collect::<Result<Vec<_>, _>>()?;
    let mut indexes = connection.prepare(
        "SELECT name,\"unique\",origin,partial FROM pragma_index_list(?1,'main') ORDER BY name COLLATE BINARY",
    )?.query_map([&name], |r| Ok(IndexInventory {
        name: r.get(0)?, unique: r.get(1)?, origin: r.get(2)?, partial: r.get(3)?, columns: Vec::new(),
    }))?.collect::<Result<Vec<_>, _>>()?;
    for index in &mut indexes {
        index.columns = connection.prepare(
            "SELECT seqno,cid,name,\"desc\",coll,\"key\" FROM pragma_index_xinfo(?1,'main') ORDER BY seqno",
        )?.query_map([&index.name], |r| Ok(IndexColumnInventory {
            sequence: r.get(0)?, column_id: r.get(1)?, name: r.get(2)?,
            descending: r.get(3)?, collation: r.get(4)?, key: r.get(5)?,
        }))?.collect::<Result<Vec<_>, _>>()?;
    }
    Ok(TableInventory {
        name,
        kind,
        without_rowid,
        strict,
        columns,
        foreign_keys,
        indexes,
    })
}
