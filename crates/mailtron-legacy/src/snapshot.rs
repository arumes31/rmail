//! Bounded logical SQLite snapshots for isolated migration fixtures.
//!
//! Snapshot types intentionally omit Debug and serialization: schema SQL and cell
//! bytes may contain credentials or personal data. Values describe SQLite's
//! logical storage classes, not a byte-for-byte copy of database pages.
//!
//! Only UTF-8 databases and ordinary tables without generated columns are read.
//! Views and triggers are retained as schema text, never selected or executed.
//! Planner-statistics table definitions are retained, but their sample rows are
//! excluded. This is not a complete database backup or an integrity checker.
//! Callers must supply isolated, stable filesystem paths. Read-only SQLite may
//! coordinate through SHM; filesystem races and blocking kernel I/O are not
//! contained by this API. The byte budget bounds copied data and requested
//! collection storage, not SQLite/allocator overhead or process RSS. The VM
//! budget is cumulative work, not a hard wall-clock deadline.
//! SQLite's compiled result-column limit also applies: a rowid table needs one
//! additional result column to preserve its row identity. Raising caller limits
//! cannot lift that native bound; such a snapshot fails with LimitExceeded.

use rusqlite::limits::Limit;
use rusqlite::types::{ToSql, ToSqlOutput, ValueRef};
use rusqlite::{Connection, ErrorCode, OpenFlags, Row};
use std::{fmt, fs::File, io::Read, mem::size_of, path::Path, time::Duration};

#[derive(Clone, Copy)]
pub struct SnapshotLimits {
    pub max_schema_objects: usize,
    pub max_tables: usize,
    pub max_columns_per_table: usize,
    pub max_rows: usize,
    pub max_bytes: usize,
    pub max_value_bytes: usize,
    pub max_vm_steps: u64,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_schema_objects: 10_000,
            max_tables: 1_024,
            max_columns_per_table: 2_048,
            max_rows: 1_000_000,
            max_bytes: 256 * 1024 * 1024,
            max_value_bytes: 16 * 1024 * 1024,
            max_vm_steps: 50_000_000,
        }
    }
}

/// Private migration material must not acquire an accidental debug dump.
///
/// ```compile_fail
/// use mailtron_legacy::snapshot::DatabaseSnapshot;
/// fn dump(value: &DatabaseSnapshot) { println!("{value:?}"); }
/// ```
pub struct DatabaseSnapshot {
    pub format_version: u32,
    pub user_version: i64,
    pub application_id: i64,
    pub schema: Vec<SchemaDefinition>,
    pub tables: Vec<TableSnapshot>,
}

/// Schema expressions can themselves contain secret literals.
///
/// ```compile_fail
/// use mailtron_legacy::snapshot::SchemaDefinition;
/// fn dump(value: &SchemaDefinition) { println!("{value:?}"); }
/// ```
pub struct SchemaDefinition {
    pub kind: String,
    pub name: String,
    pub table_name: String,
    pub sql: Option<String>,
}

pub struct TableSnapshot {
    pub name: String,
    pub without_rowid: bool,
    pub strict: bool,
    pub columns: Vec<ColumnSnapshot>,
    pub rows: Vec<RowSnapshot>,
}

pub struct ColumnSnapshot {
    pub name: String,
    pub declared_type: String,
    pub not_null: bool,
    pub default_sql: Option<String>,
    pub primary_key_position: i64,
}

pub struct RowSnapshot {
    pub rowid: Option<i64>,
    pub values: Vec<SqliteValue>,
}

/// Storage classes returned by SQLite. REAL bits describe the retrieved f64,
/// not SQLite's on-disk representation. NaN is not a preserved SQLite REAL.
///
/// ```compile_fail
/// use mailtron_legacy::snapshot::SqliteValue;
/// println!("{:?}", SqliteValue::Null);
/// ```
#[derive(PartialEq)]
pub enum SqliteValue {
    Null,
    Integer(i64),
    RealBits(u64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
}

impl ToSql for SqliteValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self {
            Self::Null => ValueRef::Null,
            Self::Integer(value) => ValueRef::Integer(*value),
            Self::RealBits(bits) => ValueRef::Real(f64::from_bits(*bits)),
            Self::Text(bytes) => ValueRef::Text(bytes),
            Self::Blob(bytes) => ValueRef::Blob(bytes),
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Input,
    NotDatabase,
    UnsupportedEncoding,
    UnsupportedSchema,
    LimitExceeded,
    Database,
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SQLite snapshot failed: {self:?}")
    }
}

impl std::error::Error for SnapshotError {}

impl From<rusqlite::Error> for SnapshotError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::TooBig | ErrorCode::OperationInterrupted | ErrorCode::OutOfMemory) => {
                Self::LimitExceeded
            }
            Some(ErrorCode::NotADatabase) => Self::NotDatabase,
            _ => Self::Database,
        }
    }
}

/// Read one bounded logical snapshot from an existing isolated SQLite copy.
/// No partial snapshot is returned on a limit, unsupported structure or error.
/// Schema statements are evidence only; this API never executes them on a target.
pub fn read_snapshot(
    path: impl AsRef<Path>,
    limits: SnapshotLimits,
) -> Result<DatabaseSnapshot, SnapshotError> {
    read_with_hook(path.as_ref(), limits, || Ok(()))
}

// The hook is private, and only tests use it to commit a competing WAL writer
// exactly after the schema read has established this transaction's snapshot.
fn read_with_hook(
    path: &Path,
    limits: SnapshotLimits,
    after_schema: impl FnOnce() -> Result<(), SnapshotError>,
) -> Result<DatabaseSnapshot, SnapshotError> {
    let mut budget = Budget::new(limits)?;
    let path = path.canonicalize().map_err(|_| SnapshotError::Input)?;
    if !path.metadata().map_err(|_| SnapshotError::Input)?.is_file() {
        return Err(SnapshotError::Input);
    }
    let mut input = File::open(&path).map_err(|_| SnapshotError::Input)?;
    if !input
        .metadata()
        .map_err(|_| SnapshotError::Input)?
        .is_file()
    {
        return Err(SnapshotError::Input);
    }
    let mut header = [0; 16];
    input.read_exact(&mut header).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            SnapshotError::NotDatabase
        } else {
            SnapshotError::Input
        }
    })?;
    if &header != b"SQLite format 3\0" {
        return Err(SnapshotError::NotDatabase);
    }
    drop(input);
    let mut connection = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(Duration::from_secs(2))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let sqlite_bytes = limits.max_bytes.min(i32::MAX as usize) as i32;
    connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, sqlite_bytes)?;
    connection.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, sqlite_bytes)?;
    // SQLite's native column bound already limits schema parsing. Applying a
    // smaller caller bound before schema parsing can turn valid wide tables into
    // misleading SQLITE_CORRUPT errors; enforce that bound through table_xinfo.
    connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    let mut remaining = limits.max_vm_steps;
    connection.progress_handler(
        1,
        Some(move || {
            if remaining == 0 {
                true
            } else {
                remaining -= 1;
                false
            }
        }),
    );

    let transaction = connection.transaction()?;
    let schema = read_schema(&transaction, &mut budget)?;
    let encoding: String = transaction.query_row("PRAGMA main.encoding", [], |row| row.get(0))?;
    if encoding != "UTF-8" {
        return Err(SnapshotError::UnsupportedEncoding);
    }
    let user_version = transaction.query_row("PRAGMA main.user_version", [], |row| row.get(0))?;
    let application_id =
        transaction.query_row("PRAGMA main.application_id", [], |row| row.get(0))?;
    let mut tables = Vec::new();
    for object in &schema {
        if object.kind != "table" || is_statistics_table(&object.name) {
            continue;
        }
        if tables.len() >= limits.max_tables {
            return Err(SnapshotError::LimitExceeded);
        }
        reserve_element(&mut tables, &mut budget)?;
        tables.push(read_table(&transaction, &object.name, &mut budget)?);
    }
    // Every table has been checked before any application record is selected.
    after_schema()?;
    for table in &mut tables {
        read_rows(&transaction, table, &mut budget)?;
    }
    transaction.commit()?;
    Ok(DatabaseSnapshot {
        format_version: 1,
        user_version,
        application_id,
        schema,
        tables,
    })
}

struct Budget {
    limits: SnapshotLimits,
    bytes: usize,
    rows: usize,
}

impl Budget {
    fn new(limits: SnapshotLimits) -> Result<Self, SnapshotError> {
        if limits.max_bytes == 0 || limits.max_value_bytes == 0 || limits.max_vm_steps == 0 {
            return Err(SnapshotError::LimitExceeded);
        }
        let mut budget = Self {
            limits,
            bytes: 0,
            rows: 0,
        };
        budget.charge(size_of::<DatabaseSnapshot>())?;
        Ok(budget)
    }

    fn charge(&mut self, bytes: usize) -> Result<(), SnapshotError> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(SnapshotError::LimitExceeded)?;
        if self.bytes > self.limits.max_bytes {
            return Err(SnapshotError::LimitExceeded);
        }
        Ok(())
    }

    fn copy_bytes(&mut self, bytes: &[u8]) -> Result<Vec<u8>, SnapshotError> {
        if bytes.len() > self.limits.max_value_bytes {
            return Err(SnapshotError::LimitExceeded);
        }
        self.charge(bytes.len())?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(bytes.len())
            .map_err(|_| SnapshotError::LimitExceeded)?;
        result.extend_from_slice(bytes);
        Ok(result)
    }

    fn text(&mut self, value: ValueRef<'_>) -> Result<String, SnapshotError> {
        let ValueRef::Text(bytes) = value else {
            return Err(SnapshotError::UnsupportedSchema);
        };
        std::str::from_utf8(bytes).map_err(|_| SnapshotError::UnsupportedSchema)?;
        String::from_utf8(self.copy_bytes(bytes)?).map_err(|_| SnapshotError::UnsupportedSchema)
    }

    fn optional_text(&mut self, value: ValueRef<'_>) -> Result<Option<String>, SnapshotError> {
        if value == ValueRef::Null {
            Ok(None)
        } else {
            self.text(value).map(Some)
        }
    }
}

fn reserve_element<T>(values: &mut Vec<T>, budget: &mut Budget) -> Result<(), SnapshotError> {
    let required = values
        .len()
        .checked_add(1)
        .ok_or(SnapshotError::LimitExceeded)?;
    let old_capacity = values.capacity();
    if required <= old_capacity {
        return Ok(());
    }
    let element_size = size_of::<T>();
    // Vec gives zero-sized elements usize::MAX capacity, so the early return
    // above handles them unless the checked length itself has overflowed.
    let available_bytes = budget
        .limits
        .max_bytes
        .checked_sub(budget.bytes)
        .ok_or(SnapshotError::LimitExceeded)?;
    let affordable_extra = available_bytes
        .checked_div(element_size)
        .ok_or(SnapshotError::LimitExceeded)?;
    let affordable_capacity = old_capacity.saturating_add(affordable_extra);
    let desired_capacity = old_capacity.saturating_mul(2).max(4);
    let requested_capacity = desired_capacity.min(affordable_capacity);
    if requested_capacity < required {
        return Err(SnapshotError::LimitExceeded);
    }
    let extra_bytes = (requested_capacity - old_capacity)
        .checked_mul(element_size)
        .ok_or(SnapshotError::LimitExceeded)?;
    // Charge all requested spare capacity before allocating, not just the next
    // initialized element. Near the byte limit, grow only as far as it permits.
    budget.charge(extra_bytes)?;
    values
        .try_reserve_exact(requested_capacity - values.len())
        .map_err(|_| SnapshotError::LimitExceeded)?;
    // Rust permits an allocator to provide more than requested. Account any
    // reported extra capacity too, and never return an over-budget snapshot.
    let allocator_extra = values
        .capacity()
        .checked_sub(requested_capacity)
        .and_then(|extra| extra.checked_mul(element_size))
        .ok_or(SnapshotError::LimitExceeded)?;
    budget.charge(allocator_extra)
}

fn read_schema(
    connection: &Connection,
    budget: &mut Budget,
) -> Result<Vec<SchemaDefinition>, SnapshotError> {
    let mut statement = connection.prepare(
        "SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name COLLATE BINARY",
    )?;
    let mut rows = statement.query([])?;
    let mut schema = Vec::new();
    while let Some(row) = rows.next()? {
        if schema.len() >= budget.limits.max_schema_objects {
            return Err(SnapshotError::LimitExceeded);
        }
        reserve_element(&mut schema, budget)?;
        schema.push(SchemaDefinition {
            kind: budget.text(row.get_ref(0)?)?,
            name: budget.text(row.get_ref(1)?)?,
            table_name: budget.text(row.get_ref(2)?)?,
            sql: budget.optional_text(row.get_ref(3)?)?,
        });
    }
    Ok(schema)
}

fn is_statistics_table(name: &str) -> bool {
    matches!(
        name,
        "sqlite_stat1" | "sqlite_stat2" | "sqlite_stat3" | "sqlite_stat4"
    )
}

fn read_table(
    connection: &Connection,
    name: &str,
    budget: &mut Budget,
) -> Result<TableSnapshot, SnapshotError> {
    let (ordinary, without_rowid, strict): (bool, bool, bool) = connection.query_row(
        "SELECT type='table',wr,strict FROM pragma_table_list WHERE schema='main' AND name=?1",
        [name],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if !ordinary {
        return Err(SnapshotError::UnsupportedSchema);
    }
    let mut statement = connection.prepare(
        "SELECT name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?1,'main') ORDER BY cid",
    )?;
    let mut rows = statement.query([name])?;
    let mut columns = Vec::new();
    while let Some(row) = rows.next()? {
        if columns.len() >= budget.limits.max_columns_per_table {
            return Err(SnapshotError::LimitExceeded);
        }
        if row.get::<_, i64>(5)? != 0 {
            return Err(SnapshotError::UnsupportedSchema);
        }
        reserve_element(&mut columns, budget)?;
        columns.push(ColumnSnapshot {
            name: budget.text(row.get_ref(0)?)?,
            declared_type: budget.text(row.get_ref(1)?)?,
            not_null: row.get(2)?,
            default_sql: budget.optional_text(row.get_ref(3)?)?,
            primary_key_position: row.get(4)?,
        });
    }
    if columns.is_empty()
        || name.contains('\0')
        || columns.iter().any(|column| column.name.contains('\0'))
    {
        return Err(SnapshotError::UnsupportedSchema);
    }
    let table = TableSnapshot {
        name: budget.text(ValueRef::Text(name.as_bytes()))?,
        without_rowid,
        strict,
        columns,
        rows: Vec::new(),
    };
    rowid_alias(&table)?;
    Ok(table)
}

fn rowid_alias(table: &TableSnapshot) -> Result<Option<&'static str>, SnapshotError> {
    if table.without_rowid {
        return Ok(None);
    }
    ["rowid", "_rowid_", "oid"]
        .into_iter()
        .find(|alias| {
            !table
                .columns
                .iter()
                .any(|column| column.name.eq_ignore_ascii_case(alias))
        })
        .map(Some)
        .ok_or(SnapshotError::UnsupportedSchema)
}

fn quoted_length(identifier: &str) -> Result<usize, SnapshotError> {
    identifier
        .len()
        .checked_add(identifier.bytes().filter(|byte| *byte == b'"').count())
        .and_then(|length| length.checked_add(2))
        .ok_or(SnapshotError::LimitExceeded)
}

fn push_identifier(sql: &mut String, identifier: &str) {
    sql.push('"');
    for character in identifier.chars() {
        sql.push(character);
        if character == '"' {
            sql.push('"');
        }
    }
    sql.push('"');
}

fn select_sql(
    table: &TableSnapshot,
    alias: Option<&str>,
    budget: &mut Budget,
) -> Result<String, SnapshotError> {
    // Count fixed syntax plus commas and escaped identifiers before constructing
    // a temporary SQL string. Charge it cumulatively even after it is dropped.
    let mut length = "SELECT  FROM main. NOT INDEXED".len();
    length = length
        .checked_add(quoted_length(&table.name)?)
        .ok_or(SnapshotError::LimitExceeded)?;
    if let Some(alias) = alias {
        length = length
            .checked_add(quoted_length(alias)? + 1)
            .ok_or(SnapshotError::LimitExceeded)?;
    }
    for column in &table.columns {
        length = length
            .checked_add(quoted_length(&column.name)? + 1)
            .ok_or(SnapshotError::LimitExceeded)?;
    }
    budget.charge(length)?;
    let mut sql = String::new();
    sql.try_reserve_exact(length)
        .map_err(|_| SnapshotError::LimitExceeded)?;
    sql.push_str("SELECT ");
    if let Some(alias) = alias {
        push_identifier(&mut sql, alias);
        sql.push(',');
    }
    for (index, column) in table.columns.iter().enumerate() {
        if index != 0 {
            sql.push(',');
        }
        push_identifier(&mut sql, &column.name);
    }
    sql.push_str(" FROM main.");
    push_identifier(&mut sql, &table.name);
    sql.push_str(" NOT INDEXED");
    Ok(sql)
}

fn read_rows(
    connection: &Connection,
    table: &mut TableSnapshot,
    budget: &mut Budget,
) -> Result<(), SnapshotError> {
    let alias = rowid_alias(table)?;
    let result_width = table
        .columns
        .len()
        .checked_add(usize::from(alias.is_some()))
        .ok_or(SnapshotError::LimitExceeded)?;
    let native_columns = usize::try_from(connection.limit(Limit::SQLITE_LIMIT_COLUMN)?)
        .map_err(|_| SnapshotError::LimitExceeded)?;
    if result_width > native_columns {
        return Err(SnapshotError::LimitExceeded);
    }
    let sql = select_sql(table, alias, budget)?;
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if budget.rows >= budget.limits.max_rows {
            return Err(SnapshotError::LimitExceeded);
        }
        budget.rows = budget
            .rows
            .checked_add(1)
            .ok_or(SnapshotError::LimitExceeded)?;
        reserve_element(&mut table.rows, budget)?;
        let offset = usize::from(alias.is_some());
        let rowid = if alias.is_some() {
            Some(row.get(0)?)
        } else {
            None
        };
        let mut values = Vec::new();
        let cell_storage = table
            .columns
            .len()
            .checked_mul(size_of::<SqliteValue>())
            .ok_or(SnapshotError::LimitExceeded)?;
        budget.charge(cell_storage)?;
        values
            .try_reserve_exact(table.columns.len())
            .map_err(|_| SnapshotError::LimitExceeded)?;
        for column in 0..table.columns.len() {
            values.push(read_value(row, column + offset, budget)?);
        }
        table.rows.push(RowSnapshot { rowid, values });
    }
    Ok(())
}

fn read_value(
    row: &Row<'_>,
    column: usize,
    budget: &mut Budget,
) -> Result<SqliteValue, SnapshotError> {
    Ok(match row.get_ref(column)? {
        ValueRef::Null => SqliteValue::Null,
        ValueRef::Integer(value) => SqliteValue::Integer(value),
        ValueRef::Real(value) => SqliteValue::RealBits(value.to_bits()),
        ValueRef::Text(bytes) => SqliteValue::Text(budget.copy_bytes(bytes)?),
        ValueRef::Blob(bytes) => SqliteValue::Blob(budget.copy_bytes(bytes)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn collection_capacity_grows_geometrically_and_charges_spare_storage() {
        let mut budget = Budget::new(SnapshotLimits::default()).unwrap();
        let initial_bytes = budget.bytes;
        let mut values = Vec::<u64>::new();
        let mut growths = 0;
        for value in 0..64 {
            let before = values.capacity();
            reserve_element(&mut values, &mut budget).unwrap();
            growths += usize::from(values.capacity() != before);
            assert_eq!(
                budget.bytes,
                initial_bytes + values.capacity() * size_of::<u64>()
            );
            values.push(value);
        }
        assert!(
            growths <= 5,
            "collection should not reallocate for each row"
        );
    }

    #[test]
    fn collection_growth_uses_remaining_budget_without_requiring_full_doubling() {
        let limits = SnapshotLimits {
            max_bytes: size_of::<DatabaseSnapshot>() + 5 * size_of::<u64>(),
            ..SnapshotLimits::default()
        };
        let mut budget = Budget::new(limits).unwrap();
        let mut values = Vec::<u64>::new();
        for value in 0..5 {
            reserve_element(&mut values, &mut budget).unwrap();
            values.push(value);
        }
        assert_eq!(values.capacity(), 5);
        assert_eq!(budget.bytes, limits.max_bytes);
        assert_eq!(
            reserve_element(&mut values, &mut budget),
            Err(SnapshotError::LimitExceeded)
        );
        assert_eq!(values, [0, 1, 2, 3, 4]);
    }

    #[test]
    fn schema_rows_and_sequence_remain_in_one_snapshot_during_writer_commit() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("concurrent.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
            CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT,value TEXT);
            INSERT INTO t VALUES(7,'before'); PRAGMA user_version=3;",
            )
            .unwrap();
        let captured = read_with_hook(&path, SnapshotLimits::default(), || {
            writer.execute_batch(
                "BEGIN IMMEDIATE; INSERT INTO t VALUES(99,'after');
                CREATE TABLE committed_later(extra TEXT); PRAGMA user_version=4; COMMIT;",
            )?;
            Ok(())
        })
        .unwrap();
        assert_eq!(captured.user_version, 3);
        assert!(
            !captured
                .schema
                .iter()
                .any(|object| object.name == "committed_later")
        );
        let table = captured
            .tables
            .iter()
            .find(|table| table.name == "t")
            .unwrap();
        assert_eq!(table.rows.len(), 1);
        assert!(table.rows[0].values[0] == SqliteValue::Integer(7));
        let sequence = captured
            .tables
            .iter()
            .find(|table| table.name == "sqlite_sequence")
            .unwrap();
        assert!(sequence.rows[0].values[1] == SqliteValue::Integer(7));
        let next = read_snapshot(&path, SnapshotLimits::default()).unwrap();
        assert_eq!(next.user_version, 4);
        assert!(
            next.schema
                .iter()
                .any(|object| object.name == "committed_later")
        );
        assert_eq!(
            next.tables
                .iter()
                .find(|table| table.name == "t")
                .unwrap()
                .rows
                .len(),
            2
        );
    }
}
