//! Strict borrowed domain/user projection from independently mapped snapshots.
//! No SQL, normalization, password verification, filesystem effects or activation.
//! Snapshot row indices are not canonical capture ordinals.
use crate::descriptor::{ExpectedDescriptor, ValidatedSnapshot};
use std::fmt;

#[derive(Clone, Copy)]
pub struct ColumnRef<'a> {
    pub name: &'a str,
    pub ordinal: usize,
    pub null_allowed: bool,
}
pub struct DomainColumns<'a> {
    pub name: ColumnRef<'a>,
    pub created_legacy: ColumnRef<'a>,
    pub updated_legacy: ColumnRef<'a>,
    pub domain_bin: ColumnRef<'a>,
    pub forward: ColumnRef<'a>,
    pub force_route: ColumnRef<'a>,
    pub disabled: ColumnRef<'a>,
    pub domain_bin_address: ColumnRef<'a>,
    pub forward_domain: ColumnRef<'a>,
    pub force_route_host: ColumnRef<'a>,
    pub outbound_ip: ColumnRef<'a>,
    pub outbound_ehlo: ColumnRef<'a>,
    pub reference_id: ColumnRef<'a>,
}
/// Sensitive borrowed fields must not acquire an accidental debug dump.
/// ```compile_fail
/// use mailtron_legacy::identity_projection::ProjectedDomain;
/// fn dump(row: &ProjectedDomain<'_>) { println!("{row:?}"); }
/// ```
pub struct ProjectedDomain<'a> {
    pub source_row_index: usize,
    pub name: &'a str,
    pub created_legacy: Option<&'a str>,
    pub updated_legacy: Option<&'a str>,
    pub domain_bin: Option<bool>,
    pub forward: Option<bool>,
    pub force_route: Option<bool>,
    pub disabled: Option<bool>,
    pub domain_bin_address: Option<&'a str>,
    pub forward_domain: Option<&'a str>,
    pub force_route_host: Option<&'a str>,
    pub outbound_ip: Option<&'a str>,
    pub outbound_ehlo: Option<&'a str>,
    pub reference_id: Option<&'a str>,
}
pub struct UserColumns<'a> {
    pub address: ColumnRef<'a>,
    pub username: ColumnRef<'a>,
    pub password: ColumnRef<'a>,
    pub home: ColumnRef<'a>,
    pub domain_name: ColumnRef<'a>,
    pub uid: ColumnRef<'a>,
    pub gid: ColumnRef<'a>,
    pub name: ColumnRef<'a>,
    pub reference_id: ColumnRef<'a>,
    pub disabled: ColumnRef<'a>,
    pub domain_admin: ColumnRef<'a>,
    pub super_admin: ColumnRef<'a>,
    pub strict_from_disabled: ColumnRef<'a>,
    pub redirect_only: ColumnRef<'a>,
    pub discard: ColumnRef<'a>,
    pub internal_only: ColumnRef<'a>,
    pub copy_to_sent: ColumnRef<'a>,
    pub created_legacy: ColumnRef<'a>,
    pub updated_legacy: ColumnRef<'a>,
    pub redirect_to_legacy: ColumnRef<'a>,
    pub quota_legacy: ColumnRef<'a>,
}
/// Password-bearing borrowed fields must not acquire an accidental debug dump.
/// ```compile_fail
/// use mailtron_legacy::identity_projection::ProjectedUser;
/// fn dump(row: &ProjectedUser<'_>) { println!("{row:?}"); }
/// ```
pub struct ProjectedUser<'a> {
    pub source_row_index: usize,
    pub address: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub home: &'a str,
    pub domain_name: Option<&'a str>,
    pub uid: i64,
    pub gid: Option<i64>,
    pub name: Option<&'a str>,
    pub reference_id: Option<&'a str>,
    pub disabled: Option<bool>,
    pub domain_admin: Option<bool>,
    pub super_admin: Option<bool>,
    pub strict_from_disabled: Option<bool>,
    pub redirect_only: Option<bool>,
    pub discard: Option<bool>,
    pub internal_only: Option<bool>,
    pub copy_to_sent: Option<bool>,
    pub created_legacy: Option<&'a str>,
    pub updated_legacy: Option<&'a str>,
    pub redirect_to_legacy: Option<&'a str>,
    pub quota_legacy: Option<&'a str>,
}

/// Explicit reviewed disposition for a table retained only in raw capture.
pub struct RawOnlyTable<'a> {
    pub name: &'a str,
    pub reason: &'a str,
}
pub struct IdentityMappingV1<'a> {
    pub descriptor: &'a ExpectedDescriptor,
    pub domain_table: &'a str,
    pub user_table: &'a str,
    pub domains: DomainColumns<'a>,
    pub users: UserColumns<'a>,
    pub raw_only: &'a [RawOnlyTable<'a>],
}
/// Text budgets count inspected bytes, even though strings remain borrowed.
/// Mapping metadata separately counts both mapped table names, all 34 column
/// names, and every raw-only name/reason. Raw-table count bounds both inputs.
/// Working bytes cumulatively charge output/index capacities; caller-owned
/// inputs, allocator overhead, process RSS and wall-clock time are excluded.
#[derive(Clone, Copy)]
pub struct ProjectionLimits {
    pub max_raw_tables: usize,
    pub max_mapping_metadata_bytes: usize,
    pub max_domains: usize,
    pub max_users: usize,
    pub max_field_bytes: usize,
    pub max_total_text_bytes: usize,
    pub max_working_bytes: usize,
}
impl Default for ProjectionLimits {
    fn default() -> Self {
        Self {
            max_raw_tables: 1_024,
            max_mapping_metadata_bytes: 1024 * 1024,
            max_domains: 100_000,
            max_users: 1_000_000,
            max_field_bytes: 16 * 1024 * 1024,
            max_total_text_bytes: 256 * 1024 * 1024,
            max_working_bytes: 256 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    MappingMismatch,
    UnsupportedValue,
    IdentityConflict,
    LimitExceeded,
}
impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "identity projection failed: {self:?}")
    }
}
impl std::error::Error for ProjectionError {}

/// Private, immutable prepared projection; values may contain credentials.
/// ```compile_fail
/// use mailtron_legacy::identity_projection::PreparedIdentityProjection;
/// fn dump(p: &PreparedIdentityProjection<'_>) { println!("{p:?}"); }
/// ```
/// ```compile_fail
/// use mailtron_legacy::identity_projection::PreparedIdentityProjection;
/// fn export(p: &PreparedIdentityProjection<'_>) { let _ = serde_json::to_string(p); }
/// ```
/// ```compile_fail
/// use mailtron_legacy::identity_projection::PreparedIdentityProjection;
/// fn change(p: &mut PreparedIdentityProjection<'_>) { p.users()[0].password = "replacement"; }
/// ```
pub struct PreparedIdentityProjection<'a> {
    validated: &'a ValidatedSnapshot<'a>,
    mapping: &'a IdentityMappingV1<'a>,
    domains: Vec<ProjectedDomain<'a>>,
    users: Vec<ProjectedUser<'a>>,
}
impl<'a> PreparedIdentityProjection<'a> {
    pub fn validated(&self) -> &'a ValidatedSnapshot<'a> {
        self.validated
    }
    pub fn mapping(&self) -> &'a IdentityMappingV1<'a> {
        self.mapping
    }
    pub fn domains(&self) -> &[ProjectedDomain<'a>] {
        &self.domains
    }
    pub fn users(&self) -> &[ProjectedUser<'a>] {
        &self.users
    }
}
/// The mapping must reference the very same independently supplied descriptor
/// object as the gate, not a separately allocated equivalent descriptor.
pub fn prepare_identity_projection<'a>(
    validated: &'a ValidatedSnapshot<'a>,
    mapping: &'a IdentityMappingV1<'a>,
    limits: ProjectionLimits,
) -> Result<PreparedIdentityProjection<'a>, ProjectionError> {
    if !std::ptr::eq(validated.descriptor(), mapping.descriptor) {
        return Err(ProjectionError::MappingMismatch);
    }
    let snapshot = validated.snapshot();
    let mut budget = Budget {
        remaining: limits.max_working_bytes,
    };
    check_raw_tables(snapshot, mapping, limits, &mut budget)?;
    let domain_table = snapshot
        .tables
        .iter()
        .find(|t| t.name == mapping.domain_table)
        .ok_or(ProjectionError::MappingMismatch)?;
    let user_table = snapshot
        .tables
        .iter()
        .find(|t| t.name == mapping.user_table)
        .ok_or(ProjectionError::MappingMismatch)?;
    let dc = &mapping.domains;
    let uc = &mapping.users;
    check_columns(
        domain_table,
        &[
            (dc.name, true),
            (dc.created_legacy, false),
            (dc.updated_legacy, false),
            (dc.domain_bin, false),
            (dc.forward, false),
            (dc.force_route, false),
            (dc.disabled, false),
            (dc.domain_bin_address, false),
            (dc.forward_domain, false),
            (dc.force_route_host, false),
            (dc.outbound_ip, false),
            (dc.outbound_ehlo, false),
            (dc.reference_id, false),
        ],
    )?;
    check_columns(
        user_table,
        &[
            (uc.address, true),
            (uc.username, true),
            (uc.password, true),
            (uc.home, true),
            (uc.domain_name, false),
            (uc.uid, true),
            (uc.gid, false),
            (uc.name, false),
            (uc.reference_id, false),
            (uc.disabled, false),
            (uc.domain_admin, false),
            (uc.super_admin, false),
            (uc.strict_from_disabled, false),
            (uc.redirect_only, false),
            (uc.discard, false),
            (uc.internal_only, false),
            (uc.copy_to_sent, false),
            (uc.created_legacy, false),
            (uc.updated_legacy, false),
            (uc.redirect_to_legacy, false),
            (uc.quota_legacy, false),
        ],
    )?;
    if domain_table.rows.len() > limits.max_domains || user_table.rows.len() > limits.max_users {
        return Err(ProjectionError::LimitExceeded);
    }
    let mut domains = budget.vector(domain_table.rows.len())?;
    let mut users = budget.vector(user_table.rows.len())?;
    let mut values = Values {
        field_limit: limits.max_field_bytes,
        remaining_text: limits.max_total_text_bytes,
    };
    for (source_row_index, row) in domain_table.rows.iter().enumerate() {
        domains.push(ProjectedDomain {
            source_row_index,
            name: values.text(row, dc.name)?,
            created_legacy: values.optional_text(row, dc.created_legacy)?,
            updated_legacy: values.optional_text(row, dc.updated_legacy)?,
            domain_bin: values.flag(row, dc.domain_bin)?,
            forward: values.flag(row, dc.forward)?,
            force_route: values.flag(row, dc.force_route)?,
            disabled: values.flag(row, dc.disabled)?,
            domain_bin_address: values.optional_text(row, dc.domain_bin_address)?,
            forward_domain: values.optional_text(row, dc.forward_domain)?,
            force_route_host: values.optional_text(row, dc.force_route_host)?,
            outbound_ip: values.optional_text(row, dc.outbound_ip)?,
            outbound_ehlo: values.optional_text(row, dc.outbound_ehlo)?,
            reference_id: values.optional_text(row, dc.reference_id)?,
        });
    }
    for (source_row_index, row) in user_table.rows.iter().enumerate() {
        users.push(ProjectedUser {
            source_row_index,
            address: values.text(row, uc.address)?,
            username: values.text(row, uc.username)?,
            password: values.text(row, uc.password)?,
            home: values.text(row, uc.home)?,
            domain_name: values.optional_text(row, uc.domain_name)?,
            uid: values.integer(row, uc.uid)?,
            gid: values.optional_integer(row, uc.gid)?,
            name: values.optional_text(row, uc.name)?,
            reference_id: values.optional_text(row, uc.reference_id)?,
            disabled: values.flag(row, uc.disabled)?,
            domain_admin: values.flag(row, uc.domain_admin)?,
            super_admin: values.flag(row, uc.super_admin)?,
            strict_from_disabled: values.flag(row, uc.strict_from_disabled)?,
            redirect_only: values.flag(row, uc.redirect_only)?,
            discard: values.flag(row, uc.discard)?,
            internal_only: values.flag(row, uc.internal_only)?,
            copy_to_sent: values.flag(row, uc.copy_to_sent)?,
            created_legacy: values.optional_text(row, uc.created_legacy)?,
            updated_legacy: values.optional_text(row, uc.updated_legacy)?,
            redirect_to_legacy: values.optional_text(row, uc.redirect_to_legacy)?,
            quota_legacy: values.optional_text(row, uc.quota_legacy)?,
        });
    }
    let mut domain_index = budget.vector::<usize>(domains.len())?;
    domain_index.extend(0..domains.len());
    domain_index.sort_unstable_by(|a, b| domains[*a].name.cmp(domains[*b].name));
    if domain_index
        .windows(2)
        .any(|w| domains[w[0]].name == domains[w[1]].name)
    {
        return Err(ProjectionError::IdentityConflict);
    }
    let mut user_index = budget.vector::<usize>(users.len())?;
    user_index.extend(0..users.len());
    user_index.sort_unstable_by(|a, b| users[*a].address.cmp(users[*b].address));
    if user_index
        .windows(2)
        .any(|w| users[w[0]].address == users[w[1]].address)
    {
        return Err(ProjectionError::IdentityConflict);
    }
    user_index.sort_unstable_by(|a, b| {
        (users[*a].username, users[*a].domain_name)
            .cmp(&(users[*b].username, users[*b].domain_name))
    });
    if user_index.windows(2).any(|w| {
        let (a, b) = (&users[w[0]], &users[w[1]]);
        a.domain_name.is_some() && a.username == b.username && a.domain_name == b.domain_name
    }) {
        return Err(ProjectionError::IdentityConflict);
    }
    Ok(PreparedIdentityProjection {
        validated,
        mapping,
        domains,
        users,
    })
}

fn check_raw_tables(
    snapshot: &crate::snapshot::DatabaseSnapshot,
    mapping: &IdentityMappingV1<'_>,
    limits: ProjectionLimits,
    budget: &mut Budget,
) -> Result<(), ProjectionError> {
    let raw_count = snapshot
        .tables
        .len()
        .checked_sub(2)
        .ok_or(ProjectionError::MappingMismatch)?;
    if raw_count > limits.max_raw_tables || mapping.raw_only.len() > limits.max_raw_tables {
        return Err(ProjectionError::LimitExceeded);
    }
    if raw_count != mapping.raw_only.len() {
        return Err(ProjectionError::MappingMismatch);
    }
    let mut metadata = Budget {
        remaining: limits.max_mapping_metadata_bytes,
    };
    for name in [
        mapping.domain_table,
        mapping.user_table,
        mapping.domains.name.name,
        mapping.domains.created_legacy.name,
        mapping.domains.updated_legacy.name,
        mapping.domains.domain_bin.name,
        mapping.domains.forward.name,
        mapping.domains.force_route.name,
        mapping.domains.disabled.name,
        mapping.domains.domain_bin_address.name,
        mapping.domains.forward_domain.name,
        mapping.domains.force_route_host.name,
        mapping.domains.outbound_ip.name,
        mapping.domains.outbound_ehlo.name,
        mapping.domains.reference_id.name,
        mapping.users.address.name,
        mapping.users.username.name,
        mapping.users.password.name,
        mapping.users.home.name,
        mapping.users.domain_name.name,
        mapping.users.uid.name,
        mapping.users.gid.name,
        mapping.users.name.name,
        mapping.users.reference_id.name,
        mapping.users.disabled.name,
        mapping.users.domain_admin.name,
        mapping.users.super_admin.name,
        mapping.users.strict_from_disabled.name,
        mapping.users.redirect_only.name,
        mapping.users.discard.name,
        mapping.users.internal_only.name,
        mapping.users.copy_to_sent.name,
        mapping.users.created_legacy.name,
        mapping.users.updated_legacy.name,
        mapping.users.redirect_to_legacy.name,
        mapping.users.quota_legacy.name,
    ] {
        metadata.charge(name.len())?;
    }
    for table in mapping.raw_only {
        metadata.charge(table.name.len())?;
        metadata.charge(table.reason.len())?;
    }
    if mapping.domain_table == mapping.user_table {
        return Err(ProjectionError::MappingMismatch);
    }
    // Check every bounded reason before building an index; no source-name
    // exceptions (including sqlite_sequence/statistics tables) are implicit.
    for table in mapping.raw_only {
        if table.reason.trim().is_empty()
            || table.name == mapping.domain_table
            || table.name == mapping.user_table
        {
            return Err(ProjectionError::MappingMismatch);
        }
    }
    let mut index = budget.vector::<usize>(raw_count)?;
    index.extend(0..raw_count);
    index.sort_unstable_by(|a, b| mapping.raw_only[*a].name.cmp(mapping.raw_only[*b].name));
    if index
        .windows(2)
        .any(|w| mapping.raw_only[w[0]].name == mapping.raw_only[w[1]].name)
    {
        return Err(ProjectionError::MappingMismatch);
    }
    for table in &snapshot.tables {
        if table.name == mapping.domain_table || table.name == mapping.user_table {
            continue;
        }
        if index
            .binary_search_by(|i| mapping.raw_only[*i].name.cmp(table.name.as_str()))
            .is_err()
        {
            return Err(ProjectionError::MappingMismatch);
        }
    }
    Ok(())
}

struct Budget {
    remaining: usize,
}
impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<(), ProjectionError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(ProjectionError::LimitExceeded)?;
        Ok(())
    }
    fn vector<T>(&mut self, count: usize) -> Result<Vec<T>, ProjectionError> {
        let bytes = count
            .checked_mul(std::mem::size_of::<T>())
            .ok_or(ProjectionError::LimitExceeded)?;
        self.charge(bytes)?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(count)
            .map_err(|_| ProjectionError::LimitExceeded)?;
        let extra = result
            .capacity()
            .checked_sub(count)
            .and_then(|n| n.checked_mul(std::mem::size_of::<T>()))
            .ok_or(ProjectionError::LimitExceeded)?;
        self.charge(extra)?;
        Ok(result)
    }
}

struct Values {
    field_limit: usize,
    remaining_text: usize,
}
impl Values {
    fn cell<'a>(
        &self,
        row: &'a crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<&'a crate::snapshot::SqliteValue, ProjectionError> {
        let value = row
            .values
            .get(column.ordinal)
            .ok_or(ProjectionError::MappingMismatch)?;
        if matches!(value, crate::snapshot::SqliteValue::Null) && !column.null_allowed {
            return Err(ProjectionError::UnsupportedValue);
        }
        Ok(value)
    }
    fn optional_text<'a>(
        &mut self,
        row: &'a crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<Option<&'a str>, ProjectionError> {
        use crate::snapshot::SqliteValue;
        match self.cell(row, column)? {
            SqliteValue::Null => Ok(None),
            SqliteValue::Text(bytes) => {
                if bytes.len() > self.field_limit {
                    return Err(ProjectionError::LimitExceeded);
                }
                self.remaining_text = self
                    .remaining_text
                    .checked_sub(bytes.len())
                    .ok_or(ProjectionError::LimitExceeded)?;
                if bytes.contains(&0) {
                    return Err(ProjectionError::UnsupportedValue);
                }
                std::str::from_utf8(bytes)
                    .map(Some)
                    .map_err(|_| ProjectionError::UnsupportedValue)
            }
            _ => Err(ProjectionError::UnsupportedValue),
        }
    }
    fn text<'a>(
        &mut self,
        row: &'a crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<&'a str, ProjectionError> {
        self.optional_text(row, column)?
            .ok_or(ProjectionError::UnsupportedValue)
    }
    fn optional_integer(
        &self,
        row: &crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<Option<i64>, ProjectionError> {
        match self.cell(row, column)? {
            crate::snapshot::SqliteValue::Null => Ok(None),
            crate::snapshot::SqliteValue::Integer(value) => Ok(Some(*value)),
            _ => Err(ProjectionError::UnsupportedValue),
        }
    }
    fn integer(
        &self,
        row: &crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<i64, ProjectionError> {
        self.optional_integer(row, column)?
            .ok_or(ProjectionError::UnsupportedValue)
    }
    fn flag(
        &self,
        row: &crate::snapshot::RowSnapshot,
        column: ColumnRef<'_>,
    ) -> Result<Option<bool>, ProjectionError> {
        match self.optional_integer(row, column)? {
            None => Ok(None),
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            Some(_) => Err(ProjectionError::UnsupportedValue),
        }
    }
}

// Fixed-size column arrays bound this validation independently of row counts.
fn check_columns(
    table: &crate::snapshot::TableSnapshot,
    fields: &[(ColumnRef<'_>, bool)],
) -> Result<(), ProjectionError> {
    if table.columns.len() != fields.len() {
        return Err(ProjectionError::MappingMismatch);
    }
    for (index, (field, required)) in fields.iter().enumerate() {
        let column = table
            .columns
            .get(field.ordinal)
            .ok_or(ProjectionError::MappingMismatch)?;
        if column.name != field.name
            || (field.null_allowed && (*required || column.not_null))
            || fields[..index]
                .iter()
                .any(|(prior, _)| prior.ordinal == field.ordinal || prior.name == field.name)
        {
            return Err(ProjectionError::MappingMismatch);
        }
    }
    Ok(())
}
