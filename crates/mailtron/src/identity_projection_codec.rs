//! Private canonical mapping bytes and prepared capture provenance.
use super::{ProjectionStoreError as Error, StageLimits};
use mailtron_legacy::{
    capture::{CaptureError, PreparedCapture, prepare_capture},
    identity_projection::{ColumnRef, IdentityMappingV1, PreparedIdentityProjection},
};
pub(super) struct Material {
    pub capture: PreparedCapture,
    pub mapping: Vec<u8>,
    pub domain_table: usize,
    pub user_table: usize,
    pub tables: i64,
    pub rows: i64,
}
pub(super) fn integer(value: usize) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::LimitExceeded)
}
pub(super) fn prepare(
    prepared: &PreparedIdentityProjection<'_>,
    limits: StageLimits,
) -> Result<Material, Error> {
    let mapping = encode_mapping(prepared.mapping(), limits.max_mapping_bytes)?;
    let capture = prepare_capture(prepared.validated(), limits.capture).map_err(|e| match e {
        CaptureError::LimitExceeded => Error::LimitExceeded,
        _ => Error::InvalidInput,
    })?;
    let domain_table = capture
        .tables()
        .iter()
        .position(|t| t.name() == prepared.mapping().domain_table)
        .ok_or(Error::InvalidInput)?;
    let user_table = capture
        .tables()
        .iter()
        .position(|t| t.name() == prepared.mapping().user_table)
        .ok_or(Error::InvalidInput)?;
    if capture.tables()[domain_table].rows().len() != prepared.domains().len()
        || capture.tables()[user_table].rows().len() != prepared.users().len()
    {
        return Err(Error::InvalidInput);
    }
    integer(prepared.domains().len())?;
    integer(prepared.users().len())?;
    let tables = integer(capture.tables().len())?;
    let count = capture.tables().iter().try_fold(0usize, |total, t| {
        total
            .checked_add(t.rows().len())
            .ok_or(Error::LimitExceeded)
    })?;
    let rows = integer(count)?;
    // All source indices are bounded before any SQL/query-builder closure uses them.
    if capture.tables()[domain_table]
        .rows()
        .iter()
        .any(|r| r.source_row_index() >= prepared.domains().len())
        || capture.tables()[user_table]
            .rows()
            .iter()
            .any(|r| r.source_row_index() >= prepared.users().len())
    {
        return Err(Error::InvalidInput);
    }
    Ok(Material {
        capture,
        mapping,
        domain_table,
        user_table,
        tables,
        rows,
    })
}

// One size pass, then one exact capacity reservation; no per-field reallocations.
// Index and payload capacities share the explicit mapping working-byte budget.
fn encode_mapping(mapping: &IdentityMappingV1<'_>, limit: usize) -> Result<Vec<u8>, Error> {
    let index_bytes = mapping
        .raw_only
        .len()
        .checked_mul(std::mem::size_of::<usize>())
        .ok_or(Error::LimitExceeded)?;
    let remaining = limit.checked_sub(index_bytes).ok_or(Error::LimitExceeded)?;
    let mut index = Vec::new();
    index
        .try_reserve_exact(mapping.raw_only.len())
        .map_err(|_| Error::LimitExceeded)?;
    let actual = index
        .capacity()
        .checked_mul(std::mem::size_of::<usize>())
        .ok_or(Error::LimitExceeded)?;
    let remaining = remaining
        .checked_sub(actual - index_bytes)
        .ok_or(Error::LimitExceeded)?;
    index.extend(0..mapping.raw_only.len());
    let mut count = Writer {
        bytes: None,
        len: 0,
        limit: remaining,
    };
    mapping_fields(&mut count, mapping, &index)?;
    // Size does not depend on ordering. Bound metadata before byte comparisons.
    index.sort_unstable_by(|a, b| {
        mapping.raw_only[*a]
            .name
            .as_bytes()
            .cmp(mapping.raw_only[*b].name.as_bytes())
    });
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(count.len)
        .map_err(|_| Error::LimitExceeded)?;
    if bytes.capacity() > remaining {
        return Err(Error::LimitExceeded);
    }
    let mut output = Writer {
        bytes: Some(bytes),
        len: 0,
        limit: count.len,
    };
    mapping_fields(&mut output, mapping, &index)?;
    output.bytes.ok_or(Error::InvalidInput)
}
struct Writer {
    bytes: Option<Vec<u8>>,
    len: usize,
    limit: usize,
}
impl Writer {
    fn raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let next = self
            .len
            .checked_add(bytes.len())
            .filter(|n| *n <= self.limit)
            .ok_or(Error::LimitExceeded)?;
        if let Some(buffer) = &mut self.bytes {
            buffer.extend_from_slice(bytes);
        }
        self.len = next;
        Ok(())
    }
    fn frame(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let len = u64::try_from(bytes.len()).map_err(|_| Error::LimitExceeded)?;
        self.raw(&len.to_be_bytes())?;
        self.raw(bytes)
    }
    fn column(&mut self, col: ColumnRef<'_>) -> Result<(), Error> {
        self.frame(col.name.as_bytes())?;
        self.raw(
            &u64::try_from(col.ordinal)
                .map_err(|_| Error::LimitExceeded)?
                .to_be_bytes(),
        )?;
        self.raw(&[u8::from(col.null_allowed)])
    }
}
fn mapping_fields(w: &mut Writer, m: &IdentityMappingV1<'_>, raw: &[usize]) -> Result<(), Error> {
    w.raw(b"MTIMAP\0\0")?;
    w.raw(&1u32.to_be_bytes())?;
    w.frame(m.domain_table.as_bytes())?;
    w.column(m.domains.name)?;
    w.column(m.domains.created_legacy)?;
    w.column(m.domains.updated_legacy)?;
    w.column(m.domains.domain_bin)?;
    w.column(m.domains.forward)?;
    w.column(m.domains.force_route)?;
    w.column(m.domains.disabled)?;
    w.column(m.domains.domain_bin_address)?;
    w.column(m.domains.forward_domain)?;
    w.column(m.domains.force_route_host)?;
    w.column(m.domains.outbound_ip)?;
    w.column(m.domains.outbound_ehlo)?;
    w.column(m.domains.reference_id)?;
    w.frame(m.user_table.as_bytes())?;
    w.column(m.users.address)?;
    w.column(m.users.username)?;
    w.column(m.users.password)?;
    w.column(m.users.home)?;
    w.column(m.users.domain_name)?;
    w.column(m.users.uid)?;
    w.column(m.users.gid)?;
    w.column(m.users.name)?;
    w.column(m.users.reference_id)?;
    w.column(m.users.disabled)?;
    w.column(m.users.domain_admin)?;
    w.column(m.users.super_admin)?;
    w.column(m.users.strict_from_disabled)?;
    w.column(m.users.redirect_only)?;
    w.column(m.users.discard)?;
    w.column(m.users.internal_only)?;
    w.column(m.users.copy_to_sent)?;
    w.column(m.users.created_legacy)?;
    w.column(m.users.updated_legacy)?;
    w.column(m.users.redirect_to_legacy)?;
    w.column(m.users.quota_legacy)?;
    w.raw(
        &u64::try_from(raw.len())
            .map_err(|_| Error::LimitExceeded)?
            .to_be_bytes(),
    )?;
    for index in raw {
        let table = &m.raw_only[*index];
        w.frame(table.name.as_bytes())?;
        w.frame(table.reason.as_bytes())?;
    }
    Ok(())
}

pub(super) fn activation_intent(
    expected_revision: i64,
    policy: super::ActivationPolicy<'_>,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    let mut count = Writer {
        bytes: None,
        len: 0,
        limit,
    };
    intent_fields(&mut count, expected_revision, policy)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(count.len)
        .map_err(|_| Error::LimitExceeded)?;
    if bytes.capacity() > limit {
        return Err(Error::LimitExceeded);
    }
    let mut writer = Writer {
        bytes: Some(bytes),
        len: 0,
        limit: count.len,
    };
    intent_fields(&mut writer, expected_revision, policy)?;
    writer.bytes.ok_or(Error::InvalidInput)
}
fn intent_fields(
    w: &mut Writer,
    revision: i64,
    p: super::ActivationPolicy<'_>,
) -> Result<(), Error> {
    w.raw(b"MTIACT\0\0")?;
    w.raw(&1u32.to_be_bytes())?;
    for n in [revision, p.min_uid, p.max_uid, p.min_gid, p.max_gid] {
        w.raw(&n.to_be_bytes())?;
    }
    w.raw(&[u8::from(p.allow_empty)])?;
    w.frame(p.home_root.as_bytes())
}

pub(super) fn credential_activation_intent(
    revision: i64,
    policy: super::ActivationPolicy<'_>,
    credential_mapping: &[u8],
    mapping_limit: usize,
) -> Result<Vec<u8>, Error> {
    // Policy has its own 5120-byte bound, in addition to the credential mapping
    // bound. Frame both components; no concatenation ambiguity or hash shortcut.
    let policy = activation_intent(revision, policy, 5120)?;
    let limit = mapping_limit
        .checked_add(5152)
        .ok_or(Error::LimitExceeded)?;
    let length = 28usize
        .checked_add(policy.len())
        .and_then(|n| n.checked_add(credential_mapping.len()))
        .ok_or(Error::LimitExceeded)?;
    if credential_mapping.len() > mapping_limit || length > limit {
        return Err(Error::LimitExceeded);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Error::LimitExceeded)?;
    if bytes.capacity() > limit {
        return Err(Error::LimitExceeded);
    }
    let mut writer = Writer {
        bytes: Some(bytes),
        len: 0,
        limit: length,
    };
    writer.raw(b"MTICACT\0")?;
    writer.raw(&2u32.to_be_bytes())?;
    writer.frame(&policy)?;
    writer.frame(credential_mapping)?;
    writer.bytes.ok_or(Error::InvalidInput)
}
