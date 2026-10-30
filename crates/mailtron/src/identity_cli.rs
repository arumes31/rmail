//! Explicit maintenance commands. No implicit capture, migration or activation.
use mailtron::identity_projection::{
    ActivationOutcome, ActivationPolicy, StageLimits, StageOutcome,
    activate_initial_identity_generation_with_credentials, stage_identity_projection,
};
use mailtron::webauthn_projection::{WebauthnStageOutcome, stage_webauthn_projection};
use mailtron_legacy::{
    descriptor::{DescriptorLimits, ExpectedDescriptor, validate_descriptor},
    identity_projection::{
        ColumnRef, DomainColumns, IdentityMappingV1, ProjectionLimits, RawOnlyTable, UserColumns,
        prepare_identity_projection,
    },
    snapshot::{SnapshotLimits, read_snapshot},
    webauthn_projection::{
        WebauthnColumns, WebauthnMappingV1, WebauthnProjectionLimits, prepare_webauthn_projection,
    },
};
use serde::Deserialize;
use std::{ffi::OsString, io::Read, path::Path};

// Serde struct derives also accept positional sequences. Migration artifacts
// deliberately require named objects so field order cannot change meaning.
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a named object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Visitor(std::marker::PhantomData))
    }
}
fn object<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Object::deserialize(d).map(|v| v.0)
}

// Decode directly into fixed typed fields: unknown and duplicate JSON keys are
// errors. No generic Value/map parser that silently drops duplicate keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Column {
    name: String,
    ordinal: usize,
    null_allowed: bool,
}
impl Column {
    fn borrowed(&self) -> ColumnRef<'_> {
        ColumnRef {
            name: &self.name,
            ordinal: self.ordinal,
            null_allowed: self.null_allowed,
        }
    }
}
macro_rules! columns {
    ($owned:ident, $borrowed:ident, $($field:ident),+ $(,)?) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $owned { $( #[serde(deserialize_with="object")] $field: Column, )+ }
        impl $owned {
            fn borrowed(&self) -> $borrowed<'_> {
                $borrowed { $( $field: self.$field.borrowed(), )+ }
            }
        }
    };
}
columns!(
    Domains,
    DomainColumns,
    name,
    created_legacy,
    updated_legacy,
    domain_bin,
    forward,
    force_route,
    disabled,
    domain_bin_address,
    forward_domain,
    force_route_host,
    outbound_ip,
    outbound_ehlo,
    reference_id
);
columns!(
    Users,
    UserColumns,
    address,
    username,
    password,
    home,
    domain_name,
    uid,
    gid,
    name,
    reference_id,
    disabled,
    domain_admin,
    super_admin,
    strict_from_disabled,
    redirect_only,
    discard,
    internal_only,
    copy_to_sent,
    created_legacy,
    updated_legacy,
    redirect_to_legacy,
    quota_legacy
);
columns!(
    Credentials,
    WebauthnColumns,
    id,
    box_address,
    credential_id,
    public_key,
    sign_count,
    session_password,
    session_password_expires_legacy,
    aaguid,
    created_legacy,
    updated_legacy,
    last_used_legacy
);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialMapping {
    version: u32,
    table: String,
    #[serde(deserialize_with = "object")]
    columns: Credentials,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    name: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    version: u32,
    domain_table: String,
    user_table: String,
    #[serde(deserialize_with = "object")]
    domains: Domains,
    #[serde(deserialize_with = "object")]
    users: Users,
    raw_only: Vec<Object<RawTable>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationRequest {
    version: u32,
    expected_revision: i64,
    min_uid: i64,
    max_uid: i64,
    min_gid: i64,
    max_gid: i64,
    home_root: String,
    allow_empty: bool,
}

/// Operator paths must be stable. Pre-open rejects FIFOs; handle metadata checks
/// type/size again. This does not promise protection from hostile path races or
/// cancellation of kernel-blocked filesystem reads. Input bytes are bounded;
/// JSON allocations/allocator overhead are additional, not a process RSS limit.
fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, ()> {
    let before = std::fs::metadata(path).map_err(|_| ())?;
    if !before.is_file() || before.len() > limit {
        return Err(());
    }
    let file = std::fs::File::open(path).map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file() || meta.len() > limit {
        return Err(());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(meta.len()).map_err(|_| ())?)
        .map_err(|_| ())?;
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > limit {
        return Err(());
    }
    Ok(bytes)
}

pub(super) fn read_descriptor(path: &Path) -> Result<ExpectedDescriptor, ()> {
    let bytes = read_regular(path, 32 * 1024 * 1024)?;
    mailtron_legacy::capture::decode_descriptor(
        &bytes,
        mailtron_legacy::capture::CaptureLimits::default(),
    )
    .map_err(|_| ())
}

fn read_credential_mapping(path: &Path) -> Result<CredentialMapping, &'static str> {
    let bytes = read_regular(path, 1024 * 1024)
        .map_err(|_| "webauthn mapping is invalid or unavailable")?;
    let Object(mapping): Object<CredentialMapping> =
        serde_json::from_slice(&bytes).map_err(|_| "webauthn mapping is invalid or unavailable")?;
    if mapping.version != 1 {
        return Err("webauthn mapping is invalid or unavailable");
    }
    Ok(mapping)
}

pub(super) async fn run_webauthn(args: &[OsString]) -> Result<(), String> {
    let url = std::env::var("MIGRATION_DATABASE_URL")
        .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
    let source = args[4].to_str().ok_or("invalid identity source key")?;
    let expected = read_descriptor(Path::new(&args[2]))
        .map_err(|_| "identity descriptor is invalid or unavailable")?;
    let mapping = read_credential_mapping(Path::new(&args[3]))?;
    let snapshot = read_snapshot(&args[1], SnapshotLimits::default())
        .map_err(|_| "identity snapshot failed; use a valid isolated copy")?;
    let validated = validate_descriptor(&snapshot, &expected, DescriptorLimits::default())
        .map_err(|_| "identity descriptor does not match isolated copy")?;
    let bound = WebauthnMappingV1 {
        descriptor: &expected,
        table: &mapping.table,
        columns: mapping.columns.borrowed(),
    };
    let prepared =
        prepare_webauthn_projection(&validated, &bound, WebauthnProjectionLimits::default())
            .map_err(|e| e.to_string())?;
    match stage_webauthn_projection(&url, source, &prepared, StageLimits::default())
        .await
        .map_err(|e| e.to_string())?
    {
        WebauthnStageOutcome::Staged {
            generation_id,
            credentials,
        } => println!("webauthn projection staged: id={generation_id} credentials={credentials}"),
        WebauthnStageOutcome::AlreadyStaged { generation_id } => {
            println!("webauthn projection already staged: id={generation_id}")
        }
        WebauthnStageOutcome::AlreadyActive { generation_id } => {
            println!("webauthn projection already active: id={generation_id}")
        }
    }
    Ok(())
}

pub(super) async fn run(args: &[OsString], activate: bool) -> Result<(), String> {
    let url = std::env::var("MIGRATION_DATABASE_URL")
        .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
    let source = args[4].to_str().ok_or("invalid identity source key")?;
    let expected = read_descriptor(Path::new(&args[2]))
        .map_err(|_| "identity descriptor is invalid or unavailable")?;
    let mapping_bytes = read_regular(Path::new(&args[3]), 1024 * 1024)
        .map_err(|_| "identity mapping is invalid or unavailable")?;
    let Object(mapping): Object<Mapping> = serde_json::from_slice(&mapping_bytes)
        .map_err(|_| "identity mapping is invalid or unavailable")?;
    if mapping.version != 1 || mapping.raw_only.len() > ProjectionLimits::default().max_raw_tables {
        return Err("identity mapping is invalid or unavailable".into());
    }
    let request = if activate {
        let bytes = read_regular(Path::new(&args[5]), 16 * 1024)
            .map_err(|_| "identity activation request is invalid or unavailable")?;
        let Object(request): Object<ActivationRequest> = serde_json::from_slice(&bytes)
            .map_err(|_| "identity activation request is invalid or unavailable")?;
        if request.version != 2 || request.expected_revision <= 0 {
            return Err("identity activation request is invalid or unavailable".into());
        }
        Some(request)
    } else {
        None
    };
    // All operator artifacts are checked before reading the source or opening
    // a database connection. Credential staging remains an explicit command.
    let credentials = if activate {
        Some(read_credential_mapping(Path::new(&args[6]))?)
    } else {
        None
    };
    let snapshot = read_snapshot(&args[1], SnapshotLimits::default())
        .map_err(|_| "identity snapshot failed; use a valid isolated copy")?;
    let validated = validate_descriptor(&snapshot, &expected, DescriptorLimits::default())
        .map_err(|_| "identity descriptor does not match isolated copy")?;
    let raw: Vec<_> = mapping
        .raw_only
        .iter()
        .map(|r| RawOnlyTable {
            name: &r.0.name,
            reason: &r.0.reason,
        })
        .collect();
    // Bind only to the independently loaded descriptor also used by validation.
    let bound = IdentityMappingV1 {
        descriptor: &expected,
        domain_table: &mapping.domain_table,
        user_table: &mapping.user_table,
        domains: mapping.domains.borrowed(),
        users: mapping.users.borrowed(),
        raw_only: &raw,
    };
    let prepared = prepare_identity_projection(&validated, &bound, ProjectionLimits::default())
        .map_err(|e| e.to_string())?;
    if let Some(request) = request {
        let credentials = credentials.ok_or("webauthn mapping is required for activation")?;
        let credential_mapping = WebauthnMappingV1 {
            descriptor: &expected,
            table: &credentials.table,
            columns: credentials.columns.borrowed(),
        };
        let prepared_credentials = prepare_webauthn_projection(
            &validated,
            &credential_mapping,
            WebauthnProjectionLimits::default(),
        )
        .map_err(|e| e.to_string())?;
        let policy = ActivationPolicy {
            min_uid: request.min_uid,
            max_uid: request.max_uid,
            min_gid: request.min_gid,
            max_gid: request.max_gid,
            home_root: &request.home_root,
            allow_empty: request.allow_empty,
        };
        match activate_initial_identity_generation_with_credentials(
            &url,
            source,
            &prepared,
            &prepared_credentials,
            request.expected_revision,
            policy,
            StageLimits::default(),
        )
        .await
        .map_err(|e| e.to_string())?
        {
            ActivationOutcome::Activated {
                generation_id,
                revision,
            } => println!("identity generation activated: id={generation_id} revision={revision}"),
            ActivationOutcome::AlreadyActive {
                generation_id,
                revision,
            } => println!(
                "identity generation already active: id={generation_id} revision={revision}"
            ),
        }
    } else {
        match stage_identity_projection(&url, source, &prepared, StageLimits::default())
            .await
            .map_err(|e| e.to_string())?
        {
            StageOutcome::Staged {
                generation_id,
                domains,
                users,
            } => println!(
                "identity generation staged: id={generation_id} domains={domains} users={users}"
            ),
            StageOutcome::AlreadyStaged { generation_id } => {
                println!("identity generation already staged: id={generation_id}")
            }
            StageOutcome::AlreadyActive { generation_id } => {
                println!("identity generation already active: id={generation_id}")
            }
        }
    }
    Ok(())
}
