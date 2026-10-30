//! Maintenance-only staging and explicit initial activation of identities.
//! Private raw captures remain immutable; active replays never reset edits.

use crate::{
    identity_import::{IDENTITY_CAPTURE_LOCK, ImportError, match_existing_capture},
    webauthn_projection,
};
use mailtron_legacy::{capture::CaptureLimits, identity_projection::PreparedIdentityProjection};
use sqlx::{
    ConnectOptions, Connection, PgConnection, Postgres, Row, Transaction,
    postgres::PgConnectOptions,
};
use std::{fmt, time::Duration};
use tokio::time::{Instant, timeout, timeout_at};
#[path = "identity_projection_codec.rs"]
mod codec;
#[path = "identity_projection_rows.rs"]
mod rows;

/// Capture, mapping and query buffers have separate bounds. max_mapping_bytes
/// charges encoded mapping capacity plus its temporary sort-index capacity;
/// caller-owned input, allocator overhead and process RSS are excluded. SQLx
/// parameter buffers additionally hold at most batch_rows prepared records.
#[derive(Clone, Copy)]
pub struct StageLimits {
    pub capture: CaptureLimits,
    pub max_mapping_bytes: usize,
    pub batch_rows: usize,
    pub transaction_timeout: Duration,
}
impl Default for StageLimits {
    fn default() -> Self {
        Self {
            capture: CaptureLimits::default(),
            max_mapping_bytes: 2 * 1024 * 1024,
            batch_rows: 128,
            transaction_timeout: Duration::from_secs(60),
        }
    }
}

/// Explicit bounded admission policy, not proof of filesystem permissions,
/// password correctness, Dovecot readiness or production compatibility.
/// This synthetic SQL-activation profile is not the observed Legacy policy:
/// its UID/GID bounds are explicit, whereas the current reference sets both to 8.
#[derive(Clone, Copy)]
pub struct ActivationPolicy<'a> {
    pub min_uid: i64,
    pub max_uid: i64,
    pub min_gid: i64,
    pub max_gid: i64,
    pub home_root: &'a str,
    pub allow_empty: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    Staged {
        generation_id: i64,
        domains: usize,
        users: usize,
    },
    AlreadyStaged {
        generation_id: i64,
    },
    AlreadyActive {
        generation_id: i64,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationOutcome {
    Activated { generation_id: i64, revision: i64 },
    AlreadyActive { generation_id: i64, revision: i64 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionStoreError {
    InvalidInput,
    InvalidConfiguration,
    LimitExceeded,
    CaptureNotFound,
    StorageContractMismatch,
    ReplayConflict,
    RevisionConflict,
    AlreadyInitialized,
    ActivationRejected,
    Database,
    Timeout,
    CommitOutcomeUnknown,
}
impl fmt::Display for ProjectionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "identity projection store failed: {self:?}")
    }
}
impl std::error::Error for ProjectionStoreError {}

/// Stage a complete projection of an already confirmed, exact raw capture.
/// No capture is created here. Active replay preserves later operational edits.
pub async fn stage_identity_projection(
    url: &str,
    source_key: &str,
    prepared: &PreparedIdentityProjection<'_>,
    limits: StageLimits,
) -> Result<StageOutcome, ProjectionStoreError> {
    match run(url, source_key, prepared, limits, None, None).await? {
        Outcome::Stage(value) => Ok(value),
        _ => Err(ProjectionStoreError::Database),
    }
}

/// Explicit first activation only. Repeat the original expected revision and
/// policy to resolve an uncertain commit; a different intent is a conflict.
/// NULL domains and orphan domains are preserved. This activates SQL views,
/// not an independently verified Dovecot/passkey/session service chain.
/// This legacy identity-only API does not require credentials. Maintenance CLI
/// activation uses `activate_initial_identity_generation_with_credentials`.
pub async fn activate_initial_identity_generation(
    url: &str,
    source_key: &str,
    prepared: &PreparedIdentityProjection<'_>,
    expected_revision: i64,
    policy: ActivationPolicy<'_>,
    limits: StageLimits,
) -> Result<ActivationOutcome, ProjectionStoreError> {
    match run(
        url,
        source_key,
        prepared,
        limits,
        Some((expected_revision, policy)),
        None,
    )
    .await?
    {
        Outcome::Activation(value) => Ok(value),
        _ => Err(ProjectionStoreError::Database),
    }
}

enum Outcome {
    Stage(StageOutcome),
    Activation(ActivationOutcome),
}

/// Activate a staged identity generation only with its explicitly staged
/// credential projection. Unlike identity-only activation, an empty credential
/// table must have its own validated mapping and stored completion marker.
pub async fn activate_initial_identity_generation_with_credentials(
    url: &str,
    source_key: &str,
    prepared: &PreparedIdentityProjection<'_>,
    credentials: &mailtron_legacy::webauthn_projection::PreparedWebauthnProjection<'_>,
    expected_revision: i64,
    policy: ActivationPolicy<'_>,
    limits: StageLimits,
) -> Result<ActivationOutcome, ProjectionStoreError> {
    match run(
        url,
        source_key,
        prepared,
        limits,
        Some((expected_revision, policy)),
        Some(credentials),
    )
    .await?
    {
        Outcome::Activation(value) => Ok(value),
        _ => Err(ProjectionStoreError::Database),
    }
}

/// One owned connection per operation, never returned to a pool. Preparation
/// precedes the separately bounded connection; the shared transaction deadline
/// includes history, lock, all reads/writes and COMMIT. The trusted schema owner
/// is outside this integrity boundary; ledger/markers do not attest all DDL.
async fn run(
    url: &str,
    source: &str,
    prepared: &PreparedIdentityProjection<'_>,
    limits: StageLimits,
    activation: Option<(i64, ActivationPolicy<'_>)>,
    credentials: Option<&mailtron_legacy::webauthn_projection::PreparedWebauthnProjection<'_>>,
) -> Result<Outcome, ProjectionStoreError> {
    validate_input(source, limits)?;
    let material = codec::prepare(prepared, limits)?;
    // The two separately bounded preparations may coexist; these are not a
    // combined RSS limit. Both full captures are checked against one import.
    let credential_material = credentials
        .map(|p| webauthn_projection::prepare(p, limits))
        .transpose()?;
    let intent = if let Some((revision, policy)) = activation {
        if revision <= 0 {
            return Err(ProjectionStoreError::InvalidInput);
        }
        validate_admission(prepared, policy)?;
        // Policy paths are at most 4096 bytes. This separate fixed buffer is
        // additional to max_mapping_bytes and the capture allocation budget.
        Some(if let Some(material) = &credential_material {
            codec::credential_activation_intent(
                revision,
                policy,
                material.mapping(),
                limits.max_mapping_bytes,
            )?
        } else {
            codec::activation_intent(revision, policy, 5120)?
        })
    } else {
        None
    };
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| ProjectionStoreError::InvalidConfiguration)?
        .options([
            ("search_path", "mailtron,pg_catalog"),
            ("statement_timeout", "30000"),
            ("lock_timeout", "10000"),
        ])
        .disable_statement_logging();
    let mut connection = timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| ProjectionStoreError::Timeout)?
        .map_err(|_| ProjectionStoreError::Database)?;
    let deadline = Instant::now() + limits.transaction_timeout;
    let before_commit = timeout_at(deadline, async {
        let mut tx = connection
            .begin()
            .await
            .map_err(|_| ProjectionStoreError::Database)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await
            .map_err(|_| ProjectionStoreError::Database)?;
        crate::migration::validate_projection_history(&mut tx)
            .await
            .map_err(|_| ProjectionStoreError::StorageContractMismatch)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(IDENTITY_CAPTURE_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|_| ProjectionStoreError::Database)?;
        let import = match_existing_capture(
            &mut tx,
            source,
            &material.capture,
            material.tables,
            material.rows,
            limits.batch_rows,
        )
        .await
        .map_err(capture_error)?
        .ok_or(ProjectionStoreError::CaptureNotFound)?;
        if let (Some(credentials), Some(material)) = (credentials, &credential_material) {
            webauthn_projection::validate_activation(
                &mut tx,
                source,
                import,
                credentials,
                material,
                limits.batch_rows,
            )
            .await?;
        }
        let outcome = store(
            &mut tx,
            prepared,
            &material,
            import,
            limits.batch_rows,
            activation.map(|(revision, _)| revision),
            intent.as_deref(),
        )
        .await?;
        Ok::<_, ProjectionStoreError>((tx, outcome))
    })
    .await;
    let (tx, outcome) = match before_commit {
        Ok(value) => value?,
        Err(_) => return Err(ProjectionStoreError::Timeout),
    };
    if Instant::now() >= deadline {
        drop(tx);
        return Err(ProjectionStoreError::Timeout);
    }
    match timeout_at(deadline, tx.commit()).await {
        Ok(Ok(())) => Ok(outcome),
        _ => Err(ProjectionStoreError::CommitOutcomeUnknown),
    }
}

fn capture_error(error: ImportError) -> ProjectionStoreError {
    match error {
        ImportError::ReplayConflict => ProjectionStoreError::ReplayConflict,
        ImportError::LimitExceeded => ProjectionStoreError::LimitExceeded,
        ImportError::StorageContractMismatch => ProjectionStoreError::StorageContractMismatch,
        ImportError::InvalidInput => ProjectionStoreError::InvalidInput,
        ImportError::InvalidConfiguration => ProjectionStoreError::InvalidConfiguration,
        ImportError::Timeout => ProjectionStoreError::Timeout,
        ImportError::CommitOutcomeUnknown => ProjectionStoreError::CommitOutcomeUnknown,
        ImportError::Database => ProjectionStoreError::Database,
    }
}

#[allow(clippy::too_many_arguments)]
async fn store(
    tx: &mut Transaction<'_, Postgres>,
    prepared: &PreparedIdentityProjection<'_>,
    material: &codec::Material,
    import: i64,
    batch: usize,
    expected_revision: Option<i64>,
    intent: Option<&[u8]>,
) -> Result<Outcome, ProjectionStoreError> {
    use ProjectionStoreError as Error;
    let domains = codec::integer(prepared.domains().len())?;
    let users = codec::integer(prepared.users().len())?;
    // Only bounded IDs/booleans/counts leave PostgreSQL, never stored bytea or
    // text values. Equality compares full mapping bytes, not a hash substitute.
    let existing=sqlx::query("SELECT id, COALESCE(mapping=$2 AND projection_version=1 AND domain_count=$3 AND user_count=$4,false) AS exact, status='active' AS active, status='staged' AS staged FROM mailtron.identity_generations WHERE import_id=$1 FOR UPDATE")
        .bind(import).bind(material.mapping.as_slice()).bind(domains).bind(users)
        .fetch_optional(&mut **tx).await.map_err(|_|Error::Database)?;
    let singleton=sqlx::query("SELECT generation_id,revision,COALESCE(activation_intent=$1,false) AS exact_intent,activation_intent IS NULL AS empty_intent FROM mailtron.identity_activation WHERE singleton FOR UPDATE")
        .bind(intent).fetch_optional(&mut **tx).await.map_err(|_|Error::Database)?
        .ok_or(Error::StorageContractMismatch)?;
    let active: Option<i64> = singleton
        .try_get("generation_id")
        .map_err(|_| Error::Database)?;
    let revision: i64 = singleton.try_get("revision").map_err(|_| Error::Database)?;
    let empty_intent: bool = singleton
        .try_get("empty_intent")
        .map_err(|_| Error::Database)?;
    if revision <= 0 || active.is_none() != empty_intent {
        return Err(Error::ReplayConflict);
    }
    let Some(existing) = existing else {
        if expected_revision.is_some() {
            return Err(Error::InvalidInput);
        }
        let generation:i64=sqlx::query_scalar("INSERT INTO mailtron.identity_generations(import_id,mapping,projection_version,domain_count,user_count,status) VALUES($1,$2,1,$3,$4,'staged') RETURNING id")
            .bind(import).bind(material.mapping.as_slice()).bind(domains).bind(users)
            .fetch_one(&mut **tx).await.map_err(|_|Error::Database)?;
        rows::rows(tx, prepared, material, generation, import, batch, false).await?;
        return Ok(Outcome::Stage(StageOutcome::Staged {
            generation_id: generation,
            domains: prepared.domains().len(),
            users: prepared.users().len(),
        }));
    };
    let generation: i64 = existing.try_get("id").map_err(|_| Error::Database)?;
    let exact: bool = existing.try_get("exact").map_err(|_| Error::Database)?;
    let is_active: bool = existing.try_get("active").map_err(|_| Error::Database)?;
    let is_staged: bool = existing.try_get("staged").map_err(|_| Error::Database)?;
    if !exact || (!is_active && !is_staged) || (is_active != (active == Some(generation))) {
        return Err(Error::ReplayConflict);
    }
    if is_active {
        // Current operational rows/revisions may legitimately have changed.
        // Replaying immutable origin must never compare or reset those rows.
        if expected_revision.is_some() {
            if !singleton
                .try_get::<bool, _>("exact_intent")
                .map_err(|_| Error::Database)?
            {
                return Err(Error::ReplayConflict);
            }
            return Ok(Outcome::Activation(ActivationOutcome::AlreadyActive {
                generation_id: generation,
                revision,
            }));
        }
        return Ok(Outcome::Stage(StageOutcome::AlreadyActive {
            generation_id: generation,
        }));
    }
    if expected_revision.is_some() && active.is_some() {
        return Err(Error::AlreadyInitialized);
    }
    rows::rows(tx, prepared, material, generation, import, batch, true).await?;
    let Some(expected_revision) = expected_revision else {
        return Ok(Outcome::Stage(StageOutcome::AlreadyStaged {
            generation_id: generation,
        }));
    };
    if revision != expected_revision || revision == i64::MAX {
        return Err(Error::RevisionConflict);
    }
    let next:i64=sqlx::query_scalar("UPDATE mailtron.identity_activation SET generation_id=$1,revision=revision+1,activation_intent=$2 WHERE singleton AND generation_id IS NULL AND revision=$3 RETURNING revision")
        .bind(generation).bind(intent).bind(expected_revision).fetch_optional(&mut **tx).await.map_err(|_|Error::Database)?
        .ok_or(Error::RevisionConflict)?;
    let changed = sqlx::query(
        "UPDATE mailtron.identity_generations SET status='active' WHERE id=$1 AND status='staged'",
    )
    .bind(generation)
    .execute(&mut **tx)
    .await
    .map_err(|_| Error::Database)?;
    if changed.rows_affected() != 1 {
        return Err(Error::ReplayConflict);
    }
    Ok(Outcome::Activation(ActivationOutcome::Activated {
        generation_id: generation,
        revision: next,
    }))
}

fn login_token(value: &str, allow_at: bool) -> bool {
    !value.is_empty()
        && value.len() <= 320
        && !value.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\')
                || (!allow_at && c == '@')
        })
}
fn validate_admission(
    prepared: &PreparedIdentityProjection<'_>,
    policy: ActivationPolicy<'_>,
) -> Result<(), ProjectionStoreError> {
    let range = |min: i64, max: i64| min >= 0 && min <= max && max < i64::from(u32::MAX);
    if !range(policy.min_uid, policy.max_uid)
        || !range(policy.min_gid, policy.max_gid)
        || !normalized_absolute_path(policy.home_root)
    {
        return Err(ProjectionStoreError::ActivationRejected);
    }
    if !policy.allow_empty && (prepared.domains().is_empty() || prepared.users().is_empty()) {
        return Err(ProjectionStoreError::ActivationRejected);
    }
    if prepared
        .domains()
        .iter()
        .any(|d| !login_token(d.name, false))
    {
        return Err(ProjectionStoreError::ActivationRejected);
    }
    for row in prepared.users() {
        let gid = row.gid.unwrap_or(8);
        if !(policy.min_uid..=policy.max_uid).contains(&row.uid)
            || !(policy.min_gid..=policy.max_gid).contains(&gid)
            || !admitted_home(row.home, policy.home_root)
            || !admitted_hash(row.password)
            || !admitted_quota(row.quota_legacy)
            || !login_token(row.address, true)
            || !login_token(row.username, false)
            || row
                .domain_name
                .is_some_and(|domain| !login_token(domain, false))
        {
            return Err(ProjectionStoreError::ActivationRejected);
        }
    }
    Ok(())
}

fn validate_input(source_key: &str, limits: StageLimits) -> Result<(), ProjectionStoreError> {
    if !(1..=256).contains(&limits.batch_rows)
        || limits.transaction_timeout.is_zero()
        || limits.transaction_timeout > Duration::from_secs(60)
    {
        return Err(ProjectionStoreError::InvalidConfiguration);
    }
    if source_key.is_empty()
        || source_key.len() > 256
        || !source_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(ProjectionStoreError::InvalidInput);
    }
    Ok(())
}

fn admitted_hash(hash: &str) -> bool {
    if hash.len() > 160 {
        return false;
    }
    let hash = hash.strip_prefix("{SHA512-CRYPT}").unwrap_or(hash);
    let Some(body) = hash.strip_prefix("$6$") else {
        return false;
    };
    let body = if let Some(rounds) = body.strip_prefix("rounds=") {
        let Some((digits, body)) = rounds.split_once('$') else {
            return false;
        };
        if digits.is_empty() || digits.len() > 7 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(rounds) = digits.parse::<u32>() else {
            return false;
        };
        if !(1000..=1_000_000).contains(&rounds) {
            return false;
        }
        body
    } else {
        body
    };
    let Some((salt, checksum)) = body.split_once('$') else {
        return false;
    };
    let crypt_char = |b: u8| b.is_ascii_alphanumeric() || b"./".contains(&b);
    salt.len() <= 16
        && salt.bytes().all(crypt_char)
        && checksum.len() == 86
        && checksum.bytes().all(crypt_char)
        && checksum
            .as_bytes()
            .last()
            .is_some_and(|b| b"./01".contains(b))
}
fn normalized_absolute_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && path.starts_with('/')
        && !path.bytes().any(|b| b.is_ascii_control() || b == b'\\')
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."))
}
fn admitted_home(home: &str, root: &str) -> bool {
    normalized_absolute_path(root)
        && normalized_absolute_path(home)
        && home != root
        && (root == "/"
            || home
                .strip_prefix(root)
                .is_some_and(|suffix| suffix.starts_with('/')))
}
fn admitted_quota(quota: Option<&str>) -> bool {
    quota.is_none_or(|value| {
        !value.is_empty()
            && value.len() <= 20
            && value.bytes().all(|b| b.is_ascii_digit())
            && value.parse::<u64>().is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_input_contract() {
        assert_eq!(validate_input("source-1", StageLimits::default()), Ok(()));
        for key in ["", "a/b", "a b", "é", "a\0b"] {
            assert_eq!(
                validate_input(key, StageLimits::default()),
                Err(ProjectionStoreError::InvalidInput)
            );
        }
        assert_eq!(
            validate_input(
                "good",
                StageLimits {
                    batch_rows: 0,
                    ..StageLimits::default()
                }
            ),
            Err(ProjectionStoreError::InvalidConfiguration)
        );
        assert_eq!(
            validate_input(
                "good",
                StageLimits {
                    batch_rows: 257,
                    ..StageLimits::default()
                }
            ),
            Err(ProjectionStoreError::InvalidConfiguration)
        );
        assert_eq!(
            validate_input(
                "good",
                StageLimits {
                    transaction_timeout: Duration::from_secs(61),
                    ..StageLimits::default()
                }
            ),
            Err(ProjectionStoreError::InvalidConfiguration)
        );
    }
    #[test]
    fn hash_syntax_and_work_are_bounded_without_verifying_passwords() {
        let checksum = ".".repeat(86);
        assert!(admitted_hash(&format!("$6$salt${checksum}")));
        assert!(admitted_hash(&format!(
            "{{SHA512-CRYPT}}$6$rounds=1000$salt${checksum}"
        )));
        for hash in [
            format!("$6$rounds=999$salt${checksum}"),
            format!("$6$rounds=1000001$salt${checksum}"),
            format!("$6$rounds=999999999999999999999999999999$salt${checksum}"),
            format!("$6$too-long-salt-value${checksum}"),
            format!("$5$salt${checksum}"),
            format!(" $6$salt${checksum}"),
            "$6$salt$short".into(),
        ] {
            assert!(!admitted_hash(&hash));
        }
    }
    #[test]
    fn home_and_quota_admission_are_explicit_and_non_normalizing() {
        assert!(admitted_home("/mail/u", "/mail"));
        for home in [
            "/mail",
            "/mailbox/u",
            "/mail/../u",
            "/mail//u",
            "/mail/./u",
            "/mail/u/",
            "relative",
            "/mail/u\n",
            "/mail/a\\b",
        ] {
            assert!(!admitted_home(home, "/mail"));
        }
        assert!(admitted_quota(None));
        assert!(admitted_quota(Some("0000")));
        assert!(admitted_quota(Some("18446744073709551615")));
        for quota in ["", " 0", "-1", "18446744073709551616", "1B", "١"] {
            assert!(!admitted_quota(Some(quota)));
        }
    }
}
