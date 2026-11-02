//! Actual pre-DATA sending limits for the private acknowledged AUTH origin.
//! An Allowed observation neither reserves counters nor authorizes DATA/queue.
use super::submission_limits::{Gate, guard_blocks, numeric_gate};
use super::{CredentialSource, SmtpAuthGrant, SmtpAuthenticator, SubmissionLimitError};
use crate::{authority_guard, submission::AuthenticatedSubmissionOrigin};
use sqlx::{Connection, PgConnection, Postgres, Row, Transaction};
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmissionLimitDecision {
    Allowed,
    DeniedBox,
    DeniedDomain,
}

struct Policy<'a> {
    timezone: &'a str,
    version: i64,
}

impl SmtpAuthenticator {
    /// Called with the SAME owner's ordered accepted RCPT command count,
    /// including duplicates. Do not pass expanded delivery target counts here.
    pub(crate) async fn inspect_submission_limits(
        &self,
        origin: &AuthenticatedSubmissionOrigin,
        recipients: usize,
    ) -> Result<SubmissionLimitDecision, SubmissionLimitError> {
        let grant = origin.grant();
        if !origin.is_live() || !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(SubmissionLimitError::InvalidOrigin);
        }
        if !(1..=4096).contains(&recipients) {
            return Err(SubmissionLimitError::Resource);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SubmissionLimitError::Busy)?;
        let mut commit_started = false;
        let result = timeout_at(deadline, async {
            // Dedicated connection: cancellation never returns a possibly
            // committing transaction to a shared pool.
            let mut connection = PgConnection::connect_with(&self.options).await.map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection).await.map_err(db_error)?;
            require_live(origin)?;
            // A pre-lock revalidate on another connection cannot replace
            // this fresh check after the actual common writer wait.
            require_current(&mut tx, grant).await?;
            require_live(origin)?;
            let settings = sqlx::query(
                "SELECT enabled,profile,source_key,timezone,policy_version,
                 EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names n WHERE n.name=p.timezone) AS valid_zone
                 FROM mailtron.smtp_submission_limits_settings p WHERE singleton"
            ).fetch_optional(&mut *tx).await.map_err(db_error)?
                .ok_or(SubmissionLimitError::MissingPolicy)?;
            let enabled: bool = settings.try_get("enabled").map_err(db_error)?;
            let profile: String = settings.try_get("profile").map_err(db_error)?;
            let source: String = settings.try_get("source_key").map_err(db_error)?;
            let timezone: String = settings.try_get("timezone").map_err(db_error)?;
            let version: i64 = settings.try_get("policy_version").map_err(db_error)?;
            let valid_zone: bool = settings.try_get("valid_zone").map_err(db_error)?;
            if !enabled || profile != "LegacySubmissionLimitsV1" || source.is_empty()
                || source.len()>256 || timezone.is_empty() || timezone.len()>128
                || version<=0 || !valid_zone {
                return Err(SubmissionLimitError::InvalidPolicy);
            }
            require_live(origin)?;
            let domain = grant.address.split('@').nth(1);
            let policy = Policy { timezone: &timezone, version };
            let decision = if check_scope(&mut tx, origin, &grant.address, domain,
                false, &policy, recipients).await? {
                SubmissionLimitDecision::DeniedBox
            } else if let Some(domain) = domain {
                if check_scope(&mut tx, origin, domain, None, true,
                    &policy, recipients).await? {
                    SubmissionLimitDecision::DeniedDomain
                } else { SubmissionLimitDecision::Allowed }
            } else { SubmissionLimitDecision::Allowed };
            require_live(origin)?;
            // The guard cannot stop session time expiry while a SQL operation
            // waits. Recheck on a fresh statement before committing effects.
            require_current(&mut tx, grant).await?;
            require_live(origin)?;
            commit_started = true;
            // Only a known successful COMMIT permits the final denial reply.
            // A lost commit response is explicitly unknown, never assumed safe
            // to replay or interpreted as a durable message receipt.
            tx.commit().await.map_err(|_| SubmissionLimitError::CommitOutcomeUnknown)?;
            require_live(origin)?;
            Ok(decision)
        }).await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

async fn require_current(
    tx: &mut Transaction<'_, Postgres>,
    grant: &SmtpAuthGrant,
) -> Result<(), SubmissionLimitError> {
    let (kind, id) = match grant.origin.source {
        CredentialSource::Main => ("main", None),
        CredentialSource::Session(id) => ("session", Some(id)),
    };
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mailtron.identity_smtp_credentials c
         WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3
         AND c.generation_auth_version=$4 AND c.activation_auth_version=$5
         AND c.credential_kind=$6 AND c.credential_id IS NOT DISTINCT FROM $7
         AND c.credential_auth_version=$8 AND c.disabled IS FALSE)",
    )
    .bind(&grant.address)
    .bind(grant.identity.generation_id)
    .bind(grant.identity.account_version)
    .bind(grant.identity.generation_version)
    .bind(grant.identity.activation_version)
    .bind(kind)
    .bind(id)
    .bind(grant.origin.version)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    if current {
        Ok(())
    } else {
        Err(SubmissionLimitError::InvalidOrigin)
    }
}

fn require_live(origin: &AuthenticatedSubmissionOrigin) -> Result<(), SubmissionLimitError> {
    if origin.is_live() {
        Ok(())
    } else {
        Err(SubmissionLimitError::InvalidOrigin)
    }
}

fn db_error(error: sqlx::Error) -> SubmissionLimitError {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("54000") => SubmissionLimitError::Resource,
        Some("22023" | "22003") => SubmissionLimitError::InvalidState,
        _ => SubmissionLimitError::Unavailable,
    }
}

/// true means the exact Source box/domain denial, false means this scope passed
/// or had no rule in the explicitly present, enabled, validated policy.
async fn check_scope(
    tx: &mut Transaction<'_, Postgres>,
    origin: &AuthenticatedSubmissionOrigin,
    identifier: &str,
    box_domain: Option<&str>,
    domain: bool,
    policy: &Policy<'_>,
    recipients: usize,
) -> Result<bool, SubmissionLimitError> {
    require_live(origin)?;
    // Keep Source's asymmetric domain keys: read guard|domain here, while an
    // automatic domain block below writes guard|@domain.
    let guard_key = format!("guard|{identifier}");
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT fields_json FROM mailtron.smtp_submission_guards_state
         WHERE guard_key=$1 AND (expires_at IS NULL OR expires_at>clock_timestamp())",
    )
    .bind(&guard_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    require_live(origin)?;
    if let Some(raw) = raw {
        if raw.len() > 65_536 {
            return Err(SubmissionLimitError::Resource);
        }
        let fields = serde_json::from_str(&raw).map_err(|_| SubmissionLimitError::InvalidState)?;
        if guard_blocks(&fields)? {
            sqlx::query("SELECT mailtron.smtp_submission_guard_hit($1,$2)")
                .bind(&guard_key)
                .bind(policy.version)
                .execute(&mut **tx)
                .await
                .map_err(db_error)?;
            require_live(origin)?;
            return Ok(true);
        }
    }
    let rule = if domain {
        sqlx::query(
            "SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,false AS notify_box
             FROM mailtron.smtp_submission_domain_limits_settings WHERE identifier=$1 OR identifier='*'
             ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1"
        ).bind(identifier).fetch_optional(&mut **tx).await.map_err(db_error)?
    } else {
        let wildcard = box_domain.map(|value| format!("*@{value}"));
        sqlx::query(
            "SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box
             FROM mailtron.smtp_submission_box_limits_settings
             WHERE identifier=$1 OR identifier=$2 OR identifier='*'
             ORDER BY CASE WHEN identifier=$1 THEN 0 WHEN identifier=$2 THEN 1 ELSE 2 END LIMIT 1",
        )
        .bind(identifier)
        .bind(wildcard)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?
    };
    require_live(origin)?;
    let Some(rule) = rule else {
        return Ok(false);
    };
    let target = if domain {
        format!("@{identifier}")
    } else {
        identifier.to_owned()
    };
    // clock_timestamp is deliberately evaluated for each actual scope, rather
    // than inventing a UTC/container-timezone fallback or reserving a day key.
    let counter: Option<Vec<u8>> = sqlx::query_scalar(
        "WITH stamp AS MATERIALIZED (
             SELECT to_char(clock_timestamp() AT TIME ZONE $2,'YYYYMMDD') AS day
         ) SELECT c.raw_value FROM stamp
         JOIN mailtron.smtp_submission_counters_state c
         ON c.counter_key='limit|'||$1||'|'||stamp.day
         WHERE c.expires_at IS NULL OR c.expires_at>clock_timestamp()",
    )
    .bind(&target)
    .bind(policy.timezone)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    require_live(origin)?;
    match numeric_gate(
        counter.as_deref(),
        rule.try_get("day_limit").map_err(db_error)?,
        recipients,
    )? {
        Gate::Pass => Ok(false),
        // Source returns before block/notice even when the selected rule has
        // automatic block enabled. Duplicate RCPT commands remain counted.
        Gate::EarlyReject => Ok(true),
        Gate::SingleReject => {
            let selector: String = rule.try_get("identifier").map_err(db_error)?;
            let block: bool = rule.try_get("block").map_err(db_error)?;
            let kind = if domain { "domain" } else { "box" };
            let label = if domain { "domain" } else { "account" };
            let comment = format!("Hit {label}/{selector} relay limit");
            let _: bool = sqlx::query_scalar(
                "SELECT mailtron.smtp_submission_limit_effect($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            )
            .bind(policy.version)
            .bind(selector)
            .bind(target)
            .bind(kind)
            .bind(block)
            // The current actor has no verified PTR observation. Missing
            // reverse stays NULL, never borrowed from client EHLO text.
            .bind(Option::<&str>::None)
            .bind(comment)
            .bind(rule.try_get::<bool, _>("notify_admin").map_err(db_error)?)
            .bind(
                rule.try_get::<bool, _>("notify_domain_admin")
                    .map_err(db_error)?,
            )
            .bind(rule.try_get::<bool, _>("notify_box").map_err(db_error)?)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_error)?;
            require_live(origin)?;
            Ok(true)
        }
    }
}
