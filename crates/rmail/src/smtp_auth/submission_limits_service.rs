//! Actual pre-DATA sending limits for the private acknowledged AUTH origin.
//! An Allowed observation neither reserves counters nor authorizes DATA/queue.
use super::submission_limits::{Gate, guard_blocks, numeric_gate};
use super::{CredentialSource, SmtpAuthGrant, SmtpAuthenticator, SubmissionLimitError};
use crate::authority_guard;
use crate::submission::AuthenticatedSubmissionOrigin;
use crate::submission_relay_limits::{
    RelayGate, RelayIdentifier, RelayRule, evaluate_relay, used_from_counter,
};
use sqlx::{Connection, PgConnection, Postgres, Row, Transaction};
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmissionLimitDecision {
    Allowed,
    DeniedBox,
    DeniedDomain,
}

/// Relay-aware verdict. The existing [`SubmissionLimitDecision`] is left
/// untouched because the submission data path matches it exhaustively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmissionLimitVerdict {
    Allowed,
    DeniedBox,
    DeniedDomain,
    DeniedRelay,
}

impl SubmissionLimitVerdict {
    fn decision(self) -> Option<SubmissionLimitDecision> {
        match self {
            Self::Allowed => Some(SubmissionLimitDecision::Allowed),
            Self::DeniedBox => Some(SubmissionLimitDecision::DeniedBox),
            Self::DeniedDomain => Some(SubmissionLimitDecision::DeniedDomain),
            Self::DeniedRelay => None,
        }
    }
}

/// Who is being limited: the old core's live AUTH origin, or a plain grant
/// held by the shared submission session (revalidated by the caller).
pub(crate) trait LimitSubject: Send + Sync {
    fn grant(&self) -> &SmtpAuthGrant;
    fn is_live(&self) -> bool;
}

impl LimitSubject for AuthenticatedSubmissionOrigin {
    fn grant(&self) -> &SmtpAuthGrant {
        AuthenticatedSubmissionOrigin::grant(self)
    }
    fn is_live(&self) -> bool {
        AuthenticatedSubmissionOrigin::is_live(self)
    }
}

impl<T: LimitSubject + ?Sized> LimitSubject for Arc<T> {
    fn grant(&self) -> &SmtpAuthGrant {
        (**self).grant()
    }
    fn is_live(&self) -> bool {
        (**self).is_live()
    }
}

impl LimitSubject for SmtpAuthGrant {
    fn grant(&self) -> &SmtpAuthGrant {
        self
    }
    fn is_live(&self) -> bool {
        true
    }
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
        origin: &dyn LimitSubject,
        recipients: usize,
    ) -> Result<SubmissionLimitDecision, SubmissionLimitError> {
        match self
            .inspect_submission_limits_relay(origin, recipients, None)
            .await?
            .decision()
        {
            Some(decision) => Ok(decision),
            None => Err(SubmissionLimitError::InvalidState),
        }
    }

    /// Relay-aware variant. `relay` must be the exact transport/route
    /// identifier supplied by the caller; this method never infers one.
    pub(crate) async fn inspect_submission_limits_relay(
        &self,
        origin: &dyn LimitSubject,
        recipients: usize,
        relay: Option<&RelayIdentifier>,
    ) -> Result<SubmissionLimitVerdict, SubmissionLimitError> {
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
                 FROM rmail.smtp_submission_limits_settings p WHERE singleton"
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
            let verdict = if check_scope(&mut tx, origin, &grant.address, domain,
                false, &policy, recipients).await? {
                SubmissionLimitVerdict::DeniedBox
            } else if let Some(domain) = domain {
                if check_scope(&mut tx, origin, domain, None, true,
                    &policy, recipients).await? {
                    SubmissionLimitVerdict::DeniedDomain
                } else if let Some(relay) = relay {
                    if check_relay(&mut tx, origin, &grant.address, relay,
                        &policy, recipients).await? {
                        SubmissionLimitVerdict::DeniedRelay
                    } else { SubmissionLimitVerdict::Allowed }
                } else { SubmissionLimitVerdict::Allowed }
            } else if let Some(relay) = relay {
                if check_relay(&mut tx, origin, &grant.address, relay,
                    &policy, recipients).await? {
                    SubmissionLimitVerdict::DeniedRelay
                } else { SubmissionLimitVerdict::Allowed }
            } else { SubmissionLimitVerdict::Allowed };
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
            Ok(verdict)
        }).await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

/// Grant-level API for the shared submission session (`rmail::submit`).
impl SmtpAuthenticator {
    /// Box/domain day-limit verdict for `recipients` accepted RCPTs.
    /// `Ok(None)` when no enabled limits profile exists.
    pub(crate) async fn submission_limit(
        &self,
        grant: &SmtpAuthGrant,
        recipients: usize,
    ) -> Result<Option<SubmissionLimitDecision>, SubmissionLimitError> {
        match self
            .inspect_submission_limits_relay(grant, recipients, None)
            .await
        {
            Ok(verdict) => verdict
                .decision()
                .map(Some)
                .ok_or(SubmissionLimitError::InvalidState),
            Err(SubmissionLimitError::MissingPolicy | SubmissionLimitError::InvalidPolicy) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Charge the box and domain day counters after a message was queued.
    /// A missing or disabled profile charges nothing.
    pub(crate) async fn charge_submission(
        &self,
        grant: &SmtpAuthGrant,
        recipients: usize,
    ) -> Result<(), SubmissionLimitError> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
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
            let mut connection = PgConnection::connect_with(&self.options)
                .await
                .map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection)
                .await
                .map_err(db_error)?;
            let settings = sqlx::query(
                "SELECT enabled,timezone,policy_version
                 FROM rmail.smtp_submission_limits_settings WHERE singleton",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
            let Some(settings) = settings else {
                return Ok(());
            };
            let enabled: bool = settings.try_get("enabled").map_err(db_error)?;
            if !enabled {
                return Ok(());
            }
            let timezone: String = settings.try_get("timezone").map_err(db_error)?;
            let version: i64 = settings.try_get("policy_version").map_err(db_error)?;
            let amount = i64::try_from(recipients).map_err(|_| SubmissionLimitError::Resource)?;
            let mut targets = vec![grant.address.clone()];
            if let Some(domain) = grant.address.split('@').nth(1) {
                targets.push(format!("@{domain}"));
            }
            for target in targets {
                let _: i64 =
                    sqlx::query_scalar("SELECT rmail.smtp_submission_counter_charge($1,$2,$3,$4)")
                        .bind(version)
                        .bind(&timezone)
                        .bind(target)
                        .bind(amount)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(db_error)?;
            }
            commit_started = true;
            tx.commit()
                .await
                .map_err(|_| SubmissionLimitError::CommitOutcomeUnknown)?;
            Ok(())
        })
        .await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

/// Charge accepted RCPT recipients against the relay day counter.
///
/// The caller invokes this only after the SMTP hook accepted the recipients.
/// It is separate from [`SmtpAuthenticator::inspect_submission_limits_relay`]
/// because an Allowed inspection neither reserves counters nor authorizes
/// DATA/queue. The SQL function re-validates the profile, advisory lock and
/// storage budget.
impl SmtpAuthenticator {
    // shortcut: no RCPT hook calls this yet; remove the allow once relay charging is wired.
    #[allow(dead_code)]
    pub(crate) async fn charge_relay_recipients(
        &self,
        origin: &dyn LimitSubject,
        relay: &RelayIdentifier,
        recipients: usize,
    ) -> Result<(), SubmissionLimitError> {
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
            let mut connection = PgConnection::connect_with(&self.options)
                .await
                .map_err(db_error)?;
            let mut tx = authority_guard::begin_writer(&mut connection)
                .await
                .map_err(db_error)?;
            require_live(origin)?;
            require_current(&mut tx, grant).await?;
            require_live(origin)?;
            let settings = sqlx::query(
                "SELECT enabled,timezone,policy_version
                 FROM rmail.smtp_submission_limits_settings WHERE singleton",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?
            .ok_or(SubmissionLimitError::MissingPolicy)?;
            let enabled: bool = settings.try_get("enabled").map_err(db_error)?;
            let timezone: String = settings.try_get("timezone").map_err(db_error)?;
            let version: i64 = settings.try_get("policy_version").map_err(db_error)?;
            if !enabled || timezone.is_empty() || timezone.len() > 128 || version <= 0 {
                return Err(SubmissionLimitError::InvalidPolicy);
            }
            require_live(origin)?;
            let amount = i64::try_from(recipients).map_err(|_| SubmissionLimitError::Resource)?;
            let _: i64 = sqlx::query_scalar(
                "SELECT rmail.smtp_submission_relay_counter_charge($1,$2,$3,$4)",
            )
            .bind(version)
            .bind(&timezone)
            .bind(relay.as_str())
            .bind(amount)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
            require_current(&mut tx, grant).await?;
            require_live(origin)?;
            commit_started = true;
            tx.commit()
                .await
                .map_err(|_| SubmissionLimitError::CommitOutcomeUnknown)?;
            require_live(origin)?;
            Ok(())
        })
        .await;
        match result {
            Ok(result) => result,
            Err(_) if commit_started => Err(SubmissionLimitError::CommitOutcomeUnknown),
            Err(_) => Err(SubmissionLimitError::Timeout),
        }
    }
}

/// true means the exact Source relay denial.
async fn check_relay(
    tx: &mut Transaction<'_, Postgres>,
    origin: &dyn LimitSubject,
    selector: &str,
    relay: &RelayIdentifier,
    policy: &Policy<'_>,
    recipients: usize,
) -> Result<bool, SubmissionLimitError> {
    // Same semantics as box/domain: a block written by an earlier relay hit
    // (guard|relay|<id>) denies until it expires or is cleared.
    let guard_key = format!("guard|relay|{}", relay.as_str());
    if guard_denies(tx, origin, &guard_key, policy).await? {
        return Ok(true);
    }
    let row = sqlx::query(
        "SELECT identifier,day_limit,block,notify_admin
         FROM rmail.smtp_submission_relay_limits_settings
         WHERE identifier=$1 OR identifier='*'
         ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1",
    )
    .bind(relay.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    require_live(origin)?;
    let Some(row) = row else {
        return Ok(false);
    };
    let rule = RelayRule {
        identifier: row.try_get("identifier").map_err(db_error)?,
        day_limit: row.try_get("day_limit").map_err(db_error)?,
        block: row.try_get("block").map_err(db_error)?,
        notify_admin: row.try_get("notify_admin").map_err(db_error)?,
    };
    // Relay counters live in their own key namespace so a relay identifier can
    // never collide with a mailbox address or `@domain` key.
    let counter: Option<Vec<u8>> = sqlx::query_scalar(
        "WITH stamp AS MATERIALIZED (
             SELECT to_char(clock_timestamp() AT TIME ZONE $2,'YYYYMMDD') AS day
         ) SELECT c.raw_value FROM stamp
         JOIN rmail.smtp_submission_counters_state c
         ON c.counter_key='limit|relay|'||$1||'|'||stamp.day
         WHERE c.expires_at IS NULL OR c.expires_at>clock_timestamp()",
    )
    .bind(relay.as_str())
    .bind(policy.timezone)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    require_live(origin)?;
    let used =
        used_from_counter(counter.as_deref()).map_err(|_| SubmissionLimitError::InvalidState)?;
    let recipients = u32::try_from(recipients).map_err(|_| SubmissionLimitError::Resource)?;
    match evaluate_relay(&rule, used, recipients).map_err(|_| SubmissionLimitError::InvalidState)? {
        RelayGate::Allow => Ok(false),
        // Same as box/domain Gate::EarlyReject: deny before block/notice.
        RelayGate::Deny {
            multi_recipient: true,
        } => Ok(true),
        RelayGate::Deny {
            multi_recipient: false,
        } => {
            let comment = format!("Hit relay/{} limit", rule.identifier);
            let _: bool = sqlx::query_scalar(
                "SELECT rmail.smtp_submission_limit_effect($1,$2,$3,'relay',$4,$5,$6,$7,false,false)",
            )
            .bind(policy.version)
            .bind(selector)
            .bind(relay.as_str())
            .bind(rule.block)
            .bind(Option::<&str>::None)
            .bind(comment)
            .bind(rule.notify_admin)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_error)?;
            require_live(origin)?;
            Ok(true)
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
        "SELECT EXISTS(SELECT 1 FROM rmail.identity_smtp_credentials c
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

fn require_live(origin: &dyn LimitSubject) -> Result<(), SubmissionLimitError> {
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
    origin: &dyn LimitSubject,
    identifier: &str,
    box_domain: Option<&str>,
    domain: bool,
    policy: &Policy<'_>,
    recipients: usize,
) -> Result<bool, SubmissionLimitError> {
    // Keep Source's asymmetric domain keys: read guard|domain here, while an
    // automatic domain block below writes guard|@domain.
    if guard_denies(tx, origin, &format!("guard|{identifier}"), policy).await? {
        return Ok(true);
    }
    let rule =
        if domain {
            sqlx::query(
            "SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,false AS notify_box
             FROM rmail.smtp_submission_domain_limits_settings WHERE identifier=$1 OR identifier='*'
             ORDER BY CASE WHEN identifier=$1 THEN 0 ELSE 1 END LIMIT 1"
        ).bind(identifier).fetch_optional(&mut **tx).await.map_err(db_error)?
        } else {
            let wildcard = box_domain.map(|value| format!("*@{value}"));
            sqlx::query(
                "SELECT identifier,day_limit,block,notify_admin,notify_domain_admin,notify_box
             FROM rmail.smtp_submission_box_limits_settings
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
         JOIN rmail.smtp_submission_counters_state c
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
                "SELECT rmail.smtp_submission_limit_effect($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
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

/// true when an active unexpired guard blocks this key; records the hit.
async fn guard_denies(
    tx: &mut Transaction<'_, Postgres>,
    origin: &dyn LimitSubject,
    guard_key: &str,
    policy: &Policy<'_>,
) -> Result<bool, SubmissionLimitError> {
    require_live(origin)?;
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT fields_json FROM rmail.smtp_submission_guards_state
         WHERE guard_key=$1 AND (expires_at IS NULL OR expires_at>clock_timestamp())",
    )
    .bind(guard_key)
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
            sqlx::query("SELECT rmail.smtp_submission_guard_hit($1,$2)")
                .bind(guard_key)
                .bind(policy.version)
                .execute(&mut **tx)
                .await
                .map_err(db_error)?;
            require_live(origin)?;
            return Ok(true);
        }
    }
    Ok(false)
}
