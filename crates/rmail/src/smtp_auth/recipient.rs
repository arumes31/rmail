//! Bounded recipient observations over one real grant and one PostgreSQL snapshot.
//! This does not accept RCPT, authorize DATA, resolve SMTP relay credentials, or
//! commit a queue. Legacy swallowed errors and empty aliases fail explicitly.
use super::{CredentialOrigin, CredentialSource, GrantIdentity, SmtpAuthGrant, SmtpAuthenticator};
use crate::{
    envelope_address::{EnvelopeAddress, EnvelopeProfile, parse_envelope},
    sender_normalization::{javascript_lowercase, punycode_to_ascii},
    submission::{AuthenticatedSubmissionOrigin, SubmissionStamp},
};
use sqlx::{Connection, PgConnection, Row, ValueRef, postgres::PgRow};
use std::{
    future::Future,
    sync::{Arc, Weak},
};
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy, Debug)]
pub struct RecipientLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_queries: usize,
    pub max_targets: usize,
    pub max_text_bytes: usize,
    /// Monotonic allocation admission, including transient copies and SQL rows.
    /// Counting released allocations too makes this stricter than residency.
    pub max_allocation_bytes: usize,
    pub work_units: usize,
}
impl Default for RecipientLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_nodes: 1024,
            max_queries: 4096,
            max_targets: 128,
            max_text_bytes: 65536,
            max_allocation_bytes: 32 * 1024 * 1024,
            work_units: 128 * 1024 * 1024,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientError {
    InvalidLimits,
    InvalidGrant,
    MissingPolicy,
    PolicyDisabled,
    Unavailable,
    Timeout,
    Busy,
    LimitExceeded,
    InvalidExpansion,
    Cycle,
    EmptyExpansion,
}
impl std::fmt::Display for RecipientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "recipient observation: {self:?}")
    }
}
impl std::error::Error for RecipientError {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientRejection {
    DisabledDomain,
    UnknownUser,
    InternalOnly,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientTargetKind {
    LocalDomain,
    Remote,
    Discard,
    DmarcReports,
}

/// A target's domain classification, not proof of an existing deliverable box.
pub struct RecipientTarget {
    address: String,
    kind: RecipientTargetKind,
    mailbox_observed: Option<bool>,
    force_route_host: Option<String>,
}
impl RecipientTarget {
    pub fn address(&self) -> &str {
        &self.address
    }
    pub fn kind(&self) -> RecipientTargetKind {
        self.kind
    }
    pub fn mailbox_observed(&self) -> Option<bool> {
        self.mailbox_observed
    }
    /// Raw imported route evidence, not a validated host/port or relay secret.
    pub fn force_route_host(&self) -> Option<&str> {
        self.force_route_host.as_deref()
    }
}

pub enum RecipientResolution {
    /// This plugin's continuation; no final SMTP relay/acceptance decision.
    NotLocal,
    Rejected(RecipientRejection),
    Resolved(RecipientPlan),
}

/// Private construction binds this observation to its issuer and snapshot.
/// No Clone/Serialize/Debug and no constructor turns this into queue authority.
pub struct RecipientPlan {
    targets: Vec<RecipientTarget>,
    original_recipient: String,
    input_profile: EnvelopeProfile,
    policy_version: i64,
    routing_version: i64,
    source_key: String,
    issuer: Arc<()>,
    grant_address: String,
    identity: GrantIdentity,
    origin: CredentialOrigin,
    context: PlanContext,
}

enum PlanContext {
    Observed,
    Submission(Weak<SubmissionStamp>),
    Mx,
}

/// Relay derives from a real observation or the actual acknowledged AUTH
/// origin, or the MX receive context. Callers cannot supply an independent permission boolean.
enum RecipientContext<'a> {
    Observed(&'a SmtpAuthGrant),
    Submission(&'a AuthenticatedSubmissionOrigin),
    // shortcut: MX context is unfinished WIP (no constructor, grant-less plan
    // and generation-0 lookups unimplemented); finish before wiring a caller.
    #[allow(dead_code)]
    Mx {
        relay_allowed: bool,
    },
}
impl RecipientContext<'_> {
    fn grant(&self) -> Option<&SmtpAuthGrant> {
        match self {
            Self::Observed(grant) => Some(grant),
            Self::Submission(origin) => Some(origin.grant()),
            Self::Mx { .. } => None,
        }
    }

    fn is_live(&self) -> bool {
        match self {
            Self::Observed(_) => true,
            Self::Submission(origin) => origin.is_live(),
            Self::Mx { .. } => true,
        }
    }

    fn check_live(&self) -> Result<(), RecipientError> {
        if self.is_live() {
            Ok(())
        } else {
            Err(RecipientError::InvalidGrant)
        }
    }

    fn relay(&self, state: &Snapshot) -> bool {
        match self {
            Self::Observed(_) => state.relay,
            Self::Submission(_) => true,
            Self::Mx { relay_allowed } => *relay_allowed,
        }
    }

    fn plan_context(&self) -> PlanContext {
        match self {
            Self::Observed(_) => PlanContext::Observed,
            Self::Submission(origin) => PlanContext::Submission(origin.stamp()),
            Self::Mx { .. } => PlanContext::Mx,
        }
    }

    fn matches_plan(&self, plan: &PlanContext) -> bool {
        match (self, plan) {
            (Self::Observed(_), PlanContext::Observed) => true,
            (Self::Submission(origin), PlanContext::Submission(stamp)) => {
                origin.is_live()
                    && Weak::ptr_eq(stamp, &origin.stamp())
                    && stamp.upgrade().is_some_and(|stamp| stamp.is_live())
            }
            (Self::Mx { .. }, PlanContext::Mx) => true,
            _ => false,
        }
    }
}
impl RecipientPlan {
    pub fn targets(&self) -> &[RecipientTarget] {
        &self.targets
    }
    pub fn original_recipient(&self) -> &str {
        &self.original_recipient
    }
    pub fn input_profile(&self) -> EnvelopeProfile {
        self.input_profile
    }
    pub fn policy_version(&self) -> i64 {
        self.policy_version
    }
    pub fn routing_version(&self) -> i64 {
        self.routing_version
    }
    pub fn source_key(&self) -> &str {
        &self.source_key
    }
    /// Bounded failure semantics are explicit deviations from legacy swallowing.
    pub fn execution_profile(&self) -> &'static str {
        "LegacyRecipientBoundedV1"
    }
}

struct Budget {
    limits: RecipientLimits,
    deadline: Instant,
    allocated: usize,
    work: usize,
    queries: usize,
    nodes: usize,
    reserved: usize,
}
impl Budget {
    fn new(limits: RecipientLimits, deadline: Instant) -> Result<Self, RecipientError> {
        if !(1..=128).contains(&limits.max_depth)
            || !(1..=16384).contains(&limits.max_nodes)
            || !(1..=65536).contains(&limits.max_queries)
            || !(1..=4096).contains(&limits.max_targets)
            || !(1..=65536).contains(&limits.max_text_bytes)
            || !(1..=256 * 1024 * 1024).contains(&limits.max_allocation_bytes)
            || !(1..=1024 * 1024 * 1024).contains(&limits.work_units)
        {
            return Err(RecipientError::InvalidLimits);
        }
        Ok(Self {
            limits,
            deadline,
            allocated: 0,
            work: 0,
            queries: 0,
            nodes: 0,
            reserved: 0,
        })
    }
    fn checkpoint(&self) -> Result<(), RecipientError> {
        if Instant::now() >= self.deadline {
            Err(RecipientError::Timeout)
        } else {
            Ok(())
        }
    }
    fn charge(&mut self, allocation: usize, work: usize) -> Result<(), RecipientError> {
        self.checkpoint()?;
        self.allocated = self
            .allocated
            .checked_add(allocation)
            .ok_or(RecipientError::LimitExceeded)?;
        self.work = self
            .work
            .checked_add(work)
            .ok_or(RecipientError::LimitExceeded)?;
        if self.allocated.saturating_add(self.reserved) > self.limits.max_allocation_bytes
            || self.work > self.limits.work_units
        {
            return Err(RecipientError::LimitExceeded);
        }
        Ok(())
    }
    fn copy(&mut self, text: &str) -> Result<String, RecipientError> {
        if text.len() > self.limits.max_text_bytes {
            return Err(RecipientError::LimitExceeded);
        }
        self.charge(text.len() + 32, text.len() + 1)?;
        Ok(text.to_owned())
    }
    fn query(&mut self, max_payload: usize, max_rows: usize) -> Result<(), RecipientError> {
        self.queries += 1;
        if self.queries > self.limits.max_queries {
            return Err(RecipientError::LimitExceeded);
        }
        self.charge(0, 4096)?;
        // Admit the worst transient SQL wire/decode peak BEFORE transfer, but
        // do not bill unused capacity as past work/allocation on every query.
        // Only one query can be live on this owned connection.
        if self.reserved != 0 {
            return Err(RecipientError::Unavailable);
        }
        self.reserved = max_payload
            .saturating_mul(3)
            .saturating_add(max_rows.saturating_mul(1024))
            .saturating_add(8192);
        if self.allocated.saturating_add(self.reserved) > self.limits.max_allocation_bytes {
            return Err(RecipientError::LimitExceeded);
        }
        self.checkpoint()
    }
    fn query_finished<'r>(
        &mut self,
        rows: impl IntoIterator<Item = &'r PgRow>,
    ) -> Result<(), RecipientError> {
        self.checkpoint()?;
        let mut bytes = 0usize;
        let mut count = 0usize;
        // Borrow raw bytes before any String decoding allocates another copy.
        for row in rows {
            count += 1;
            for index in 0..row.columns().len() {
                self.checkpoint()?;
                let value = row.try_get_raw(index).map_err(unavailable)?;
                if !value.is_null() {
                    bytes = bytes
                        .checked_add(
                            value
                                .as_bytes()
                                .map_err(|_| RecipientError::Unavailable)?
                                .len(),
                        )
                        .ok_or(RecipientError::LimitExceeded)?;
                }
            }
        }
        let actual = bytes
            .saturating_mul(3)
            .saturating_add(count.saturating_mul(1024))
            .saturating_add(8192);
        if actual > self.reserved {
            return Err(RecipientError::LimitExceeded);
        }
        self.reserved = 0;
        self.charge(
            actual,
            bytes
                .saturating_mul(4)
                .saturating_add(count.saturating_mul(256)),
        )
    }
    fn push<T>(&mut self, values: &mut Vec<T>, value: T) -> Result<(), RecipientError> {
        if values.len() == values.capacity() {
            let wanted = values.capacity().saturating_mul(2).max(4);
            // Old allocations are already in the cumulative ledger; adding
            // the new backing capacity admits their simultaneous grow peak.
            self.charge(wanted.saturating_mul(std::mem::size_of::<T>()), wanted)?;
            values
                .try_reserve_exact(wanted - values.len())
                .map_err(|_| RecipientError::LimitExceeded)?;
            if values.capacity() > wanted {
                return Err(RecipientError::LimitExceeded);
            }
        }
        self.charge(0, 1)?;
        values.push(value);
        Ok(())
    }
    fn concat(&mut self, parts: &[&str]) -> Result<String, RecipientError> {
        let length = parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
            .ok_or(RecipientError::LimitExceeded)?;
        if length > self.limits.max_text_bytes {
            return Err(RecipientError::LimitExceeded);
        }
        self.charge(length + 32, length + parts.len())?;
        let mut text = String::new();
        text.try_reserve_exact(length)
            .map_err(|_| RecipientError::LimitExceeded)?;
        if text.capacity() > length {
            return Err(RecipientError::LimitExceeded);
        }
        for part in parts {
            text.push_str(part);
        }
        Ok(text)
    }
    fn node(&mut self, depth: usize) -> Result<(), RecipientError> {
        self.nodes += 1;
        if self.nodes > self.limits.max_nodes || depth > self.limits.max_depth {
            return Err(RecipientError::LimitExceeded);
        }
        self.charge(0, 32)
    }
    fn lower(&mut self, text: &str) -> Result<String, RecipientError> {
        self.charge(
            text.len().saturating_mul(16) + 64,
            text.len().saturating_mul(16) + 1,
        )?;
        javascript_lowercase(text).map_err(|_| RecipientError::LimitExceeded)
    }
}

struct AddressValue {
    user: String,
    host: String,
    address: String,
}
impl AddressValue {
    fn from_envelope(input: &EnvelopeAddress, budget: &mut Budget) -> Result<Self, RecipientError> {
        let host = input
            .original_host()
            .filter(|s| !s.is_empty())
            .unwrap_or(input.host());
        let address = if input.is_null() {
            String::new()
        } else if host.is_empty() {
            budget.copy(input.user())?
        } else {
            budget.concat(&[input.user(), "@", host])?
        };
        Ok(Self {
            user: budget.copy(input.user())?,
            host: budget.copy(input.host())?,
            address,
        })
    }
    fn parse(text: &str, budget: &mut Budget) -> Result<Self, RecipientError> {
        // Source rewrites use new Address(text) with default Strict options,
        // even when the original RCPT used an explicit Postel profile.
        if text.is_empty() {
            return Err(RecipientError::InvalidExpansion);
        }
        if text.len() > budget.limits.max_text_bytes {
            return Err(RecipientError::LimitExceeded);
        }
        budget.charge(
            text.len().saturating_mul(64) + 65536,
            text.len().saturating_mul(512) + 65536,
        )?;
        let parsed = parse_envelope(text, EnvelopeProfile::Strict)
            .map_err(|_| RecipientError::InvalidExpansion)?;
        if parsed.is_null() {
            return Err(RecipientError::InvalidExpansion);
        }
        Self::from_envelope(&parsed, budget)
    }
}

struct Domain {
    name: String,
    disabled: Option<bool>,
    forward: Option<bool>,
    forward_domain: Option<String>,
    force_route: Option<bool>,
    force_route_host: Option<String>,
    domain_bin: Option<bool>,
    domain_bin_address: Option<String>,
}
struct User {
    redirect_only: Option<bool>,
    redirect_to: Option<String>,
    discard: Option<bool>,
    internal_only: Option<bool>,
}
struct Snapshot {
    enabled: bool,
    relay: bool,
    policy_version: i64,
    routing_version: i64,
    source_key: String,
}
struct Resolver<'a> {
    db: &'a mut PgConnection,
    generation: i64,
    budget: Budget,
    relay: bool,
}
enum DirectOutcome {
    NotLocal,
    Rejected(RecipientRejection),
    Targets(Vec<RecipientTarget>),
}

fn unavailable(_: sqlx::Error) -> RecipientError {
    RecipientError::Unavailable
}
macro_rules! col {
    ($row:expr, $name:literal) => {
        $row.try_get($name).map_err(unavailable)?
    };
}

impl Resolver<'_> {
    async fn domain_exact(&mut self, name: &str) -> Result<Option<Domain>, RecipientError> {
        if name.len() > self.budget.limits.max_text_bytes {
            return Err(RecipientError::LimitExceeded);
        }
        self.budget
            .charge(name.len() * 2 + 128, name.len() * 2 + 1)?;
        self.budget
            .query(self.budget.limits.max_text_bytes * 5 + 1024, 1)?;
        let row = if self.generation != 0 {
            sqlx::query("SELECT CASE WHEN octet_length(name)<=$3 THEN name END AS name,disabled,forward,CASE WHEN octet_length(forward_domain)<=$3 THEN forward_domain END AS forward_domain,force_route,CASE WHEN octet_length(force_route_host)<=$3 THEN force_route_host END AS force_route_host,domain_bin,CASE WHEN octet_length(domain_bin_address)<=$3 THEN domain_bin_address END AS domain_bin_address,coalesce(octet_length(name)>$3 OR octet_length(forward_domain)>$3 OR octet_length(force_route_host)>$3 OR octet_length(domain_bin_address)>$3,false) AS oversized FROM rmail.identity_recipient_domains WHERE generation_id=$1 AND name=$2 LIMIT 1")
                .bind(self.generation).bind(name).bind(self.budget.limits.max_text_bytes as i64)
                .fetch_optional(&mut *self.db).await.map_err(unavailable)?
        } else {
            // MX (no grant): the view exposes only the activated generation;
            // newest-first keeps the pick deterministic, never an old import.
            sqlx::query("SELECT CASE WHEN octet_length(name)<=$2 THEN name END AS name,disabled,forward,CASE WHEN octet_length(forward_domain)<=$2 THEN forward_domain END AS forward_domain,force_route,CASE WHEN octet_length(force_route_host)<=$2 THEN force_route_host END AS force_route_host,domain_bin,CASE WHEN octet_length(domain_bin_address)<=$2 THEN domain_bin_address END AS domain_bin_address,coalesce(octet_length(name)>$2 OR octet_length(forward_domain)>$2 OR octet_length(force_route_host)>$2 OR octet_length(domain_bin_address)>$2,false) AS oversized FROM rmail.identity_recipient_domains WHERE name=$1 ORDER BY generation_id DESC LIMIT 1")
                .bind(name).bind(self.budget.limits.max_text_bytes as i64)
                .fetch_optional(&mut *self.db).await.map_err(unavailable)?
        };
        self.budget.query_finished(row.iter())?;
        row.map(|r| {
            if col!(&r, "oversized") {
                return Err(RecipientError::LimitExceeded);
            }
            Ok(Domain {
                name: col!(&r, "name"),
                disabled: col!(&r, "disabled"),
                forward: col!(&r, "forward"),
                forward_domain: col!(&r, "forward_domain"),
                force_route: col!(&r, "force_route"),
                force_route_host: col!(&r, "force_route_host"),
                domain_bin: col!(&r, "domain_bin"),
                domain_bin_address: col!(&r, "domain_bin_address"),
            })
        })
        .transpose()
    }
    async fn domain(&mut self, name: &str) -> Result<Option<Domain>, RecipientError> {
        let first = self.domain_exact(name).await?;
        if first.is_some() {
            return Ok(first);
        }
        self.budget
            .charge(name.len() * 16 + 64, name.len() * 128 + 1)?;
        let ace = punycode_to_ascii(name).map_err(|_| RecipientError::LimitExceeded)?;
        if ace == name {
            Ok(None)
        } else {
            self.domain_exact(&ace).await
        }
    }
    async fn user(&mut self, local: &str, domain: &str) -> Result<Option<User>, RecipientError> {
        let local = self.budget.lower(local)?;
        let address = self.budget.concat(&[&local, "@", domain])?;
        self.budget
            .charge(address.len() * 2 + 128, address.len() * 2 + 1)?;
        self.budget
            .query(self.budget.limits.max_text_bytes + 1024, 1)?;
        let row = if self.generation != 0 {
            sqlx::query("SELECT disabled,redirect_only,CASE WHEN octet_length(redirect_to_legacy)<=$3 THEN redirect_to_legacy END AS redirect_to,discard,internal_only,coalesce(octet_length(redirect_to_legacy)>$3,false) AS oversized FROM rmail.identity_recipient_users WHERE generation_id=$1 AND address=$2 LIMIT 1")
                .bind(self.generation).bind(address).bind(self.budget.limits.max_text_bytes as i64)
                .fetch_optional(&mut *self.db).await.map_err(unavailable)?
        } else {
            // Same active-generation, newest-first rule as domain_exact.
            sqlx::query("SELECT disabled,redirect_only,CASE WHEN octet_length(redirect_to_legacy)<=$2 THEN redirect_to_legacy END AS redirect_to,discard,internal_only,coalesce(octet_length(redirect_to_legacy)>$2,false) AS oversized FROM rmail.identity_recipient_users WHERE address=$1 ORDER BY generation_id DESC LIMIT 1")
                .bind(address).bind(self.budget.limits.max_text_bytes as i64)
                .fetch_optional(&mut *self.db).await.map_err(unavailable)?
        };
        self.budget.query_finished(row.iter())?;
        let Some(row) = row else {
            return Ok(None);
        };
        if col!(&row, "oversized") {
            return Err(RecipientError::LimitExceeded);
        }
        if row
            .try_get::<Option<bool>, _>("disabled")
            .map_err(unavailable)?
            == Some(true)
        {
            return Ok(None);
        }
        Ok(Some(User {
            redirect_only: col!(&row, "redirect_only"),
            redirect_to: col!(&row, "redirect_to"),
            discard: col!(&row, "discard"),
            internal_only: col!(&row, "internal_only"),
        }))
    }
    fn rewritten(&mut self, user: &str, domain: &str) -> Result<AddressValue, RecipientError> {
        let text = self.budget.concat(&["<", user, "@", domain, ">"])?;
        AddressValue::parse(&text, &mut self.budget)
    }
    fn target(
        &mut self,
        address: AddressValue,
        domain: Option<&Domain>,
        kind: RecipientTargetKind,
        mailbox: Option<bool>,
        out: &mut Vec<RecipientTarget>,
    ) -> Result<(), RecipientError> {
        if out.len() >= self.budget.limits.max_targets {
            return Err(RecipientError::LimitExceeded);
        }
        let route = if let Some(d) = domain.filter(|d| d.force_route == Some(true)) {
            d.force_route_host
                .as_deref()
                .map(|s| self.budget.copy(s))
                .transpose()?
        } else {
            None
        };
        self.budget.push(
            out,
            RecipientTarget {
                address: address.address,
                kind,
                mailbox_observed: mailbox,
                force_route_host: route,
            },
        )
    }
    async fn wildcard(&mut self, text: &str) -> Result<String, RecipientError> {
        let domain = text
            .split('@')
            .nth(1)
            .ok_or(RecipientError::InvalidExpansion)?;
        let cap = self.budget.limits.max_targets + 1;
        self.budget
            .charge(domain.len() * 2 + 128, domain.len() * 2 + 1)?;
        self.budget.query(
            cap.saturating_mul(self.budget.limits.max_text_bytes + 128),
            cap,
        )?;
        // Source query has no ORDER BY. Import ordinals are an explicit stable
        // target mapping, not a claim about arbitrary SQLite row order.
        let rows = sqlx::query("SELECT CASE WHEN octet_length(address)<=$3 THEN address END AS address,coalesce(octet_length(address)>$3,false) AS oversized FROM rmail.identity_recipient_users WHERE generation_id=$1 AND domain_name=$2 AND redirect_only IS FALSE ORDER BY source_table_ordinal,source_row_ordinal,address COLLATE \"C\" LIMIT $4")
            .bind(self.generation).bind(domain).bind(self.budget.limits.max_text_bytes as i64).bind(cap as i64)
            .fetch_all(&mut *self.db).await.map_err(unavailable)?;
        self.budget.query_finished(rows.iter())?;
        if rows.len() >= cap {
            return Err(RecipientError::LimitExceeded);
        }
        let mut length = rows.len().saturating_sub(1);
        for row in &rows {
            self.budget.checkpoint()?;
            if col!(&row, "oversized") {
                return Err(RecipientError::LimitExceeded);
            }
            let address: &str = col!(row, "address");
            length = length
                .checked_add(address.len())
                .ok_or(RecipientError::LimitExceeded)?;
            if length > self.budget.limits.max_text_bytes {
                return Err(RecipientError::LimitExceeded);
            }
        }
        self.budget.charge(length + 32, length + rows.len())?;
        let mut out = String::new();
        out.try_reserve_exact(length)
            .map_err(|_| RecipientError::LimitExceeded)?;
        if out.capacity() > length {
            return Err(RecipientError::LimitExceeded);
        }
        for (index, row) in rows.iter().enumerate() {
            self.budget.checkpoint()?;
            if index > 0 {
                out.push(',');
            }
            out.push_str(col!(row, "address"));
        }
        if out.is_empty() {
            return Err(RecipientError::EmptyExpansion);
        }
        Ok(out)
    }
    async fn redirects(
        &mut self,
        initial: AddressValue,
        out: &mut Vec<RecipientTarget>,
    ) -> Result<(), RecipientError> {
        enum Step {
            Enter(AddressValue, usize),
            Exit,
        }
        let mut stack = Vec::new();
        let mut path: Vec<String> = Vec::new();
        self.budget.push(&mut stack, Step::Enter(initial, 0))?;
        while let Some(step) = stack.pop() {
            self.budget.checkpoint()?;
            let Step::Enter(address, depth) = step else {
                path.pop();
                continue;
            };
            self.budget.node(depth)?;
            self.budget.charge(
                0,
                path.iter()
                    .map(|s| s.len() + address.address.len() + 1)
                    .sum(),
            )?;
            if path.iter().any(|s| s == &address.address) {
                return Err(RecipientError::Cycle);
            }
            let key = self.budget.copy(&address.address)?;
            self.budget.push(&mut path, key)?;
            self.budget.push(&mut stack, Step::Exit)?;
            let host = self.budget.lower(&address.host)?;
            let Some(domain) = self.domain(&host).await? else {
                self.target(address, None, RecipientTargetKind::Remote, None, out)?;
                continue;
            };
            let user = self.user(&address.user, &domain.name).await?;
            if user.is_none() && domain.forward == Some(true) {
                let forward = domain
                    .forward_domain
                    .as_deref()
                    .ok_or(RecipientError::InvalidExpansion)?;
                let next = self.rewritten(&address.user, forward)?;
                self.budget.push(&mut stack, Step::Enter(next, depth + 1))?;
                continue;
            }
            if user.is_none() && domain.domain_bin == Some(true) {
                let catch = domain
                    .domain_bin_address
                    .as_deref()
                    .ok_or(RecipientError::InvalidExpansion)?;
                // The source wraps the stored target before its Strict
                // constructor: routes, existing brackets and path length all
                // depend on this exact input, rather than a bare mailbox.
                let wrapped = self.budget.concat(&["<", catch, ">"])?;
                let next = AddressValue::parse(&wrapped, &mut self.budget)?;
                self.budget.push(&mut stack, Step::Enter(next, depth + 1))?;
                continue;
            }
            let observed = user.is_some();
            let Some(user) = user.filter(|u| u.redirect_only == Some(true)) else {
                // Recursive source paths may return a local domain without an
                // actual user; do not turn that into verified mailbox authority.
                self.target(
                    address,
                    Some(&domain),
                    RecipientTargetKind::LocalDomain,
                    Some(observed),
                    out,
                )?;
                continue;
            };
            let mut redirect = user.redirect_to.ok_or(RecipientError::InvalidExpansion)?;
            if redirect.starts_with('*') {
                redirect = self.wildcard(&redirect).await?;
            }
            if redirect.is_empty() {
                return Err(RecipientError::InvalidExpansion);
            }
            let mut children = Vec::new();
            for member in redirect.split(',') {
                self.budget.checkpoint()?;
                if children.len() + stack.len() > self.budget.limits.max_nodes {
                    return Err(RecipientError::LimitExceeded);
                }
                let next = AddressValue::parse(member, &mut self.budget)?;
                self.budget
                    .push(&mut children, Step::Enter(next, depth + 1))?;
            }
            for child in children.into_iter().rev() {
                self.budget.push(&mut stack, child)?;
            }
        }
        Ok(())
    }
    async fn direct(&mut self, mut address: AddressValue) -> Result<DirectOutcome, RecipientError> {
        self.budget.node(0)?;
        let host = self.budget.lower(&address.host)?;
        let mut out = Vec::new();
        let Some(mut domain) = self.domain(&host).await? else {
            if !self.relay {
                return Ok(DirectOutcome::NotLocal);
            }
            self.target(address, None, RecipientTargetKind::Remote, None, &mut out)?;
            return Ok(DirectOutcome::Targets(out));
        };
        if domain.disabled == Some(true) {
            return Ok(DirectOutcome::Rejected(RecipientRejection::DisabledDomain));
        }
        if self.budget.lower(&address.user)? == "dmarc-reports" {
            self.target(
                address,
                Some(&domain),
                RecipientTargetKind::DmarcReports,
                None,
                &mut out,
            )?;
            return Ok(DirectOutcome::Targets(out));
        }
        if domain.forward == Some(true) {
            let forward = domain
                .forward_domain
                .as_deref()
                .ok_or(RecipientError::InvalidExpansion)?;
            let next = self.rewritten(&address.user, forward)?;
            if forward == host {
                self.redirects(next, &mut out).await?;
                return Ok(DirectOutcome::Targets(out));
            }
            let Some(next_domain) = self.domain(forward).await? else {
                self.redirects(next, &mut out).await?;
                return Ok(DirectOutcome::Targets(out));
            };
            address = next;
            domain = next_domain;
        }
        if domain.force_route == Some(true) {
            self.target(
                address,
                Some(&domain),
                RecipientTargetKind::LocalDomain,
                None,
                &mut out,
            )?;
            return Ok(DirectOutcome::Targets(out));
        }
        if let Some(start) = address.address.find('+') {
            let end = address.address[start..]
                .find('@')
                .map_or(address.address.len(), |n| start + n);
            let stripped = self
                .budget
                .concat(&[&address.address[..start], &address.address[end..]])?;
            address = AddressValue::parse(&stripped, &mut self.budget)?;
        }
        match self.user(&address.user, &domain.name).await? {
            Some(user) => {
                if user.internal_only == Some(true) && !self.relay {
                    return Ok(DirectOutcome::Rejected(RecipientRejection::InternalOnly));
                }
                if user.discard == Some(true) {
                    let discard_host = self.budget.concat(&[&address.host, ".discard"])?;
                    let discard = self.rewritten(&address.user, &discard_host)?;
                    self.target(
                        discard,
                        None,
                        RecipientTargetKind::Discard,
                        Some(true),
                        &mut out,
                    )?;
                } else {
                    self.redirects(address, &mut out).await?;
                }
            }
            None if domain.domain_bin == Some(true) => self.redirects(address, &mut out).await?,
            None => return Ok(DirectOutcome::Rejected(RecipientRejection::UnknownUser)),
        }
        if out.is_empty() {
            return Err(RecipientError::EmptyExpansion);
        }
        Ok(DirectOutcome::Targets(out))
    }
}

async fn snapshot(
    db: &mut PgConnection,
    grant: &SmtpAuthGrant,
    budget: &mut Budget,
) -> Result<Snapshot, RecipientError> {
    budget.charge(grant.address.len() * 2 + 256, grant.address.len() * 2 + 1)?;
    budget.query(1024, 1)?;
    let (kind, id) = match grant.origin.source {
        CredentialSource::Main => ("main", None),
        CredentialSource::Session(id) => ("session", Some(id)),
    };
    let row = sqlx::query("SELECT p.enabled,p.profile,p.authenticated_relay,p.policy_version,CASE WHEN octet_length(p.source_key)<=256 THEN p.source_key END AS source_key,coalesce(octet_length(p.source_key)>256,false) AS oversized,r.routing_version FROM rmail.identity_smtp_credentials c LEFT JOIN rmail.smtp_recipient_policy_settings p ON true LEFT JOIN rmail.smtp_recipient_routing_state r ON true WHERE c.address=$1 AND c.generation_id=$2 AND c.account_auth_version=$3 AND c.generation_auth_version=$4 AND c.activation_auth_version=$5 AND c.credential_kind=$6 AND c.credential_id IS NOT DISTINCT FROM $7 AND c.credential_auth_version=$8 AND c.disabled IS FALSE LIMIT 1")
        .bind(&grant.address).bind(grant.identity.generation_id).bind(grant.identity.account_version).bind(grant.identity.generation_version).bind(grant.identity.activation_version)
        .bind(kind).bind(id).bind(grant.origin.version).fetch_optional(db).await.map_err(unavailable)?;
    budget.query_finished(row.iter())?;
    let row = row.ok_or(RecipientError::InvalidGrant)?;
    if col!(&row, "oversized") {
        return Err(RecipientError::LimitExceeded);
    }
    let enabled: Option<bool> = col!(&row, "enabled");
    let enabled = enabled.ok_or(RecipientError::MissingPolicy)?;
    let profile: String = col!(&row, "profile");
    let source_key: String = col!(&row, "source_key");
    let policy_version: i64 = col!(&row, "policy_version");
    let routing_version: Option<i64> = col!(&row, "routing_version");
    let routing_version = routing_version
        .filter(|v| *v > 0)
        .ok_or(RecipientError::Unavailable)?;
    if profile != "LegacyRecipientV1" || source_key.is_empty() || policy_version <= 0 {
        return Err(RecipientError::Unavailable);
    }
    Ok(Snapshot {
        enabled,
        relay: col!(&row, "authenticated_relay"),
        policy_version,
        routing_version,
        source_key,
    })
}

#[allow(dead_code)]
async fn mx_snapshot(
    db: &mut PgConnection,
    budget: &mut Budget,
) -> Result<Snapshot, RecipientError> {
    budget.charge(256, 1)?;
    budget.query(1024, 1)?;
    let row = sqlx::query("SELECT p.enabled,p.profile,p.policy_version,CASE WHEN octet_length(p.source_key)<=256 THEN p.source_key END AS source_key,coalesce(octet_length(p.source_key)>256,false) AS oversized,r.routing_version FROM rmail.smtp_recipient_policy_settings p LEFT JOIN rmail.smtp_recipient_routing_state r ON true LIMIT 1")
        .fetch_optional(db).await.map_err(unavailable)?;
    budget.query_finished(row.iter())?;
    let row = row.ok_or(RecipientError::MissingPolicy)?;
    if col!(&row, "oversized") {
        return Err(RecipientError::LimitExceeded);
    }
    let enabled: Option<bool> = col!(&row, "enabled");
    let enabled = enabled.ok_or(RecipientError::MissingPolicy)?;
    let profile: String = col!(&row, "profile");
    let source_key: String = col!(&row, "source_key");
    let policy_version: i64 = col!(&row, "policy_version");
    let routing_version: Option<i64> = col!(&row, "routing_version");
    let routing_version = routing_version
        .filter(|v| *v > 0)
        .ok_or(RecipientError::Unavailable)?;
    if profile != "LegacyRecipientV1" || source_key.is_empty() || policy_version <= 0 {
        return Err(RecipientError::Unavailable);
    }
    Ok(Snapshot {
        enabled,
        relay: false,
        policy_version,
        routing_version,
        source_key,
    })
}

impl SmtpAuthenticator {
    pub async fn inspect_recipient(
        &self,
        grant: &SmtpAuthGrant,
        input: &EnvelopeAddress,
        input_profile: EnvelopeProfile,
        limits: RecipientLimits,
    ) -> Result<RecipientResolution, RecipientError> {
        self.inspect_recipient_after_snapshot(
            grant,
            input,
            input_profile,
            limits,
            std::future::ready(()),
        )
        .await
    }

    /// Actual Submission AUTH origin, not a caller-selected relay setting.
    /// The selected grant, issuer and all policy/routing checks remain real.
    pub(crate) async fn inspect_submission_recipient(
        &self,
        origin: &AuthenticatedSubmissionOrigin,
        input: &EnvelopeAddress,
        input_profile: EnvelopeProfile,
        limits: RecipientLimits,
    ) -> Result<RecipientResolution, RecipientError> {
        self.inspect_recipient_in_context_after_snapshot(
            RecipientContext::Submission(origin),
            input,
            input_profile,
            limits,
            std::future::ready(()),
        )
        .await
    }

    /// Private deterministic interleaving seam. Production supplies Ready(());
    /// tests can commit a real writer between the snapshot and graph reads.
    pub(super) async fn inspect_recipient_after_snapshot<F: Future<Output = ()> + Send>(
        &self,
        grant: &SmtpAuthGrant,
        input: &EnvelopeAddress,
        input_profile: EnvelopeProfile,
        limits: RecipientLimits,
        after_snapshot: F,
    ) -> Result<RecipientResolution, RecipientError> {
        self.inspect_recipient_in_context_after_snapshot(
            RecipientContext::Observed(grant),
            input,
            input_profile,
            limits,
            after_snapshot,
        )
        .await
    }

    async fn inspect_recipient_in_context_after_snapshot<F: Future<Output = ()> + Send>(
        &self,
        context: RecipientContext<'_>,
        input: &EnvelopeAddress,
        input_profile: EnvelopeProfile,
        limits: RecipientLimits,
        after_snapshot: F,
    ) -> Result<RecipientResolution, RecipientError> {
        context.check_live()?;
        let grant = context.grant().ok_or(RecipientError::InvalidGrant)?;
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(RecipientError::InvalidGrant);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let mut budget = Budget::new(limits, deadline)?;
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| RecipientError::Busy)?;
        let result = timeout_at(deadline, async {
            let mut db = PgConnection::connect_with(&self.options)
                .await
                .map_err(unavailable)?;
            context.check_live()?;
            // https://docs.rs/sqlx/0.9.0/sqlx/trait.Connection.html#method.begin_with
            // https://www.postgresql.org/docs/18/transaction-iso.html#XACT-REPEATABLE-READ
            // SQLx transaction owns rollback on every error/cancellation. Its
            // database snapshot is shared by all recursively reached lookups.
            let mut transaction = db
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await
                .map_err(unavailable)?;
            context.check_live()?;
            let state = snapshot(&mut transaction, grant, &mut budget).await?;
            context.check_live()?;
            if !state.enabled {
                return Err(RecipientError::PolicyDisabled);
            }
            after_snapshot.await;
            context.check_live()?;
            budget.checkpoint()?;
            let original = budget.copy(input.original())?;
            let value = AddressValue::from_envelope(input, &mut budget)?;
            let mut resolver = Resolver {
                db: &mut transaction,
                generation: grant.identity.generation_id,
                budget,
                relay: context.relay(&state),
            };
            let outcome = resolver.direct(value).await?;
            resolver.budget.checkpoint()?;
            context.check_live()?;
            let result = match outcome {
                DirectOutcome::NotLocal => RecipientResolution::NotLocal,
                DirectOutcome::Rejected(reason) => RecipientResolution::Rejected(reason),
                DirectOutcome::Targets(targets) => {
                    resolver.budget.charge(
                        grant.address.len() + std::mem::size_of::<RecipientPlan>() + 64,
                        grant.address.len() + 1,
                    )?;
                    RecipientResolution::Resolved(RecipientPlan {
                        targets,
                        original_recipient: original,
                        input_profile,
                        policy_version: state.policy_version,
                        routing_version: state.routing_version,
                        source_key: state.source_key,
                        issuer: self.issuer.clone(),
                        grant_address: grant.address.clone(),
                        identity: grant.identity,
                        origin: grant.origin,
                        context: context.plan_context(),
                    })
                }
            };
            transaction.commit().await.map_err(unavailable)?;
            context.check_live()?;
            Ok(result)
        })
        .await
        .map_err(|_| RecipientError::Timeout)??;
        if Instant::now() >= deadline {
            return Err(RecipientError::Timeout);
        }
        context.check_live()?;
        Ok(result)
    }

    /// A new statement snapshot checks the concrete credential, policy and
    /// routing epoch together. It does not hold writer locks and cannot make a
    /// later queue commit atomic. Connection/transport owner checks remain
    /// mandatory before an observation can be consumed by an acceptance path.
    /// Submission-origin plans require the separate origin-bound observation.
    pub async fn recipient_plan_is_current(
        &self,
        grant: &SmtpAuthGrant,
        plan: &RecipientPlan,
    ) -> Result<bool, RecipientError> {
        self.recipient_plan_is_current_in_context(RecipientContext::Observed(grant), plan)
            .await
    }

    /// Fresh observation for the exact acknowledged Submission incarnation.
    /// This still provides no writer fence or atomic publication authority.
    pub(crate) async fn submission_recipient_plan_is_current(
        &self,
        origin: &AuthenticatedSubmissionOrigin,
        plan: &RecipientPlan,
    ) -> Result<bool, RecipientError> {
        self.recipient_plan_is_current_in_context(RecipientContext::Submission(origin), plan)
            .await
    }

    async fn recipient_plan_is_current_in_context(
        &self,
        context: RecipientContext<'_>,
        plan: &RecipientPlan,
    ) -> Result<bool, RecipientError> {
        let Some(grant) = context.grant() else {
            return Ok(false);
        };
        if !context.matches_plan(&plan.context)
            || !Arc::ptr_eq(&self.issuer, &grant.issuer)
            || !Arc::ptr_eq(&self.issuer, &plan.issuer)
            || grant.address != plan.grant_address
            || grant.identity != plan.identity
            || grant.origin.source != plan.origin.source
            || grant.origin.version != plan.origin.version
        {
            return Ok(false);
        }
        let deadline = Instant::now() + self.policy.total_timeout;
        let mut budget = Budget::new(RecipientLimits::default(), deadline)?;
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| RecipientError::Busy)?;
        let current = timeout_at(deadline, async {
            let mut db = PgConnection::connect_with(&self.options)
                .await
                .map_err(unavailable)?;
            if !context.is_live() {
                return Ok(false);
            }
            let state = match snapshot(&mut db, grant, &mut budget).await {
                Ok(state) => state,
                Err(RecipientError::InvalidGrant | RecipientError::MissingPolicy) => {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            };
            budget.checkpoint()?;
            Ok(context.matches_plan(&plan.context)
                && state.enabled
                && state.policy_version == plan.policy_version
                && state.routing_version == plan.routing_version)
        })
        .await
        .map_err(|_| RecipientError::Timeout)??;
        budget.checkpoint()?;
        Ok(current && context.matches_plan(&plan.context))
    }
}
