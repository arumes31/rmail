//! RFC 7489 DMARC record parsing and policy evaluation.
//!
//! The module performs no DNS I/O. Callers retrieve the TXT records at
//! `_dmarc.<domain>` (and, if they implement organizational-domain discovery,
//! at the organizational domain) and pass them to [`DmarcRecord::from_txt_records`].
//! Missing, ambiguous, and malformed records are explicit [`DmarcError`] values,
//! never an implicit pass.
//!
//! # Scope and deliberate limitations
//!
//! - **Organizational-domain discovery is not implemented.** It requires a
//!   Public Suffix List, which this crate does not ship. The caller decides
//!   whether a record found at a parent domain applies; set
//!   [`DmarcInput::organizational_subdomain`] so that `sp` is selected instead
//!   of `p`. Records published directly at the From domain must leave it false.
//! - **Relaxed alignment approximates Organizational Domain equality** by
//!   accepting an exact match or a parent/child suffix relationship. This
//!   matches the common case and never treats an unrelated registrable domain
//!   as aligned, but it cannot know public-suffix boundaries.
//! - **Sampling (`pct`) is deterministic.** The caller supplies
//!   [`DmarcInput::pct_selector`], normally a stable hash of a message
//!   fingerprint, and the record applies when `selector % 100 < pct`. When a
//!   `quarantine`/`reject` policy is sampled out, [`DmarcEvaluation::disposition`]
//!   is `none` with [`PctOutcome::SampledOut`]; the RFC 7489 section 6.6.4
//!   suggestion to downgrade a sampled-out `reject` to `quarantine` is left to
//!   the caller (the configured policy remains available in
//!   [`DmarcEvaluation::policy`]).
//! - **Reporting is parsed, not performed.** `rua`/`ruf` URIs are validated and
//!   retained; generating or sending reports, external-destination
//!   authorization, and `rf`/`ri` are outside this module.
//!
//! Known tags with invalid values make the whole record invalid (strict
//! validation), even though RFC 7489 permits some syntax errors to fall back to
//! defaults. This is intentional: an unparseable policy must be visible to the
//! caller rather than silently weakened.
//!
//! DMARC authenticates the RFC5322.From domain. [`DmarcInput::from_domain`]
//! must therefore be the domain extracted by the caller's RFC5322 parser; this
//! module does not parse message headers.

use std::fmt;

use crate::spf::{SpfAnswer, SpfResult, normalize_domain};

/// Requested or effective message disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarcDisposition {
    None,
    Quarantine,
    Reject,
}

impl DmarcDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

impl fmt::Display for DmarcDisposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identifier alignment mode. RFC 7489 defaults both `adkim` and `aspf` to
/// relaxed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignmentMode {
    Relaxed,
    Strict,
}

impl AlignmentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "r",
            Self::Strict => "s",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "r" => Some(Self::Relaxed),
            "s" => Some(Self::Strict),
            _ => None,
        }
    }
}

impl fmt::Display for AlignmentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Options requested through the `fo` tag. All false means `fo=0` (the
/// default): a failure report only when every mechanism fails to align.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureOptions {
    /// `1`: report when any mechanism did not produce an aligned pass.
    pub all_failures: bool,
    /// `d`: report DKIM signature failures regardless of alignment.
    pub dkim_failure: bool,
    /// `s`: report SPF failures regardless of alignment.
    pub spf_failure: bool,
}

/// A parsed and validated DMARC policy record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmarcRecord {
    pub policy: DmarcDisposition,
    pub subdomain_policy: Option<DmarcDisposition>,
    pub adkim: AlignmentMode,
    pub aspf: AlignmentMode,
    pub pct: u8,
    /// Aggregate-report destinations. Invalid or unsupported URIs are dropped.
    pub rua: Vec<String>,
    /// Failure-report destinations. Invalid or unsupported URIs are dropped.
    pub ruf: Vec<String>,
    pub fo: FailureOptions,
}

impl DmarcRecord {
    /// Parse one DMARC record. The first tag must be `v=DMARC1` with that exact
    /// value; `p` is required.
    pub fn parse(text: &str) -> Result<Self, DmarcError> {
        let mut first = true;
        let mut seen: Vec<String> = Vec::new();
        let mut policy = None;
        let mut subdomain_policy = None;
        let mut adkim = AlignmentMode::Relaxed;
        let mut aspf = AlignmentMode::Relaxed;
        let mut pct = 100;
        let mut rua = Vec::new();
        let mut ruf = Vec::new();
        let mut fo = FailureOptions::default();

        for segment in text.split(';') {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let Some((name, value)) = segment.split_once('=') else {
                return Err(invalid(format!("tag `{segment}` is not name=value")));
            };
            let name = name.trim();
            let value = value.trim();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(invalid(format!("invalid tag name `{name}`")));
            }
            let name = name.to_ascii_lowercase();

            if first {
                if name != "v" || value != "DMARC1" {
                    return Err(invalid(
                        "DMARC record must begin with the exact tag v=DMARC1",
                    ));
                }
                first = false;
                continue;
            }
            if name == "v" {
                return Err(invalid("v tag must appear exactly once, as the first tag"));
            }
            if !is_known_tag(&name) {
                // RFC 7489 section 6.3: unknown tags are ignored.
                continue;
            }
            if seen.iter().any(|seen| seen == &name) {
                return Err(invalid(format!("tag `{name}` appears more than once")));
            }
            seen.push(name.clone());
            match name.as_str() {
                "p" => policy = Some(parse_disposition("p", value)?),
                "sp" => subdomain_policy = Some(parse_disposition("sp", value)?),
                "adkim" => adkim = parse_alignment("adkim", value)?,
                "aspf" => aspf = parse_alignment("aspf", value)?,
                "pct" => pct = parse_pct(value)?,
                "rua" => rua = parse_report_uris(value),
                "ruf" => ruf = parse_report_uris(value),
                "fo" => fo = parse_failure_options(value)?,
                _ => unreachable!("known tag list and match arms must agree"),
            }
        }

        if first {
            return Err(invalid("DMARC record is empty"));
        }
        let policy = policy.ok_or_else(|| invalid("DMARC record is missing required tag p"))?;
        Ok(Self {
            policy,
            subdomain_policy,
            adkim,
            aspf,
            pct,
            rua,
            ruf,
            fo,
        })
    }

    /// Select and parse the single DMARC record from a TXT RRset.
    ///
    /// Records that are not DMARC records (they do not begin with `v=DMARC1`)
    /// are ignored. No candidate yields [`DmarcError::MissingRecord`]; more than
    /// one yields [`DmarcError::MultipleRecords`]; one malformed candidate yields
    /// [`DmarcError::InvalidRecord`].
    pub fn from_txt_records(records: &[String]) -> Result<Self, DmarcError> {
        let candidates: Vec<&str> = records
            .iter()
            .map(String::as_str)
            .filter(|record| is_dmarc_record(record))
            .collect();
        match candidates.as_slice() {
            [] => Err(DmarcError::MissingRecord),
            [record] => Self::parse(record),
            _ => Err(DmarcError::MultipleRecords),
        }
    }

    /// Policy that applies to the queried name: `sp` for a subdomain covered by
    /// an organizational-domain record, otherwise `p`.
    pub fn effective_policy(&self, organizational_subdomain: bool) -> DmarcDisposition {
        if organizational_subdomain {
            self.subdomain_policy.unwrap_or(self.policy)
        } else {
            self.policy
        }
    }
}

fn is_known_tag(name: &str) -> bool {
    matches!(
        name,
        "p" | "sp" | "adkim" | "aspf" | "pct" | "rua" | "ruf" | "fo"
    )
}

fn invalid(detail: impl Into<String>) -> DmarcError {
    DmarcError::InvalidRecord {
        detail: detail.into(),
    }
}

fn parse_disposition(tag: &str, value: &str) -> Result<DmarcDisposition, DmarcError> {
    DmarcDisposition::parse(value).ok_or_else(|| invalid(format!("invalid {tag} value `{value}`")))
}

fn parse_alignment(tag: &str, value: &str) -> Result<AlignmentMode, DmarcError> {
    AlignmentMode::parse(value).ok_or_else(|| invalid(format!("invalid {tag} value `{value}`")))
}

fn parse_pct(value: &str) -> Result<u8, DmarcError> {
    if value.is_empty() || value.len() > 3 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(format!("invalid pct value `{value}`")));
    }
    let parsed: u16 = value
        .parse()
        .map_err(|_| invalid(format!("invalid pct value `{value}`")))?;
    if parsed > 100 {
        return Err(invalid(format!("pct value {parsed} is outside 0..=100")));
    }
    Ok(parsed as u8)
}

fn parse_failure_options(value: &str) -> Result<FailureOptions, DmarcError> {
    if value.trim().is_empty() {
        return Err(invalid("fo tag is empty"));
    }
    let mut options = FailureOptions::default();
    let mut zero = false;
    for part in value.split(':') {
        let part = part.trim();
        match part.to_ascii_lowercase().as_str() {
            "0" => zero = true,
            "1" => options.all_failures = true,
            "d" => options.dkim_failure = true,
            "s" => options.spf_failure = true,
            _ => return Err(invalid(format!("invalid fo value `{part}`"))),
        }
    }
    if zero && (options.all_failures || options.dkim_failure || options.spf_failure) {
        return Err(invalid("fo=0 cannot be combined with other options"));
    }
    Ok(options)
}

fn parse_report_uris(value: &str) -> Vec<String> {
    value.split(',').filter_map(parse_report_uri).collect()
}

fn parse_report_uri(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (uri, size) = split_size_suffix(raw);
    let address = parse_mailto(uri)?;
    Some(match size {
        Some(size) => format!("mailto:{address}!{size}"),
        None => format!("mailto:{address}"),
    })
}

fn parse_mailto(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("mailto") {
        return None;
    }
    let address = rest.trim();
    if address.is_empty()
        || address
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return None;
    }
    let (local, domain) = address.rsplit_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    normalize_domain(domain).ok()?;
    Some(address.to_string())
}

/// Split an RFC 7489 `!size` suffix from a reporting URI. Only a trailing
/// `!<digits>[kmgt]` is a size; anything else stays part of the URI.
fn split_size_suffix(raw: &str) -> (&str, Option<String>) {
    let Some((uri, suffix)) = raw.rsplit_once('!') else {
        return (raw, None);
    };
    if suffix.is_empty() || !suffix.is_ascii() {
        return (raw, None);
    }
    let (digits, unit) = match suffix.as_bytes().last().copied() {
        Some(b'k' | b'm' | b'g' | b't' | b'K' | b'M' | b'G' | b'T') => {
            let unit = suffix[suffix.len() - 1..].to_ascii_lowercase();
            (&suffix[..suffix.len() - 1], Some(unit))
        }
        _ => (suffix, None),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return (raw, None);
    }
    if digits.parse::<u64>().is_err() {
        return (raw, None);
    }
    let size = match unit {
        Some(unit) => format!("{digits}{unit}"),
        None => digits.to_string(),
    };
    (uri, Some(size))
}

/// Whether a TXT record is a DMARC record candidate: its first tag is `v` with
/// the exact value `DMARC1`.
pub fn is_dmarc_record(text: &str) -> bool {
    let text = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let first = text.split(';').next().unwrap_or_default().trim();
    let Some((name, value)) = first.split_once('=') else {
        return false;
    };
    name.trim().eq_ignore_ascii_case("v") && value.trim() == "DMARC1"
}

/// An SPF result for the MAIL FROM domain, supplied by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfAuthResult {
    /// The SPF-authenticated domain (MAIL FROM, or HELO for a null reverse-path).
    pub domain: String,
    pub result: SpfResult,
}

impl SpfAuthResult {
    pub fn from_answer(domain: impl Into<String>, answer: &SpfAnswer) -> Self {
        Self {
            domain: domain.into(),
            result: answer.result,
        }
    }
}

/// DKIM verification result values from RFC 8601. Only `Pass` can align.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkimResult {
    None,
    Pass,
    Fail,
    Policy,
    Neutral,
    TempError,
    PermError,
}

impl DkimResult {
    pub fn is_pass(self) -> bool {
        self == Self::Pass
    }
}

/// One DKIM signature's result and `d=` domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimAuthResult {
    pub domain: String,
    pub result: DkimResult,
}

/// Inputs for one DMARC evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmarcInput {
    /// Domain from the RFC5322.From address.
    pub from_domain: String,
    /// True only when the record was inherited from the organizational domain
    /// while `from_domain` is a subdomain of it. Then `sp` applies.
    pub organizational_subdomain: bool,
    /// SPF result for the MAIL FROM identity, if one was computed.
    pub spf: Option<SpfAuthResult>,
    /// One entry per verified DKIM signature.
    pub dkim: Vec<DkimAuthResult>,
    /// Stable caller-supplied sample selector; `selector % 100` is compared
    /// against `pct`.
    pub pct_selector: u32,
}

impl DmarcInput {
    pub fn new(from_domain: impl Into<String>) -> Self {
        Self {
            from_domain: from_domain.into(),
            organizational_subdomain: false,
            spf: None,
            dkim: Vec::new(),
            pct_selector: 0,
        }
    }
}

/// Which identifiers aligned with the From domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DmarcAlignment {
    pub spf: bool,
    pub dkim: bool,
    /// Normalized SPF-authenticated domain that aligned, if any.
    pub spf_domain: Option<String>,
    /// Normalized `d=` domain of the first aligned passing DKIM signature.
    pub dkim_domain: Option<String>,
}

/// How the `pct` tag affected this message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PctOutcome {
    /// Alignment passed or the policy was already `none`; `pct` had no effect.
    NotApplicable,
    /// The message was selected and the configured policy was applied.
    Applied,
    /// The message was not selected; disposition is `none`.
    SampledOut,
}

/// Why the returned disposition was chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarcReason {
    /// SPF and/or DKIM produced an aligned pass.
    Aligned,
    /// No identifier aligned and the configured policy (selected by `pct`) applies.
    PolicyApplied,
    /// No identifier aligned and the configured policy is `none`.
    PolicyNone,
    /// No identifier aligned and `pct` sampled this message out.
    SampledOut,
}

/// The result of applying a record to one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmarcEvaluation {
    /// Final disposition after alignment and sampling.
    pub disposition: DmarcDisposition,
    /// Policy configured for this scope (`p` or `sp`) before sampling.
    pub policy: DmarcDisposition,
    pub alignment: DmarcAlignment,
    pub spf: Option<SpfAuthResult>,
    pub dkim: Vec<DkimAuthResult>,
    pub pct: u8,
    pub pct_selector: u32,
    pub pct_outcome: PctOutcome,
    pub reason: DmarcReason,
}

impl DmarcEvaluation {
    /// Whether DMARC itself passed (an aligned SPF or DKIM pass).
    pub fn is_aligned(&self) -> bool {
        self.alignment.spf || self.alignment.dkim
    }
}

/// Parse one DMARC record and apply it to `input`.
pub fn evaluate(record: &DmarcRecord, input: &DmarcInput) -> Result<DmarcEvaluation, DmarcError> {
    let from_domain = normalize_domain(&input.from_domain)
        .map_err(|detail| DmarcError::InvalidFromDomain { detail })?;
    let policy = record.effective_policy(input.organizational_subdomain);

    let mut alignment = DmarcAlignment::default();
    let aligned_spf = input.spf.as_ref().and_then(|spf| {
        if spf.result != SpfResult::Pass {
            return None;
        }
        let domain = normalize_domain(&spf.domain).ok()?;
        aligned(&domain, &from_domain, record.aspf).then_some(domain)
    });
    if let Some(domain) = aligned_spf {
        alignment.spf = true;
        alignment.spf_domain = Some(domain);
    }
    for signature in &input.dkim {
        if !signature.result.is_pass() {
            continue;
        }
        let Ok(domain) = normalize_domain(&signature.domain) else {
            continue;
        };
        if !aligned(&domain, &from_domain, record.adkim) {
            continue;
        }
        alignment.dkim = true;
        alignment.dkim_domain.get_or_insert(domain);
    }

    let aligned_any = alignment.spf || alignment.dkim;
    let (disposition, pct_outcome, reason) = if aligned_any {
        (
            DmarcDisposition::None,
            PctOutcome::NotApplicable,
            DmarcReason::Aligned,
        )
    } else if policy == DmarcDisposition::None {
        (
            DmarcDisposition::None,
            PctOutcome::NotApplicable,
            DmarcReason::PolicyNone,
        )
    } else if input.pct_selector % 100 < u32::from(record.pct) {
        (policy, PctOutcome::Applied, DmarcReason::PolicyApplied)
    } else {
        (
            DmarcDisposition::None,
            PctOutcome::SampledOut,
            DmarcReason::SampledOut,
        )
    };

    Ok(DmarcEvaluation {
        disposition,
        policy,
        alignment,
        spf: input.spf.clone(),
        dkim: input.dkim.clone(),
        pct: record.pct,
        pct_selector: input.pct_selector,
        pct_outcome,
        reason,
    })
}

/// Select the record from a TXT RRset and apply it in one step.
pub fn evaluate_records(
    records: &[String],
    input: &DmarcInput,
) -> Result<DmarcEvaluation, DmarcError> {
    let record = DmarcRecord::from_txt_records(records)?;
    evaluate(&record, input)
}

fn aligned(auth_domain: &str, from_domain: &str, mode: AlignmentMode) -> bool {
    match mode {
        AlignmentMode::Strict => auth_domain == from_domain,
        AlignmentMode::Relaxed => {
            auth_domain == from_domain
                || is_subdomain(auth_domain, from_domain)
                || is_subdomain(from_domain, auth_domain)
        }
    }
}

fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.ends_with(parent)
        && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

/// Why parsing, discovery, or evaluation could not produce a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DmarcError {
    /// No DMARC record was present in the supplied TXT RRset.
    MissingRecord,
    /// More than one DMARC record was present; RFC 7489 discards the set.
    MultipleRecords,
    /// The record exists but is syntactically invalid.
    InvalidRecord { detail: String },
    /// The supplied RFC5322.From domain is malformed.
    InvalidFromDomain { detail: String },
}

impl fmt::Display for DmarcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRecord => f.write_str("no DMARC record"),
            Self::MultipleRecords => f.write_str("more than one DMARC record"),
            Self::InvalidRecord { detail } => write!(f, "invalid DMARC record: {detail}"),
            Self::InvalidFromDomain { detail } => {
                write!(f, "invalid RFC5322.From domain: {detail}")
            }
        }
    }
}

impl std::error::Error for DmarcError {}
