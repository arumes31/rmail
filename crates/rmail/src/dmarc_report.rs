//! Bounded parser for DMARC aggregate reports (RFC 7489 Appendix C).
//!
//! This module turns the XML body of an aggregate report into typed values. It
//! performs no network, filesystem, or report-generation work: it does not
//! create reports, send them, or authorize external reporting destinations.
//! Authenticity of a report is a caller concern.
//!
//! # XML subset and security policy
//!
//! - Input must be UTF-8. A leading UTF-8 BOM is accepted. Other encodings are
//!   rejected as invalid UTF-8.
//! - `DOCTYPE`, `ENTITY`, and all other DTD declarations are rejected. There is
//!   no external-entity or external-resource resolution, so XXE is not
//!   reachable.
//! - The five predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
//!   `&apos;`) and decimal/hexadecimal character references (`&#64;`,
//!   `&#x40;`) are decoded. Any other entity reference is an error.
//! - XML comments, processing instructions (including the XML declaration),
//!   and CDATA sections are accepted and skipped or treated as character data.
//! - Namespace prefixes are ignored. Elements are matched by local name, so a
//!   report using a default namespace or a prefix such as `d:` is accepted.
//!   Namespace declarations and other attributes are parsed, bounded, and then
//!   ignored because no report field is carried in an attribute.
//! - Unknown elements are ignored in place. This keeps parser behavior stable
//!   for extensions while preventing unknown markup from silently becoming a
//!   known field. Known elements in an unexpected parent are therefore also
//!   ignored.
//!
//! # Bounds
//!
//! [`DmarcLimits`] caps input bytes, nesting depth, total elements, text length,
//! attribute length, attributes per element, record count, authentication
//! results per record, policy-override reasons per record, and metadata error
//! entries. The defaults are deliberately finite. Parsing stops at the first
//! exceeded bound, so an input cannot make the parser allocate or recurse
//! without limit.
//!
//! # Deliberate limitations
//!
//! - This is a structural parser, not an XML Schema validator. Empty required
//!   fields, invalid IP addresses, malformed numbers, and invalid enumeration
//!   values are rejected, but semantic consistency beyond that (for example,
//!   whether an organisation actually owns the reported domain) is not checked.
//! - Unknown enum values, unknown entities, and unknown elements have different
//!   policies: unknown enum values are errors, unknown entities are errors, and
//!   unknown elements are ignored. The distinction is intentional.
//! - Relaxed alignment uses suffix matching and therefore approximates
//!   organizational-domain comparison without a Public Suffix List.
//! - [`DmarcReport::summarize`] groups the declared `<count>` values. It does
//!   not deduplicate rows and it cannot verify that counts describe real mail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use crate::dmarc::{AlignmentMode, DmarcDisposition, FailureOptions};

/// Fixed maximum length of an XML element or attribute name.
const MAX_XML_NAME_BYTES: usize = 128;

/// Limits applied while parsing an aggregate report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarcLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_elements: usize,
    pub max_text_bytes: usize,
    pub max_attribute_bytes: usize,
    pub max_attributes_per_element: usize,
    pub max_records: usize,
    pub max_auth_results_per_record: usize,
    pub max_reasons_per_record: usize,
    pub max_errors: usize,
}

impl Default for DmarcLimits {
    fn default() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024,
            max_depth: 32,
            max_elements: 100_000,
            max_text_bytes: 16 * 1024,
            max_attribute_bytes: 4 * 1024,
            max_attributes_per_element: 32,
            max_records: 10_000,
            max_auth_results_per_record: 128,
            max_reasons_per_record: 32,
            max_errors: 128,
        }
    }
}

/// A parsed `<feedback>` aggregate report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmarcReport {
    pub version: String,
    pub report_metadata: ReportMetadata,
    pub policy_published: PolicyPublished,
    pub records: Vec<ReportRecord>,
}

/// The `<report_metadata>` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportMetadata {
    pub org_name: String,
    pub email: String,
    pub report_id: String,
    pub date_range: DateRange,
    /// Repeated `<error>` entries. Empty entries are omitted.
    pub errors: Vec<String>,
}

/// Inclusive reporting interval in Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateRange {
    pub begin: u64,
    pub end: u64,
}

/// The `<policy_published>` section.
///
/// `domain` and `p` are required by the report schema. The remaining fields
/// are optional and stay `None` when the reporter omitted them; alignment
/// consumers should apply the RFC defaults (relaxed alignment) themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyPublished {
    pub domain: String,
    pub adkim: Option<AlignmentMode>,
    pub aspf: Option<AlignmentMode>,
    pub p: DmarcDisposition,
    pub sp: Option<DmarcDisposition>,
    pub pct: Option<u8>,
    pub fo: Option<FailureOptions>,
}

/// One `<record>` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRecord {
    pub row: Row,
    pub identifiers: Identifiers,
    pub auth_results: AuthResults,
}

/// The `<row>` section of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub source_ip: IpAddr,
    pub count: u64,
    pub policy_evaluated: PolicyEvaluated,
}

/// The DMARC evaluation recorded for a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEvaluated {
    pub disposition: DmarcDisposition,
    /// `None` when the reporter omitted the element.
    pub dkim: Option<AuthResult>,
    /// `None` when the reporter omitted the element.
    pub spf: Option<AuthResult>,
    pub reasons: Vec<PolicyOverrideReason>,
}

/// One `<reason>` entry explaining a policy override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyOverrideReason {
    pub kind: String,
    pub comment: Option<String>,
}

/// The `<identifiers>` section of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identifiers {
    pub header_from: String,
    pub envelope_from: Option<String>,
    pub envelope_to: Option<String>,
}

/// The `<auth_results>` section of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthResults {
    pub dkim: Vec<DkimAuthResult>,
    pub spf: Vec<SpfAuthResult>,
}

/// One `<dkim>` authentication result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimAuthResult {
    pub domain: String,
    pub selector: Option<String>,
    pub result: AuthResult,
    pub human_result: Option<String>,
}

/// One `<spf>` authentication result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpfAuthResult {
    pub domain: String,
    /// The optional `<scope>` value (`mfrom`, `helo`, ...), preserved verbatim.
    pub scope: Option<String>,
    pub result: AuthResult,
}

/// Authentication result values used by aggregate reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthResult {
    None,
    Pass,
    Fail,
    Policy,
    Neutral,
    TempError,
    PermError,
    /// SPF-only in common reports, but accepted wherever a result appears.
    SoftFail,
}

impl AuthResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Policy => "policy",
            Self::Neutral => "neutral",
            Self::TempError => "temperror",
            Self::PermError => "permerror",
            Self::SoftFail => "softfail",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "pass" => Some(Self::Pass),
            "fail" => Some(Self::Fail),
            "policy" => Some(Self::Policy),
            "neutral" => Some(Self::Neutral),
            "temperror" => Some(Self::TempError),
            "permerror" => Some(Self::PermError),
            "softfail" => Some(Self::SoftFail),
            _ => None,
        }
    }
}

impl fmt::Display for AuthResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse a report with default bounds.
pub fn parse(input: &str) -> Result<DmarcReport, DmarcReportError> {
    parse_with_limits(input, DmarcLimits::default())
}

/// Parse a report from bytes with default bounds.
pub fn parse_bytes(input: &[u8]) -> Result<DmarcReport, DmarcReportError> {
    parse_bytes_with_limits(input, DmarcLimits::default())
}

/// Parse a report with explicit bounds.
pub fn parse_with_limits(
    input: &str,
    limits: DmarcLimits,
) -> Result<DmarcReport, DmarcReportError> {
    parse_bytes_with_limits(input.as_bytes(), limits)
}

/// Parse a report from bytes with explicit bounds.
pub fn parse_bytes_with_limits(
    input: &[u8],
    limits: DmarcLimits,
) -> Result<DmarcReport, DmarcReportError> {
    if input.len() > limits.max_bytes {
        return Err(DmarcReportError::InputTooLarge {
            bytes: input.len(),
            limit: limits.max_bytes,
        });
    }
    if let Err(error) = std::str::from_utf8(input) {
        return Err(DmarcReportError::InvalidUtf8 {
            offset: error.valid_up_to(),
        });
    }
    let root = XmlParser::new(input, limits).parse_document()?;
    build_report(&root, &limits)
}

impl DmarcReport {
    /// Parse a report with default bounds.
    pub fn parse(input: &str) -> Result<Self, DmarcReportError> {
        parse(input)
    }

    /// Parse a report with explicit bounds.
    pub fn parse_with_limits(input: &str, limits: DmarcLimits) -> Result<Self, DmarcReportError> {
        parse_with_limits(input, limits)
    }
}

/// Why an aggregate report could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DmarcReportError {
    /// The input exceeds [`DmarcLimits::max_bytes`].
    InputTooLarge { bytes: usize, limit: usize },
    /// The input is not valid UTF-8.
    InvalidUtf8 { offset: usize },
    /// A DTD or other declaration was encountered. DTDs are never processed.
    DoctypeNotAllowed { line: usize },
    /// The XML is syntactically invalid.
    MalformedXml { line: usize, detail: String },
    /// An end tag does not match the open element.
    MismatchedTag {
        line: usize,
        expected: String,
        found: String,
    },
    /// The document ended inside markup.
    UnexpectedEof { line: usize, detail: String },
    /// A structural or resource bound was exceeded.
    LimitExceeded {
        line: usize,
        kind: LimitKind,
        max: usize,
    },
    /// A required element is absent.
    MissingElement {
        line: usize,
        parent: String,
        element: String,
    },
    /// A known single-valued element appears more than once.
    DuplicateElement {
        line: usize,
        parent: String,
        element: String,
    },
    /// A known element has an invalid or empty value.
    InvalidValue {
        line: usize,
        element: String,
        detail: String,
    },
    /// The document root is not `<feedback>`.
    UnexpectedRoot { line: usize, element: String },
}

/// Which bound was exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Depth,
    Elements,
    Text,
    Attribute,
    AttributesPerElement,
    Records,
    AuthResults,
    Reasons,
    Errors,
}

impl fmt::Display for DmarcReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { bytes, limit } => {
                write!(f, "DMARC report input is {bytes} bytes; limit is {limit}")
            }
            Self::InvalidUtf8 { offset } => {
                write!(f, "DMARC report input is not UTF-8 at byte {offset}")
            }
            Self::DoctypeNotAllowed { line } => {
                write!(
                    f,
                    "line {line}: DOCTYPE/DTD is not allowed in a DMARC report"
                )
            }
            Self::MalformedXml { line, detail } => {
                write!(f, "line {line}: malformed XML: {detail}")
            }
            Self::MismatchedTag {
                line,
                expected,
                found,
            } => write!(
                f,
                "line {line}: mismatched end tag; expected </{expected}>, found </{found}>"
            ),
            Self::UnexpectedEof { line, detail } => {
                write!(f, "line {line}: unexpected end of XML: {detail}")
            }
            Self::LimitExceeded { line, kind, max } => {
                write!(f, "line {line}: {kind:?} limit of {max} exceeded")
            }
            Self::MissingElement {
                line,
                parent,
                element,
            } => write!(
                f,
                "line {line}: <{parent}> is missing required element <{element}>"
            ),
            Self::DuplicateElement {
                line,
                parent,
                element,
            } => write!(
                f,
                "line {line}: <{parent}> contains duplicate <{element}> element"
            ),
            Self::InvalidValue {
                line,
                element,
                detail,
            } => write!(f, "line {line}: invalid <{element}> value: {detail}"),
            Self::UnexpectedRoot { line, element } => {
                write!(
                    f,
                    "line {line}: expected <feedback> root, found <{element}>"
                )
            }
        }
    }
}

impl std::error::Error for DmarcReportError {}

/// Limits for [`DmarcReport::summarize_with_limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryLimits {
    pub max_source_ips: usize,
    pub max_domains: usize,
}

impl Default for SummaryLimits {
    fn default() -> Self {
        Self {
            max_source_ips: 10_000,
            max_domains: 10_000,
        }
    }
}

/// Declared message totals split by disposition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DispositionTotals {
    pub none: u64,
    pub quarantine: u64,
    pub reject: u64,
}

/// Bounded aggregate view of a report.
///
/// `by_source_ip` and `by_disposition` use the declared `<count>`. Domains in
/// `header_from_domains` and `aligned_domains` are normalized to lowercase and
/// have a trailing dot removed. `aligned_domains` credits each distinct
/// authenticated domain that passed and aligned with the row's Header From
/// domain with that row's full count; a row with two aligned domains therefore
/// appears under both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DmarcSummary {
    pub total_count: u64,
    pub by_disposition: DispositionTotals,
    pub by_source_ip: BTreeMap<IpAddr, u64>,
    pub header_from_domains: BTreeMap<String, u64>,
    pub aligned_domains: BTreeMap<String, u64>,
}

/// Why a summary could not be produced within its bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DmarcSummaryError {
    CountOverflow,
    SourceIpLimitExceeded { limit: usize },
    DomainLimitExceeded { limit: usize },
}

impl fmt::Display for DmarcSummaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CountOverflow => f.write_str("DMARC report count total overflowed u64"),
            Self::SourceIpLimitExceeded { limit } => {
                write!(f, "DMARC summary source IP limit of {limit} exceeded")
            }
            Self::DomainLimitExceeded { limit } => {
                write!(f, "DMARC summary domain limit of {limit} exceeded")
            }
        }
    }
}

impl std::error::Error for DmarcSummaryError {}

impl DmarcReport {
    /// Summarize with [`SummaryLimits::default`].
    pub fn summarize(&self) -> Result<DmarcSummary, DmarcSummaryError> {
        self.summarize_with_limits(SummaryLimits::default())
    }

    /// Summarize the report, failing instead of growing maps past `limits`.
    pub fn summarize_with_limits(
        &self,
        limits: SummaryLimits,
    ) -> Result<DmarcSummary, DmarcSummaryError> {
        let adkim = self
            .policy_published
            .adkim
            .unwrap_or(AlignmentMode::Relaxed);
        let aspf = self.policy_published.aspf.unwrap_or(AlignmentMode::Relaxed);
        let mut summary = DmarcSummary::default();

        for record in &self.records {
            let count = record.row.count;
            summary.total_count = summary
                .total_count
                .checked_add(count)
                .ok_or(DmarcSummaryError::CountOverflow)?;
            let bucket = match record.row.policy_evaluated.disposition {
                DmarcDisposition::None => &mut summary.by_disposition.none,
                DmarcDisposition::Quarantine => &mut summary.by_disposition.quarantine,
                DmarcDisposition::Reject => &mut summary.by_disposition.reject,
            };
            *bucket = bucket
                .checked_add(count)
                .ok_or(DmarcSummaryError::CountOverflow)?;

            bump_source_ip(
                &mut summary.by_source_ip,
                record.row.source_ip,
                count,
                limits.max_source_ips,
            )?;

            let header_from = normalize_domain(&record.identifiers.header_from);
            bump_domain(
                &mut summary.header_from_domains,
                header_from.clone(),
                count,
                limits.max_domains,
            )?;

            let mut aligned = BTreeSet::new();
            for dkim in &record.auth_results.dkim {
                if dkim.result == AuthResult::Pass
                    && aligned_domain(&dkim.domain, &header_from, adkim)
                {
                    aligned.insert(normalize_domain(&dkim.domain));
                }
            }
            for spf in &record.auth_results.spf {
                if spf.result == AuthResult::Pass && aligned_domain(&spf.domain, &header_from, aspf)
                {
                    aligned.insert(normalize_domain(&spf.domain));
                }
            }
            for domain in aligned {
                bump_domain(
                    &mut summary.aligned_domains,
                    domain,
                    count,
                    limits.max_domains,
                )?;
            }
        }

        Ok(summary)
    }
}

fn bump_source_ip(
    map: &mut BTreeMap<IpAddr, u64>,
    source_ip: IpAddr,
    count: u64,
    limit: usize,
) -> Result<(), DmarcSummaryError> {
    if let Some(existing) = map.get_mut(&source_ip) {
        *existing = existing
            .checked_add(count)
            .ok_or(DmarcSummaryError::CountOverflow)?;
        return Ok(());
    }
    if map.len() >= limit {
        return Err(DmarcSummaryError::SourceIpLimitExceeded { limit });
    }
    map.insert(source_ip, count);
    Ok(())
}

fn bump_domain(
    map: &mut BTreeMap<String, u64>,
    domain: String,
    count: u64,
    limit: usize,
) -> Result<(), DmarcSummaryError> {
    if let Some(existing) = map.get_mut(&domain) {
        *existing = existing
            .checked_add(count)
            .ok_or(DmarcSummaryError::CountOverflow)?;
        return Ok(());
    }
    if map.len() >= limit {
        return Err(DmarcSummaryError::DomainLimitExceeded { limit });
    }
    map.insert(domain, count);
    Ok(())
}

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn aligned_domain(candidate: &str, header_from: &str, mode: AlignmentMode) -> bool {
    let candidate = normalize_domain(candidate);
    if candidate == header_from {
        return true;
    }
    if mode == AlignmentMode::Strict {
        return false;
    }
    is_subdomain(&candidate, header_from) || is_subdomain(header_from, &candidate)
}

fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.ends_with(parent)
        && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

// ---------------------------------------------------------------------------
// Typed model construction
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct XmlElement {
    name: String,
    line: usize,
    children: Vec<XmlElement>,
    text: String,
}

impl XmlElement {
    fn local_name(&self) -> &str {
        local_name(&self.name)
    }
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn build_report(root: &XmlElement, limits: &DmarcLimits) -> Result<DmarcReport, DmarcReportError> {
    if root.local_name() != "feedback" {
        return Err(DmarcReportError::UnexpectedRoot {
            line: root.line,
            element: root.name.clone(),
        });
    }

    let version = required_text(root, "version")?;
    let metadata = parse_metadata(required(root, "report_metadata")?, limits)?;
    let policy = parse_policy(required(root, "policy_published")?)?;

    let mut records = Vec::new();
    for child in &root.children {
        if child.local_name() != "record" {
            continue;
        }
        if records.len() >= limits.max_records {
            return Err(DmarcReportError::LimitExceeded {
                line: child.line,
                kind: LimitKind::Records,
                max: limits.max_records,
            });
        }
        records.push(parse_record(child, limits)?);
    }

    Ok(DmarcReport {
        version,
        report_metadata: metadata,
        policy_published: policy,
        records,
    })
}

fn parse_metadata(
    element: &XmlElement,
    limits: &DmarcLimits,
) -> Result<ReportMetadata, DmarcReportError> {
    let org_name = required_text(element, "org_name")?;
    let email = required_text(element, "email")?;
    let report_id = required_text(element, "report_id")?;
    let date_range_element = required(element, "date_range")?;
    let begin = required_u64(date_range_element, "begin")?;
    let end = required_u64(date_range_element, "end")?;
    if end < begin {
        return Err(invalid_value(
            date_range_element,
            format!("end {end} precedes begin {begin}"),
        ));
    }

    let mut errors = Vec::new();
    for child in &element.children {
        if child.local_name() != "error" {
            continue;
        }
        if errors.len() >= limits.max_errors {
            return Err(DmarcReportError::LimitExceeded {
                line: child.line,
                kind: LimitKind::Errors,
                max: limits.max_errors,
            });
        }
        let value = text_of(child)?;
        if !value.is_empty() {
            errors.push(value.to_string());
        }
    }

    Ok(ReportMetadata {
        org_name,
        email,
        report_id,
        date_range: DateRange { begin, end },
        errors,
    })
}

fn parse_policy(element: &XmlElement) -> Result<PolicyPublished, DmarcReportError> {
    let domain = required_text(element, "domain")?;
    let p = required_value_enum(element, "p", "disposition", parse_disposition)?;
    let adkim = optional_value_enum(element, "adkim", "alignment", parse_alignment)?;
    let aspf = optional_value_enum(element, "aspf", "alignment", parse_alignment)?;
    let sp = optional_value_enum(element, "sp", "disposition", parse_disposition)?;
    let pct = optional_value(element, "pct", parse_pct, "percentage")?;
    let fo = optional_value(element, "fo", parse_failure_options, "failure options")?;
    Ok(PolicyPublished {
        domain,
        adkim,
        aspf,
        p,
        sp,
        pct,
        fo,
    })
}

fn parse_record(
    element: &XmlElement,
    limits: &DmarcLimits,
) -> Result<ReportRecord, DmarcReportError> {
    Ok(ReportRecord {
        row: parse_row(required(element, "row")?, limits)?,
        identifiers: parse_identifiers(required(element, "identifiers")?)?,
        auth_results: parse_auth_results(required(element, "auth_results")?, limits)?,
    })
}

fn parse_row(element: &XmlElement, limits: &DmarcLimits) -> Result<Row, DmarcReportError> {
    let (source_element, source_text) = required_text_element(element, "source_ip")?;
    let source_ip = source_text.parse::<IpAddr>().map_err(|_| {
        invalid_value(
            source_element,
            format!("`{source_text}` is not an IP address"),
        )
    })?;
    let count = required_u64(element, "count")?;
    let evaluated_element = required(element, "policy_evaluated")?;
    let disposition = required_value_enum(
        evaluated_element,
        "disposition",
        "disposition",
        parse_disposition,
    )?;
    let dkim = optional_value_enum(
        evaluated_element,
        "dkim",
        "authentication result",
        AuthResult::parse,
    )?;
    let spf = optional_value_enum(
        evaluated_element,
        "spf",
        "authentication result",
        AuthResult::parse,
    )?;

    let mut reasons = Vec::new();
    for child in &evaluated_element.children {
        if child.local_name() != "reason" {
            continue;
        }
        if reasons.len() >= limits.max_reasons_per_record {
            return Err(DmarcReportError::LimitExceeded {
                line: child.line,
                kind: LimitKind::Reasons,
                max: limits.max_reasons_per_record,
            });
        }
        let kind = required_text(child, "type")?;
        let comment = optional_text(child, "comment")?;
        reasons.push(PolicyOverrideReason { kind, comment });
    }

    Ok(Row {
        source_ip,
        count,
        policy_evaluated: PolicyEvaluated {
            disposition,
            dkim,
            spf,
            reasons,
        },
    })
}

fn parse_identifiers(element: &XmlElement) -> Result<Identifiers, DmarcReportError> {
    Ok(Identifiers {
        header_from: required_text(element, "header_from")?,
        envelope_from: optional_text(element, "envelope_from")?,
        envelope_to: optional_text(element, "envelope_to")?,
    })
}

fn parse_auth_results(
    element: &XmlElement,
    limits: &DmarcLimits,
) -> Result<AuthResults, DmarcReportError> {
    let mut dkim = Vec::new();
    let mut spf = Vec::new();
    let mut total = 0usize;
    for child in &element.children {
        let is_dkim = child.local_name() == "dkim";
        let is_spf = child.local_name() == "spf";
        if !is_dkim && !is_spf {
            continue;
        }
        if total >= limits.max_auth_results_per_record {
            return Err(DmarcReportError::LimitExceeded {
                line: child.line,
                kind: LimitKind::AuthResults,
                max: limits.max_auth_results_per_record,
            });
        }
        total += 1;
        if is_dkim {
            dkim.push(parse_dkim_result(child)?);
        } else {
            spf.push(parse_spf_result(child)?);
        }
    }
    Ok(AuthResults { dkim, spf })
}

fn parse_dkim_result(element: &XmlElement) -> Result<DkimAuthResult, DmarcReportError> {
    Ok(DkimAuthResult {
        domain: required_text(element, "domain")?,
        selector: optional_text(element, "selector")?,
        result: required_value_enum(
            element,
            "result",
            "authentication result",
            AuthResult::parse,
        )?,
        human_result: optional_text(element, "human_result")?,
    })
}

fn parse_spf_result(element: &XmlElement) -> Result<SpfAuthResult, DmarcReportError> {
    Ok(SpfAuthResult {
        domain: required_text(element, "domain")?,
        scope: optional_text(element, "scope")?,
        result: required_value_enum(
            element,
            "result",
            "authentication result",
            AuthResult::parse,
        )?,
    })
}

fn required<'a>(parent: &'a XmlElement, name: &str) -> Result<&'a XmlElement, DmarcReportError> {
    let mut found = None;
    for child in &parent.children {
        if child.local_name() != name {
            continue;
        }
        if found.is_some() {
            return Err(DmarcReportError::DuplicateElement {
                line: child.line,
                parent: parent.local_name().to_string(),
                element: name.to_string(),
            });
        }
        found = Some(child);
    }
    found.ok_or_else(|| DmarcReportError::MissingElement {
        line: parent.line,
        parent: parent.local_name().to_string(),
        element: name.to_string(),
    })
}

fn optional<'a>(
    parent: &'a XmlElement,
    name: &str,
) -> Result<Option<&'a XmlElement>, DmarcReportError> {
    let mut found = None;
    for child in &parent.children {
        if child.local_name() != name {
            continue;
        }
        if found.is_some() {
            return Err(DmarcReportError::DuplicateElement {
                line: child.line,
                parent: parent.local_name().to_string(),
                element: name.to_string(),
            });
        }
        found = Some(child);
    }
    Ok(found)
}

fn text_of(element: &XmlElement) -> Result<&str, DmarcReportError> {
    if !element.children.is_empty() {
        return Err(invalid_value(
            element,
            "expected text content, found nested elements",
        ));
    }
    Ok(element.text.trim())
}

fn required_text_element<'a>(
    parent: &'a XmlElement,
    name: &str,
) -> Result<(&'a XmlElement, &'a str), DmarcReportError> {
    let element = required(parent, name)?;
    let text = text_of(element)?;
    if text.is_empty() {
        return Err(invalid_value(element, "must not be empty"));
    }
    Ok((element, text))
}

fn required_text(parent: &XmlElement, name: &str) -> Result<String, DmarcReportError> {
    let (_, text) = required_text_element(parent, name)?;
    Ok(text.to_string())
}

fn optional_text(parent: &XmlElement, name: &str) -> Result<Option<String>, DmarcReportError> {
    let Some(element) = optional(parent, name)? else {
        return Ok(None);
    };
    let text = text_of(element)?;
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text.to_string()))
    }
}

fn required_u64(parent: &XmlElement, name: &str) -> Result<u64, DmarcReportError> {
    let (element, text) = required_text_element(parent, name)?;
    parse_u64(text).map_err(|detail| invalid_value(element, detail))
}

fn required_value_enum<T>(
    parent: &XmlElement,
    name: &str,
    expected: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<T, DmarcReportError> {
    let (element, text) = required_text_element(parent, name)?;
    parse(text)
        .ok_or_else(|| invalid_value(element, format!("expected {expected}, found `{text}`")))
}

fn optional_value_enum<T>(
    parent: &XmlElement,
    name: &str,
    expected: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, DmarcReportError> {
    let Some(element) = optional(parent, name)? else {
        return Ok(None);
    };
    let text = text_of(element)?;
    if text.is_empty() {
        return Ok(None);
    }
    parse(text)
        .map(Some)
        .ok_or_else(|| invalid_value(element, format!("expected {expected}, found `{text}`")))
}

fn optional_value<T>(
    parent: &XmlElement,
    name: &str,
    parse: fn(&str) -> Option<T>,
    expected: &str,
) -> Result<Option<T>, DmarcReportError> {
    let Some(element) = optional(parent, name)? else {
        return Ok(None);
    };
    let text = text_of(element)?;
    if text.is_empty() {
        return Ok(None);
    }
    parse(text)
        .map(Some)
        .ok_or_else(|| invalid_value(element, format!("expected {expected}, found `{text}`")))
}

fn invalid_value(element: &XmlElement, detail: impl Into<String>) -> DmarcReportError {
    DmarcReportError::InvalidValue {
        line: element.line,
        element: element.local_name().to_string(),
        detail: detail.into(),
    }
}

fn parse_disposition(value: &str) -> Option<DmarcDisposition> {
    match value.to_ascii_lowercase().as_str() {
        "none" => Some(DmarcDisposition::None),
        "quarantine" => Some(DmarcDisposition::Quarantine),
        "reject" => Some(DmarcDisposition::Reject),
        _ => None,
    }
}

fn parse_alignment(value: &str) -> Option<AlignmentMode> {
    match value.to_ascii_lowercase().as_str() {
        "r" => Some(AlignmentMode::Relaxed),
        "s" => Some(AlignmentMode::Strict),
        _ => None,
    }
}

fn parse_pct(value: &str) -> Option<u8> {
    if value.is_empty() || value.len() > 3 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u8>().ok().filter(|pct| *pct <= 100)
}

fn parse_failure_options(value: &str) -> Option<FailureOptions> {
    let mut options = FailureOptions::default();
    let mut zero = false;
    for part in value.split(':') {
        match part.trim().to_ascii_lowercase().as_str() {
            "0" => zero = true,
            "1" => options.all_failures = true,
            "d" => options.dkim_failure = true,
            "s" => options.spf_failure = true,
            _ => return None,
        }
    }
    if zero && (options.all_failures || options.dkim_failure || options.spf_failure) {
        return None;
    }
    Some(options)
}

fn parse_u64(value: &str) -> Result<u64, String> {
    if value.is_empty() {
        return Err("value is empty".to_string());
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("`{value}` is not a non-negative decimal integer"));
    }
    value
        .parse::<u64>()
        .map_err(|_| format!("`{value}` does not fit in u64"))
}

// ---------------------------------------------------------------------------
// Bounded XML tokenizer/parser
// ---------------------------------------------------------------------------

struct XmlParser<'a> {
    input: &'a [u8],
    pos: usize,
    line: usize,
    limits: DmarcLimits,
    elements: usize,
}

impl<'a> XmlParser<'a> {
    fn new(input: &'a [u8], limits: DmarcLimits) -> Self {
        Self {
            input,
            pos: 0,
            line: 1,
            limits,
            elements: 0,
        }
    }

    fn parse_document(mut self) -> Result<XmlElement, DmarcReportError> {
        if self.input.starts_with(&[0xEF, 0xBB, 0xBF]) {
            self.pos = 3;
        }
        self.skip_misc()?;
        if self.eof() {
            return Err(self.malformed("document has no root element"));
        }
        if self.peek() != Some(b'<') {
            return Err(self.malformed("document does not begin with an element"));
        }
        let root = self.parse_element(1)?;
        self.skip_misc()?;
        if !self.eof() {
            return Err(self.malformed("unexpected content after the root element"));
        }
        Ok(root)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement, DmarcReportError> {
        if depth > self.limits.max_depth {
            return Err(DmarcReportError::LimitExceeded {
                line: self.line,
                kind: LimitKind::Depth,
                max: self.limits.max_depth,
            });
        }
        if self.elements >= self.limits.max_elements {
            return Err(DmarcReportError::LimitExceeded {
                line: self.line,
                kind: LimitKind::Elements,
                max: self.limits.max_elements,
            });
        }
        self.elements += 1;

        let line = self.line;
        self.expect_byte(b'<')?;
        let name = self.parse_name()?;
        self.parse_attributes(&name)?;
        if self.consume(b"/>") {
            return Ok(XmlElement {
                name,
                line,
                children: Vec::new(),
                text: String::new(),
            });
        }
        self.expect_byte(b'>')?;

        let mut element = XmlElement {
            name,
            line,
            children: Vec::new(),
            text: String::new(),
        };
        loop {
            if self.eof() {
                return Err(DmarcReportError::UnexpectedEof {
                    line: self.line,
                    detail: format!("element <{}> is not closed", element.name),
                });
            }
            if self.starts_with(b"</") {
                let end_line = self.line;
                self.advance(2);
                let found = self.parse_name()?;
                self.skip_whitespace();
                self.expect_byte(b'>')?;
                if found != element.name {
                    return Err(DmarcReportError::MismatchedTag {
                        line: end_line,
                        expected: element.name,
                        found,
                    });
                }
                return Ok(element);
            }
            if self.starts_with(b"<!--") {
                self.skip_comment()?;
                continue;
            }
            if self.starts_with(b"<![CDATA[") {
                self.parse_cdata(&mut element)?;
                continue;
            }
            if self.starts_with(b"<?") {
                self.skip_processing_instruction()?;
                continue;
            }
            if self.starts_with(b"<!") {
                return Err(self.declaration_error());
            }
            if self.peek() == Some(b'<') {
                let child = self.parse_element(depth + 1)?;
                element.children.push(child);
                continue;
            }
            self.parse_character_data(&mut element)?;
        }
    }

    fn parse_attributes(&mut self, element: &str) -> Result<(), DmarcReportError> {
        let mut names: Vec<String> = Vec::new();
        loop {
            self.skip_whitespace();
            if self.eof() {
                return Err(DmarcReportError::UnexpectedEof {
                    line: self.line,
                    detail: format!("attributes of <{element}> are not closed"),
                });
            }
            if self.peek() == Some(b'>') || self.starts_with(b"/>") {
                return Ok(());
            }
            if names.len() >= self.limits.max_attributes_per_element {
                return Err(DmarcReportError::LimitExceeded {
                    line: self.line,
                    kind: LimitKind::AttributesPerElement,
                    max: self.limits.max_attributes_per_element,
                });
            }

            let line = self.line;
            let name = self.parse_name()?;
            if names.contains(&name) {
                return Err(DmarcReportError::MalformedXml {
                    line,
                    detail: format!("duplicate attribute `{name}` on <{element}>"),
                });
            }
            names.push(name);

            self.skip_whitespace();
            self.expect_byte(b'=')?;
            self.skip_whitespace();
            let quote = match self.peek() {
                Some(b'"') => b'"',
                Some(b'\'') => b'\'',
                _ => return Err(self.malformed("attribute value is not quoted")),
            };
            self.advance(1);
            let value_line = self.line;
            let start = self.pos;
            while let Some(byte) = self.peek() {
                if byte == quote {
                    break;
                }
                self.advance(1);
            }
            if self.eof() {
                return Err(DmarcReportError::UnexpectedEof {
                    line: self.line,
                    detail: "attribute value is not terminated".to_string(),
                });
            }
            let raw = &self.input[start..self.pos];
            validate_xml_characters(raw, value_line)?;
            let value = decode_entities(raw, value_line)?;
            if value.len() > self.limits.max_attribute_bytes {
                return Err(DmarcReportError::LimitExceeded {
                    line: value_line,
                    kind: LimitKind::Attribute,
                    max: self.limits.max_attribute_bytes,
                });
            }
            self.advance(1);
        }
    }

    fn parse_character_data(&mut self, element: &mut XmlElement) -> Result<(), DmarcReportError> {
        let line = self.line;
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte == b'<' {
                break;
            }
            self.advance(1);
        }
        let raw = &self.input[start..self.pos];
        validate_xml_characters(raw, line)?;
        let decoded = decode_entities(raw, line)?;
        self.append_text(element, &decoded, line)
    }

    fn parse_cdata(&mut self, element: &mut XmlElement) -> Result<(), DmarcReportError> {
        let line = self.line;
        self.advance(9);
        let start = self.pos;
        while !self.starts_with(b"]]>") {
            if self.eof() {
                return Err(DmarcReportError::UnexpectedEof {
                    line: self.line,
                    detail: "CDATA section is not terminated".to_string(),
                });
            }
            self.advance(1);
        }
        let raw = &self.input[start..self.pos];
        validate_xml_characters(raw, line)?;
        let decoded = std::str::from_utf8(raw)
            .map_err(|_| DmarcReportError::MalformedXml {
                line,
                detail: "CDATA is not valid UTF-8".to_string(),
            })?
            .to_string();
        self.advance(3);
        self.append_text(element, &decoded, line)
    }

    fn append_text(
        &self,
        element: &mut XmlElement,
        decoded: &str,
        line: usize,
    ) -> Result<(), DmarcReportError> {
        if decoded.is_empty() {
            return Ok(());
        }
        let whitespace_only = decoded.bytes().all(|byte| byte.is_ascii_whitespace());
        if whitespace_only && (element.text.is_empty() || !element.children.is_empty()) {
            return Ok(());
        }
        if element.text.len() + decoded.len() > self.limits.max_text_bytes {
            return Err(DmarcReportError::LimitExceeded {
                line,
                kind: LimitKind::Text,
                max: self.limits.max_text_bytes,
            });
        }
        element.text.push_str(decoded);
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String, DmarcReportError> {
        let line = self.line;
        let start = self.pos;
        while let Some(byte) = self.peek() {
            let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':');
            if !allowed {
                break;
            }
            self.advance(1);
        }
        if self.pos == start {
            return Err(self.malformed("expected an XML name"));
        }
        let name = std::str::from_utf8(&self.input[start..self.pos])
            .map_err(|_| DmarcReportError::MalformedXml {
                line,
                detail: "XML name is not valid UTF-8".to_string(),
            })?
            .to_string();
        let first = name.as_bytes()[0];
        if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b':')) {
            return Err(DmarcReportError::MalformedXml {
                line,
                detail: format!("`{name}` is not a valid XML name"),
            });
        }
        if name.len() > MAX_XML_NAME_BYTES {
            return Err(DmarcReportError::MalformedXml {
                line,
                detail: format!("XML name exceeds {MAX_XML_NAME_BYTES} bytes"),
            });
        }
        Ok(name)
    }

    fn skip_misc(&mut self) -> Result<(), DmarcReportError> {
        loop {
            self.skip_whitespace();
            if self.starts_with(b"<!--") {
                self.skip_comment()?;
            } else if self.starts_with(b"<?") {
                self.skip_processing_instruction()?;
            } else if self.starts_with(b"<!") {
                return Err(self.declaration_error());
            } else {
                return Ok(());
            }
        }
    }

    fn skip_comment(&mut self) -> Result<(), DmarcReportError> {
        self.advance(4);
        while !self.starts_with(b"-->") {
            if self.eof() {
                return Err(DmarcReportError::UnexpectedEof {
                    line: self.line,
                    detail: "comment is not terminated".to_string(),
                });
            }
            self.advance(1);
        }
        self.advance(3);
        Ok(())
    }

    fn skip_processing_instruction(&mut self) -> Result<(), DmarcReportError> {
        self.advance(2);
        while !self.starts_with(b"?>") {
            if self.eof() {
                return Err(DmarcReportError::UnexpectedEof {
                    line: self.line,
                    detail: "processing instruction is not terminated".to_string(),
                });
            }
            self.advance(1);
        }
        self.advance(2);
        Ok(())
    }

    fn declaration_error(&self) -> DmarcReportError {
        let rest = &self.input[self.pos..];
        if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case(b"<!doctype") {
            DmarcReportError::DoctypeNotAllowed { line: self.line }
        } else {
            DmarcReportError::MalformedXml {
                line: self.line,
                detail: "unsupported markup declaration".to_string(),
            }
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some(byte) = self.peek() {
            if !byte.is_ascii_whitespace() {
                break;
            }
            self.advance(1);
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), DmarcReportError> {
        if self.peek() != Some(expected) {
            return Err(self.malformed(format!("expected `{}`", char::from(expected))));
        }
        self.advance(1);
        Ok(())
    }

    fn consume(&mut self, prefix: &[u8]) -> bool {
        if self.starts_with(prefix) {
            self.advance(prefix.len());
            true
        } else {
            false
        }
    }

    fn starts_with(&self, prefix: &[u8]) -> bool {
        self.input[self.pos..].starts_with(prefix)
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn advance(&mut self, count: usize) {
        let end = (self.pos + count).min(self.input.len());
        for byte in &self.input[self.pos..end] {
            if *byte == b'\n' {
                self.line += 1;
            }
        }
        self.pos = end;
    }

    fn malformed(&self, detail: impl Into<String>) -> DmarcReportError {
        DmarcReportError::MalformedXml {
            line: self.line,
            detail: detail.into(),
        }
    }
}

fn validate_xml_characters(raw: &[u8], line: usize) -> Result<(), DmarcReportError> {
    if raw
        .iter()
        .any(|byte| *byte < 0x20 && !matches!(*byte, b'\t' | b'\n' | b'\r'))
    {
        return Err(DmarcReportError::MalformedXml {
            line,
            detail: "control character is not allowed in XML content".to_string(),
        });
    }
    Ok(())
}

fn decode_entities(raw: &[u8], start_line: usize) -> Result<String, DmarcReportError> {
    let text = std::str::from_utf8(raw).map_err(|_| DmarcReportError::MalformedXml {
        line: start_line,
        detail: "character data is not valid UTF-8".to_string(),
    })?;
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut offset = 0;
    let mut line = start_line;

    while offset < bytes.len() {
        if bytes[offset] == b'&' {
            let (decoded, consumed) = parse_entity(&bytes[offset..], line)?;
            output.push(decoded);
            if decoded == '\n' {
                line += 1;
            }
            offset += consumed;
            continue;
        }
        let start = offset;
        while offset < bytes.len() && bytes[offset] != b'&' {
            if bytes[offset] == b'\n' {
                line += 1;
            }
            offset += 1;
        }
        let segment = text
            .get(start..offset)
            .ok_or_else(|| DmarcReportError::MalformedXml {
                line,
                detail: "character data splits a UTF-8 sequence".to_string(),
            })?;
        output.push_str(segment);
    }

    Ok(output)
}

fn parse_entity(raw: &[u8], line: usize) -> Result<(char, usize), DmarcReportError> {
    let semicolon = raw
        .iter()
        .take(33)
        .position(|byte| *byte == b';')
        .ok_or_else(|| DmarcReportError::MalformedXml {
            line,
            detail: "unterminated entity reference".to_string(),
        })?;
    let body = &raw[1..semicolon];
    let decoded = match body {
        b"amp" => '&',
        b"lt" => '<',
        b"gt" => '>',
        b"quot" => '"',
        b"apos" => '\'',
        _ if body.starts_with(b"#") => parse_character_reference(body, line)?,
        _ => {
            let name = std::str::from_utf8(body).unwrap_or("?");
            return Err(DmarcReportError::MalformedXml {
                line,
                detail: format!("unknown entity `&{name};`"),
            });
        }
    };
    Ok((decoded, semicolon + 1))
}

fn parse_character_reference(body: &[u8], line: usize) -> Result<char, DmarcReportError> {
    let (digits, radix) = match body.get(1) {
        Some(b'x' | b'X') => (&body[2..], 16),
        Some(_) => (&body[1..], 10),
        None => {
            return Err(DmarcReportError::MalformedXml {
                line,
                detail: "empty character reference".to_string(),
            });
        }
    };
    if digits.is_empty() || digits.len() > 8 {
        return Err(DmarcReportError::MalformedXml {
            line,
            detail: "invalid character reference".to_string(),
        });
    }
    let digits = std::str::from_utf8(digits).map_err(|_| DmarcReportError::MalformedXml {
        line,
        detail: "character reference is not ASCII".to_string(),
    })?;
    let value = u32::from_str_radix(digits, radix).map_err(|_| DmarcReportError::MalformedXml {
        line,
        detail: "invalid character reference".to_string(),
    })?;
    let decoded = char::from_u32(value).ok_or_else(|| DmarcReportError::MalformedXml {
        line,
        detail: "character reference is not a Unicode scalar value".to_string(),
    })?;
    if decoded.is_control() && !matches!(decoded, '\t' | '\n' | '\r') {
        return Err(DmarcReportError::MalformedXml {
            line,
            detail: "character reference names a disallowed control character".to_string(),
        });
    }
    Ok(decoded)
}

/// Admin viewer: `POST /api/v1/admin/dmarc/report` with the XML of one
/// aggregate report (browsers unpack `.gz` first) returns its rows as JSON.
pub fn admin_router(
    authorizer: std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
) -> axum::Router {
    axum::Router::new()
        .route(
            "/api/v1/admin/dmarc/report",
            axum::routing::post(view_report),
        )
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(authorizer)
}

async fn view_report(
    axum::extract::State(authorizer): axum::extract::State<
        std::sync::Arc<dyn crate::admin_auth::AdminAuthorizer + Send + Sync>,
    >,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use serde_json::json;
    if !authorizer.authorize(&headers) {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    match report_json(&body) {
        Ok(value) => axum::Json(value).into_response(),
        Err(message) => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": message })),
        )
            .into_response(),
    }
}

fn report_json(body: &[u8]) -> Result<serde_json::Value, String> {
    let report =
        parse_bytes(body).map_err(|error| format!("not a DMARC aggregate report: {error}"))?;
    let result = |r: Option<AuthResult>| r.map_or("-", AuthResult::as_str);
    let rows: Vec<serde_json::Value> = report
        .records
        .iter()
        .map(|record| {
            let row = &record.row;
            serde_json::json!({
                "source_ip": row.source_ip.to_string(),
                "count": row.count,
                "disposition": row.policy_evaluated.disposition.to_string(),
                "dkim": result(row.policy_evaluated.dkim),
                "spf": result(row.policy_evaluated.spf),
                "header_from": record.identifiers.header_from,
            })
        })
        .collect();
    let meta = &report.report_metadata;
    Ok(serde_json::json!({
        "org_name": meta.org_name,
        "report_id": meta.report_id,
        "begin": meta.date_range.begin,
        "end": meta.date_range.end,
        "domain": report.policy_published.domain,
        "policy": report.policy_published.p.to_string(),
        "rows": rows,
    }))
}

#[cfg(test)]
mod viewer_tests {
    #[test]
    fn aggregate_reports_become_rows() {
        let xml = r#"<feedback><version>1.0</version><report_metadata><org_name>google.com</org_name>
<email>noreply@google.com</email><report_id>42</report_id>
<date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata>
<policy_published><domain>example.com</domain><p>quarantine</p></policy_published>
<record><row><source_ip>192.0.2.7</source_ip><count>3</count>
<policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>example.com</header_from></identifiers>
<auth_results><spf><domain>example.com</domain><result>fail</result></spf></auth_results></record>
</feedback>"#;
        let value = super::report_json(xml.as_bytes()).unwrap();
        assert_eq!(value["domain"], "example.com");
        assert_eq!(value["policy"], "quarantine");
        assert_eq!(value["rows"][0]["source_ip"], "192.0.2.7");
        assert_eq!(value["rows"][0]["count"], 3);
        assert_eq!(value["rows"][0]["dkim"], "pass");
        assert_eq!(value["rows"][0]["spf"], "fail");
        assert!(super::report_json(b"<html/>").is_err());
    }
}
