//! Legacy SpamAssassin `local.cf` / `user_prefs` import and export.
//!
//! **Compatibility and import only.** This module parses an existing
//! SpamAssassin configuration into an inert, typed description and can
//! re-emit the original document. It does not embed, invoke, emulate or
//! replace SpamAssassin: no rules are compiled, no message is scanned or
//! scored, no Bayes database is opened or created, and no DNS/RBL query is
//! made. Imported values do not activate antispam behavior in rmail.
//!
//! # Supported directives
//!
//! * `required_score` (and its deprecated alias `required_hits`)
//! * `rewrite_header` for `Subject`, `From` and `To`
//! * `report_safe` (`0`, `1`, `2`)
//! * `ok_languages`, `ok_locales` (`all` or a list of codes)
//! * `whitelist_from` / `welcomelist_from`
//! * `blacklist_from` / `blocklist_from`
//! * `score` with one or four values, including relative `(n)` values
//! * `bayes_auto_learn`, `bayes_auto_learn_threshold_nonspam`,
//!   `bayes_auto_learn_threshold_spam`, `bayes_min_ham_num`,
//!   `bayes_min_spam_num`, `bayes_path`, `bayes_file_mode`,
//!   `bayes_ignore_header`, `bayes_ignore_from`, `bayes_ignore_to`
//! * any other `bayes_*` directive, preserved in [`BayesSettings::other`]
//! * `dns_available` (`yes`/`1`, `no`/`0`, `test`, `test: domain ...`).
//!   The typed default is `test`, matching legacy SpamAssassin 3.x; an
//!   explicit `dns_available yes` remains `Yes`.
//! * `skip_rbl_checks`, `use_bayes`
//! * `tests NAME on|off|1|0` compatibility toggles (see below)
//! * every other directive is preserved verbatim in [`SpamAssassinConfig::unknown`]
//!
//! Stock SpamAssassin has no `tests` configuration keyword; it disables a
//! test with `score NAME 0`. Some migration inventory files express the same
//! intent as `tests NAME on|off`. Those lines are accepted as an import-only
//! extension, exposed through [`SpamAssassinConfig::test_toggles`], and
//! exported unchanged. They are not evaluated by rmail.
//!
//! # Comments, quoting and line endings
//!
//! Like SpamAssassin, an unescaped `#` starts a comment (even inside double
//! quotes); `\#` is a literal hash. Leading whitespace is accepted although
//! SpamAssassin documents it as deprecated. Double-quoted values support
//! `\"` and `\\`; other backslash sequences inside quotes are preserved.
//! Unquoted whitespace separates list values and is collapsed in typed
//! strings; the original line is always retained for export.
//!
//! [`SpamAssassinConfig::export`] emits the retained source lines, so blank
//! lines, comments, inline comments, directive order, unknown directives and
//! the UTF-8 BOM are preserved. The only normalizations are line endings:
//! CRLF is emitted as LF, and a missing final LF is added. Typed fields are
//! a derived view; editing them does not rewrite [`SpamAssassinConfig::entries`].
//!
//! # Validation and duplicate keys
//!
//! Malformed input returns a [`ParseError`] carrying the one-based line
//! number and directive name. Numeric grammar follows SpamAssassin's decimal
//! subset (`+5`, `-1.5`, `5.`) but is additionally bounded: `required_score`
//! is `0..=100`, individual scores and Bayes thresholds are `-100..=100`,
//! Bayes counts are `0..=10_000_000`, and `bayes_file_mode` is an octal mode
//! up to `0777`. Test names follow SpamAssassin's alphanumeric/underscore
//! rule with no leading digit and fewer than 128 bytes.
//!
//! Duplicate scalar directives follow SpamAssassin's last-wins behavior for
//! the typed view (`required_score`, `report_safe`, `ok_languages`,
//! `ok_locales`, `use_bayes`, `skip_rbl_checks`, `dns_available`, Bayes
//! scalars, and one `rewrite_header` per field). Address lists, ignored
//! headers and `score`/`tests` lines accumulate in order; lookups such as
//! [`SpamAssassinConfig::score_for`] resolve to the last matching entry.
//! Every original line, including every duplicate, remains in `entries`.

use std::fmt;

/// SpamAssassin's documented default threshold.
pub const DEFAULT_REQUIRED_SCORE: f64 = 5.0;
/// SpamAssassin's default report mode (`report_safe 1`).
pub const DEFAULT_REPORT_SAFE: ReportSafe = ReportSafe::AttachMessage;
/// SpamAssassin's default for `use_bayes`.
pub const DEFAULT_USE_BAYES: bool = true;
/// SpamAssassin's default for `skip_rbl_checks`.
pub const DEFAULT_SKIP_RBL_CHECKS: bool = false;
/// SpamAssassin's default for `bayes_auto_learn`.
pub const DEFAULT_BAYES_AUTO_LEARN: bool = true;
/// SpamAssassin's legacy default non-spam auto-learn threshold.
pub const DEFAULT_BAYES_AUTO_LEARN_THRESHOLD_NONSPAM: f64 = 0.1;
/// SpamAssassin's legacy default spam auto-learn threshold.
pub const DEFAULT_BAYES_AUTO_LEARN_THRESHOLD_SPAM: f64 = 12.0;
/// SpamAssassin's default minimum ham count for auto-learning.
pub const DEFAULT_BAYES_MIN_HAM_NUM: u32 = 200;
/// SpamAssassin's default minimum spam count for auto-learning.
pub const DEFAULT_BAYES_MIN_SPAM_NUM: u32 = 200;
/// SpamAssassin's default Bayes file mode (`0700`).
pub const DEFAULT_BAYES_FILE_MODE: u32 = 0o700;
/// Legacy SpamAssassin 3.x defaults to probing DNS (`test`).
///
/// SpamAssassin 4.x changed the default to unconditional availability; an
/// explicit `dns_available yes` line still imports as [`DnsAvailable::Yes`].
pub const DEFAULT_DNS_AVAILABLE: DnsAvailable = DnsAvailable::Test {
    domains: Vec::new(),
};
/// Upper bound applied to `required_score` during import.
pub const MAX_REQUIRED_SCORE: f64 = 100.0;
/// Absolute bound applied to individual score and Bayes threshold values.
pub const MAX_ABSOLUTE_SCORE: f64 = 100.0;
/// Upper bound applied to `bayes_min_ham_num` and `bayes_min_spam_num`.
pub const MAX_BAYES_COUNT: u32 = 10_000_000;

/// `report_safe` semantics, using SpamAssassin's numeric values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportSafe {
    /// `0`: only add headers; do not attach or rewrite the message.
    HeadersOnly,
    /// `1`: attach the original as `message/rfc822`.
    AttachMessage,
    /// `2`: attach the original as `text/plain`.
    AttachText,
}

impl ReportSafe {
    /// The numeric value written in `local.cf`.
    pub const fn code(self) -> u8 {
        match self {
            Self::HeadersOnly => 0,
            Self::AttachMessage => 1,
            Self::AttachText => 2,
        }
    }
}

impl Default for ReportSafe {
    fn default() -> Self {
        DEFAULT_REPORT_SAFE
    }
}

/// `ok_languages` / `ok_locales`: `all` or an explicit list of codes.
///
/// An explicit `all` line and an absent line both mean "all"; the raw
/// entries still distinguish them for export.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AllowedSet {
    /// No restriction (`all`, the default).
    #[default]
    All,
    /// Only these codes were listed.
    Listed(Vec<String>),
}

impl AllowedSet {
    /// Case-insensitive membership check. `All` accepts every code.
    pub fn allows(&self, code: &str) -> bool {
        match self {
            Self::All => true,
            Self::Listed(codes) => codes.iter().any(|listed| listed.eq_ignore_ascii_case(code)),
        }
    }

    /// The listed codes, or `None` when every code is allowed.
    pub fn listed(&self) -> Option<&[String]> {
        match self {
            Self::All => None,
            Self::Listed(codes) => Some(codes),
        }
    }
}

/// `dns_available` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsAvailable {
    /// DNS is assumed available (`yes` / `1`).
    Yes,
    /// DNS is assumed unavailable (`no` / `0`).
    No,
    /// Probe DNS, optionally against specific domains (`test[: ...]`).
    Test { domains: Vec<String> },
}

impl Default for DnsAvailable {
    fn default() -> Self {
        DEFAULT_DNS_AVAILABLE
    }
}

/// Header selectable by `rewrite_header`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewriteHeaderField {
    /// `Subject`
    Subject,
    /// `From`
    From,
    /// `To`
    To,
}

impl RewriteHeaderField {
    /// Canonical SpamAssassin spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "Subject",
            Self::From => "From",
            Self::To => "To",
        }
    }
}

/// One `rewrite_header` directive in source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteHeader {
    /// Which header is rewritten.
    pub field: RewriteHeaderField,
    /// Typed value. An empty string is SpamAssassin's "remove rewrite" form.
    pub value: String,
}

/// A score as written: absolute, or relative to an earlier setting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScoreValue {
    /// Plain numeric score.
    Absolute(f64),
    /// Parenthesized relative adjustment, e.g. `(3)`.
    Relative(f64),
}

impl ScoreValue {
    /// The numeric part, without applying relative semantics.
    pub const fn points(self) -> f64 {
        match self {
            Self::Absolute(value) | Self::Relative(value) => value,
        }
    }

    /// Whether this value is a relative adjustment.
    pub const fn is_relative(self) -> bool {
        matches!(self, Self::Relative(_))
    }
}

/// One `score` directive.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoreRule {
    /// Symbolic test name.
    pub name: String,
    /// One or four values, in the order written.
    pub scores: Vec<ScoreValue>,
}

/// One `tests NAME on|off` compatibility toggle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestToggle {
    /// Symbolic test name.
    pub name: String,
    /// Whether the test is enabled by this line.
    pub enabled: bool,
}

/// A `bayes_*` directive that is preserved but has no dedicated typed field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BayesDirective {
    /// One-based source line.
    pub line: usize,
    /// Original directive spelling.
    pub key: String,
    /// Comment-stripped value, with quotes left intact.
    pub value: String,
}

/// Typed view of `bayes_*` settings. All paths are inert metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct BayesSettings {
    /// `bayes_auto_learn`
    pub auto_learn: bool,
    /// `bayes_auto_learn_threshold_nonspam`
    pub auto_learn_threshold_nonspam: f64,
    /// `bayes_auto_learn_threshold_spam`
    pub auto_learn_threshold_spam: f64,
    /// `bayes_min_ham_num`
    pub min_ham_num: u32,
    /// `bayes_min_spam_num`
    pub min_spam_num: u32,
    /// `bayes_path`, or `None` when SpamAssassin's own default applies.
    pub path: Option<String>,
    /// `bayes_file_mode`, parsed as an octal mode.
    pub file_mode: u32,
    /// `bayes_ignore_header` values, in order. Duplicates are retained.
    pub ignore_headers: Vec<String>,
    /// `bayes_ignore_from` values, in order.
    pub ignore_from: Vec<String>,
    /// `bayes_ignore_to` values, in order.
    pub ignore_to: Vec<String>,
    /// Other `bayes_*` directives, in source order.
    pub other: Vec<BayesDirective>,
}

impl Default for BayesSettings {
    fn default() -> Self {
        Self {
            auto_learn: DEFAULT_BAYES_AUTO_LEARN,
            auto_learn_threshold_nonspam: DEFAULT_BAYES_AUTO_LEARN_THRESHOLD_NONSPAM,
            auto_learn_threshold_spam: DEFAULT_BAYES_AUTO_LEARN_THRESHOLD_SPAM,
            min_ham_num: DEFAULT_BAYES_MIN_HAM_NUM,
            min_spam_num: DEFAULT_BAYES_MIN_SPAM_NUM,
            path: None,
            file_mode: DEFAULT_BAYES_FILE_MODE,
            ignore_headers: Vec::new(),
            ignore_from: Vec::new(),
            ignore_to: Vec::new(),
            other: Vec::new(),
        }
    }
}

impl BayesSettings {
    /// Case-insensitive check against `bayes_ignore_header` values.
    pub fn ignores_header(&self, name: &str) -> bool {
        self.ignore_headers
            .iter()
            .any(|header| header.eq_ignore_ascii_case(name))
    }
}

/// One physical source line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigEntry {
    /// Empty or whitespace-only line.
    Blank {
        /// One-based source line.
        line: usize,
        /// Original text, without the line terminator.
        raw: String,
    },
    /// Whole-line comment, including leading whitespace.
    Comment {
        /// One-based source line.
        line: usize,
        /// Original text, without the line terminator.
        raw: String,
    },
    /// Parsed directive line.
    Directive(DirectiveEntry),
}

impl ConfigEntry {
    /// One-based source line.
    pub fn line(&self) -> usize {
        match self {
            Self::Blank { line, .. } | Self::Comment { line, .. } => *line,
            Self::Directive(directive) => directive.line,
        }
    }

    /// Original text, without the line terminator.
    pub fn raw(&self) -> &str {
        match self {
            Self::Blank { raw, .. } | Self::Comment { raw, .. } => raw,
            Self::Directive(directive) => &directive.raw,
        }
    }

    /// The directive, if this is not a blank or comment line.
    pub fn directive(&self) -> Option<&DirectiveEntry> {
        match self {
            Self::Directive(directive) => Some(directive),
            Self::Blank { .. } | Self::Comment { .. } => None,
        }
    }
}

/// A parsed directive line. `key` keeps the source spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectiveEntry {
    /// One-based source line.
    pub line: usize,
    /// Original directive spelling.
    pub key: String,
    /// Comment-stripped value, with quotes left intact.
    pub value: String,
    /// Original text, without the line terminator.
    pub raw: String,
}

/// A directive with no dedicated typed field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownDirective {
    /// One-based source line.
    pub line: usize,
    /// Original directive spelling.
    pub key: String,
    /// Comment-stripped value, with quotes left intact.
    pub value: String,
}

/// Typed, inert description of a legacy SpamAssassin configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct SpamAssassinConfig {
    /// `required_score` / `required_hits` (default `5.0`).
    pub required_score: f64,
    /// Every `rewrite_header` line, in order.
    pub rewrite_headers: Vec<RewriteHeader>,
    /// `report_safe` (default `1`).
    pub report_safe: ReportSafe,
    /// `ok_languages` (default `all`).
    pub ok_languages: AllowedSet,
    /// `ok_locales` (default `all`).
    pub ok_locales: AllowedSet,
    /// `whitelist_from` / `welcomelist_from` addresses, in order.
    pub whitelist_from: Vec<String>,
    /// `blacklist_from` / `blocklist_from` addresses, in order.
    pub blacklist_from: Vec<String>,
    /// Every `score` line, in order. Use [`Self::score_for`] for last-wins.
    pub score_rules: Vec<ScoreRule>,
    /// Typed `bayes_*` settings.
    pub bayes: BayesSettings,
    /// `dns_available` (default `yes`).
    pub dns_available: DnsAvailable,
    /// `skip_rbl_checks` (default `false`).
    pub skip_rbl_checks: bool,
    /// `use_bayes` (default `true`).
    pub use_bayes: bool,
    /// `tests` compatibility toggles, in order.
    pub test_toggles: Vec<TestToggle>,
    /// Every physical source line, including blanks and comments.
    pub entries: Vec<ConfigEntry>,
    /// Directives with no dedicated typed field, in source order.
    pub unknown: Vec<UnknownDirective>,
}

impl Default for SpamAssassinConfig {
    fn default() -> Self {
        Self {
            required_score: DEFAULT_REQUIRED_SCORE,
            rewrite_headers: Vec::new(),
            report_safe: DEFAULT_REPORT_SAFE,
            ok_languages: AllowedSet::All,
            ok_locales: AllowedSet::All,
            whitelist_from: Vec::new(),
            blacklist_from: Vec::new(),
            score_rules: Vec::new(),
            bayes: BayesSettings::default(),
            dns_available: DEFAULT_DNS_AVAILABLE,
            skip_rbl_checks: DEFAULT_SKIP_RBL_CHECKS,
            use_bayes: DEFAULT_USE_BAYES,
            test_toggles: Vec::new(),
            entries: Vec::new(),
            unknown: Vec::new(),
        }
    }
}

impl SpamAssassinConfig {
    /// Parse `local.cf`-style text without touching the filesystem or network.
    ///
    /// The caller is responsible for validating that input bytes are UTF-8.
    /// An empty input produces the documented defaults.
    pub fn parse(source: &str) -> Result<Self, ParseError> {
        let mut config = Self::default();
        for (index, raw_line) in source.lines().enumerate() {
            let line = index + 1;
            let logical = if line == 1 {
                raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
            } else {
                raw_line
            };
            let leading = logical.trim_start();
            if leading.is_empty() {
                config.entries.push(ConfigEntry::Blank {
                    line,
                    raw: raw_line.to_string(),
                });
                continue;
            }
            if leading.starts_with('#') {
                config.entries.push(ConfigEntry::Comment {
                    line,
                    raw: raw_line.to_string(),
                });
                continue;
            }
            let text = strip_comment(logical);
            let text = text.trim();
            if text.is_empty() {
                config.entries.push(ConfigEntry::Comment {
                    line,
                    raw: raw_line.to_string(),
                });
                continue;
            }
            let (key, value) = match text.find(char::is_whitespace) {
                Some(position) => {
                    let (key, rest) = text.split_at(position);
                    (key, rest.trim_start())
                }
                None => (text, ""),
            };
            if key.chars().any(char::is_control) {
                return Err(ParseError::new(
                    line,
                    key,
                    ParseErrorKind::InvalidControlCharacter,
                ));
            }
            if value
                .chars()
                .any(|character| character.is_control() && character != '\t')
            {
                return Err(ParseError::new(
                    line,
                    key,
                    ParseErrorKind::InvalidControlCharacter,
                ));
            }
            let canonical = canonical_key(key);
            apply_directive(&mut config, line, key, value, &canonical)?;
            config.entries.push(ConfigEntry::Directive(DirectiveEntry {
                line,
                key: key.to_string(),
                value: value.to_string(),
                raw: raw_line.to_string(),
            }));
        }
        Ok(config)
    }

    /// Alias for [`Self::parse`].
    pub fn from_local_cf(source: &str) -> Result<Self, ParseError> {
        Self::parse(source)
    }

    /// Re-emit the retained source lines, preserving comments and order.
    ///
    /// Line endings become LF and a final LF is added when missing. Nothing
    /// else is rewritten.
    pub fn export(&self) -> String {
        let mut output = String::new();
        for entry in &self.entries {
            output.push_str(entry.raw());
            output.push('\n');
        }
        output
    }

    /// Last `score` line for a symbolic test name (exact match).
    pub fn score_for(&self, name: &str) -> Option<&ScoreRule> {
        self.score_rules.iter().rev().find(|rule| rule.name == name)
    }

    /// Last `tests` toggle for a symbolic test name (exact match).
    pub fn test_enabled(&self, name: &str) -> Option<bool> {
        self.test_toggles
            .iter()
            .rev()
            .find(|toggle| toggle.name == name)
            .map(|toggle| toggle.enabled)
    }

    /// Last `rewrite_header` value for a field. An empty value means removal.
    pub fn rewrite_header(&self, field: RewriteHeaderField) -> Option<&str> {
        self.rewrite_headers
            .iter()
            .rev()
            .find(|rewrite| rewrite.field == field)
            .map(|rewrite| rewrite.value.as_str())
    }
}

/// One-based line and the directive that failed validation.
#[derive(Clone, Debug, PartialEq)]
pub struct ParseError {
    line: usize,
    directive: String,
    kind: ParseErrorKind,
}

impl ParseError {
    fn new(line: usize, directive: &str, kind: ParseErrorKind) -> Self {
        Self {
            line,
            directive: directive.to_string(),
            kind,
        }
    }

    /// One-based source line.
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Original directive spelling.
    pub fn directive(&self) -> &str {
        &self.directive
    }

    /// Structured failure reason.
    pub const fn kind(&self) -> &ParseErrorKind {
        &self.kind
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "line {}: {}: {}",
            self.line, self.directive, self.kind
        )
    }
}

impl std::error::Error for ParseError {}

/// Typed reason for a parse failure.
#[derive(Clone, Debug, PartialEq)]
pub enum ParseErrorKind {
    /// A directive known to require a value had none.
    MissingValue,
    /// A double-quoted value was not closed.
    UnterminatedQuote,
    /// A control character was found in a key or value.
    InvalidControlCharacter,
    /// A scalar or toggle received the wrong number of values.
    UnexpectedTokens {
        /// Number of values required.
        expected: usize,
        /// Number of values found.
        found: usize,
    },
    /// Text was not a SpamAssassin-style decimal number.
    InvalidNumber {
        /// Rejected text.
        value: String,
    },
    /// A syntactically valid number was outside the import range.
    NumberOutOfRange {
        /// Rejected text.
        value: String,
        /// Inclusive lower bound.
        min: f64,
        /// Inclusive upper bound.
        max: f64,
    },
    /// A boolean was not `0`, `1`, `no` or `yes`.
    InvalidBoolean {
        /// Rejected text.
        value: String,
    },
    /// A `tests` compatibility toggle was not on/off/1/0/yes/no.
    InvalidTestToggle {
        /// Rejected text.
        value: String,
    },
    /// `report_safe` was not `0`, `1` or `2`.
    InvalidReportSafe {
        /// Rejected text.
        value: String,
    },
    /// `dns_available` was not `yes`, `no` or `test[: ...]`.
    InvalidDnsAvailable {
        /// Rejected text.
        value: String,
    },
    /// `rewrite_header` did not name `Subject`, `From` or `To`.
    InvalidRewriteHeader {
        /// Rejected header name.
        value: String,
    },
    /// `score` had something other than one or four values.
    InvalidScoreCount {
        /// Number of values found.
        count: usize,
    },
    /// A symbolic test name violated SpamAssassin's grammar.
    InvalidTestName {
        /// Rejected name.
        value: String,
    },
    /// A count was not an unsigned integer.
    InvalidInteger {
        /// Rejected text.
        value: String,
    },
    /// An unsigned integer exceeded the import bound.
    IntegerOutOfRange {
        /// Rejected text.
        value: String,
        /// Inclusive maximum.
        max: u64,
    },
    /// `bayes_file_mode` was not an octal mode such as `0700`.
    InvalidFileMode {
        /// Rejected text.
        value: String,
    },
    /// A language/locale list mixed `all` with explicit codes.
    InvalidAllowedSet {
        /// Rejected text.
        value: String,
    },
    /// An empty value was not accepted for this directive.
    EmptyValue,
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue => write!(formatter, "missing value"),
            Self::UnterminatedQuote => write!(formatter, "unterminated quoted value"),
            Self::InvalidControlCharacter => {
                write!(formatter, "control character in directive or value")
            }
            Self::UnexpectedTokens { expected, found } => {
                write!(formatter, "expected {expected} value(s), found {found}")
            }
            Self::InvalidNumber { value } => write!(formatter, "invalid number \"{value}\""),
            Self::NumberOutOfRange { value, min, max } => write!(
                formatter,
                "number \"{value}\" outside supported range {min}..={max}"
            ),
            Self::InvalidBoolean { value } => {
                write!(
                    formatter,
                    "invalid boolean \"{value}\" (expected 0, 1, no or yes)"
                )
            }
            Self::InvalidTestToggle { value } => write!(
                formatter,
                "invalid tests toggle \"{value}\" (expected on, off, 0, 1, no or yes)"
            ),
            Self::InvalidReportSafe { value } => {
                write!(
                    formatter,
                    "invalid report_safe \"{value}\" (expected 0, 1 or 2)"
                )
            }
            Self::InvalidDnsAvailable { value } => write!(
                formatter,
                "invalid dns_available \"{value}\" (expected yes, no, test or test: domains)"
            ),
            Self::InvalidRewriteHeader { value } => write!(
                formatter,
                "invalid rewrite_header field \"{value}\" (expected Subject, From or To)"
            ),
            Self::InvalidScoreCount { count } => {
                write!(formatter, "score requires 1 or 4 values, found {count}")
            }
            Self::InvalidTestName { value } => write!(
                formatter,
                "invalid test name \"{value}\" (alphanumerics/underscores, no leading digit, <128 bytes)"
            ),
            Self::InvalidInteger { value } => {
                write!(formatter, "invalid unsigned integer \"{value}\"")
            }
            Self::IntegerOutOfRange { value, max } => {
                write!(formatter, "integer \"{value}\" exceeds maximum {max}")
            }
            Self::InvalidFileMode { value } => write!(
                formatter,
                "invalid file mode \"{value}\" (expected 3 or 4 octal digits, e.g. 0700)"
            ),
            Self::InvalidAllowedSet { value } => write!(
                formatter,
                "invalid language/locale list \"{value}\" (use all or explicit codes)"
            ),
            Self::EmptyValue => write!(formatter, "empty value"),
        }
    }
}

fn strip_comment(line: &str) -> String {
    let mut end = line.len();
    let mut previous_was_backslash = false;
    for (index, character) in line.char_indices() {
        if character == '#' && !previous_was_backslash {
            end = index;
            break;
        }
        previous_was_backslash = character == '\\';
    }
    line[..end].replace("\\#", "#")
}

fn canonical_key(key: &str) -> String {
    key.chars()
        .map(|character| match character {
            '-' => '_',
            _ => character.to_ascii_lowercase(),
        })
        .collect()
}

fn apply_directive(
    config: &mut SpamAssassinConfig,
    line: usize,
    key: &str,
    value: &str,
    canonical: &str,
) -> Result<(), ParseError> {
    match canonical {
        "required_score" | "required_hits" => {
            config.required_score = number_in_range(value, line, key, 0.0, MAX_REQUIRED_SCORE)?;
        }
        "rewrite_header" => {
            config
                .rewrite_headers
                .push(parse_rewrite_header(value, line, key)?);
        }
        "report_safe" => {
            config.report_safe = parse_report_safe(value, line, key)?;
        }
        "ok_languages" => {
            config.ok_languages = parse_allowed_set(value, line, key)?;
        }
        "ok_locales" => {
            config.ok_locales = parse_allowed_set(value, line, key)?;
        }
        "whitelist_from" | "welcomelist_from" => {
            extend_addresses(&mut config.whitelist_from, value, line, key)?;
        }
        "blacklist_from" | "blocklist_from" => {
            extend_addresses(&mut config.blacklist_from, value, line, key)?;
        }
        "score" => {
            config.score_rules.push(parse_score(value, line, key)?);
        }
        "bayes_auto_learn" => {
            config.bayes.auto_learn = parse_boolean(value, line, key)?;
        }
        "bayes_auto_learn_threshold_nonspam" => {
            config.bayes.auto_learn_threshold_nonspam =
                number_in_range(value, line, key, -MAX_ABSOLUTE_SCORE, MAX_ABSOLUTE_SCORE)?;
        }
        "bayes_auto_learn_threshold_spam" => {
            config.bayes.auto_learn_threshold_spam =
                number_in_range(value, line, key, -MAX_ABSOLUTE_SCORE, MAX_ABSOLUTE_SCORE)?;
        }
        "bayes_min_ham_num" => {
            config.bayes.min_ham_num = parse_count(value, line, key, MAX_BAYES_COUNT)?;
        }
        "bayes_min_spam_num" => {
            config.bayes.min_spam_num = parse_count(value, line, key, MAX_BAYES_COUNT)?;
        }
        "bayes_path" => {
            config.bayes.path = Some(required_string(value, line, key)?);
        }
        "bayes_file_mode" => {
            config.bayes.file_mode = parse_file_mode(value, line, key)?;
        }
        "bayes_ignore_header" => {
            extend_names(&mut config.bayes.ignore_headers, value, line, key)?;
        }
        "bayes_ignore_from" => {
            extend_names(&mut config.bayes.ignore_from, value, line, key)?;
        }
        "bayes_ignore_to" => {
            extend_names(&mut config.bayes.ignore_to, value, line, key)?;
        }
        "dns_available" => {
            config.dns_available = parse_dns_available(value, line, key)?;
        }
        "skip_rbl_checks" => {
            config.skip_rbl_checks = parse_boolean(value, line, key)?;
        }
        "use_bayes" => {
            config.use_bayes = parse_boolean(value, line, key)?;
        }
        "tests" => {
            config
                .test_toggles
                .push(parse_test_toggle(value, line, key)?);
        }
        _ if canonical.starts_with("bayes_") => {
            config.bayes.other.push(BayesDirective {
                line,
                key: key.to_string(),
                value: value.to_string(),
            });
        }
        _ => {
            config.unknown.push(UnknownDirective {
                line,
                key: key.to_string(),
                value: value.to_string(),
            });
        }
    }
    Ok(())
}

fn tokenize(value: &str) -> Result<Vec<String>, ParseErrorKind> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quoted = false;
    let mut characters = value.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '"' {
            quoted = !quoted;
            in_token = true;
            continue;
        }
        if character.is_whitespace() && !quoted {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
            continue;
        }
        if character == '\\' && quoted {
            match characters.peek().copied() {
                Some('"') | Some('\\') => {
                    if let Some(escaped) = characters.next() {
                        current.push(escaped);
                    }
                    in_token = true;
                    continue;
                }
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                    characters.next();
                    in_token = true;
                    continue;
                }
                None => return Err(ParseErrorKind::UnterminatedQuote),
            }
        }
        if character.is_control() && character != '\t' {
            return Err(ParseErrorKind::InvalidControlCharacter);
        }
        current.push(character);
        in_token = true;
    }
    if quoted {
        return Err(ParseErrorKind::UnterminatedQuote);
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn tokens(value: &str, line: usize, key: &str) -> Result<Vec<String>, ParseError> {
    tokenize(value).map_err(|kind| ParseError::new(line, key, kind))
}

fn single_token(value: &str, line: usize, key: &str) -> Result<String, ParseError> {
    let mut values = tokens(value, line, key)?;
    let found = values.len();
    match values.as_mut_slice() {
        [only] => Ok(std::mem::take(only)),
        [] => Err(ParseError::new(line, key, ParseErrorKind::MissingValue)),
        _ => Err(ParseError::new(
            line,
            key,
            ParseErrorKind::UnexpectedTokens { expected: 1, found },
        )),
    }
}

fn parse_decimal(text: &str) -> Option<f64> {
    let (negative, unsigned) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let bytes = unsigned.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut index = 0usize;
    let digits_start = index;
    while bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()) {
        index += 1;
    }
    if index == digits_start {
        return None;
    }
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        while bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()) {
            index += 1;
        }
    }
    if index != bytes.len() {
        return None;
    }
    let mut magnitude_text = unsigned.to_string();
    if magnitude_text.ends_with('.') {
        magnitude_text.push('0');
    }
    let magnitude: f64 = magnitude_text.parse().ok()?;
    if !magnitude.is_finite() {
        return None;
    }
    let value = if negative { -magnitude } else { magnitude };
    value.is_finite().then_some(value)
}

fn parse_unsigned(text: &str) -> Option<u64> {
    let digits = text.strip_prefix('+').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn number_in_range(
    value: &str,
    line: usize,
    key: &str,
    min: f64,
    max: f64,
) -> Result<f64, ParseError> {
    let token = single_token(value, line, key)?;
    let number = parse_decimal(&token).ok_or_else(|| {
        ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidNumber {
                value: token.clone(),
            },
        )
    })?;
    if !(min..=max).contains(&number) {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::NumberOutOfRange {
                value: token,
                min,
                max,
            },
        ));
    }
    Ok(number)
}

fn parse_count(value: &str, line: usize, key: &str, max: u32) -> Result<u32, ParseError> {
    let token = single_token(value, line, key)?;
    let parsed = parse_unsigned(&token).ok_or_else(|| {
        ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidInteger {
                value: token.clone(),
            },
        )
    })?;
    let maximum = u64::from(max);
    if parsed > maximum {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::IntegerOutOfRange {
                value: token,
                max: maximum,
            },
        ));
    }
    u32::try_from(parsed).map_err(|_| {
        ParseError::new(
            line,
            key,
            ParseErrorKind::IntegerOutOfRange {
                value: parsed.to_string(),
                max: maximum,
            },
        )
    })
}

fn parse_boolean(value: &str, line: usize, key: &str) -> Result<bool, ParseError> {
    let token = single_token(value, line, key)?;
    parse_boolean_token(&token)
        .ok_or_else(|| ParseError::new(line, key, ParseErrorKind::InvalidBoolean { value: token }))
}

fn parse_boolean_token(token: &str) -> Option<bool> {
    match token.to_ascii_lowercase().as_str() {
        "1" | "yes" => Some(true),
        "0" | "no" => Some(false),
        _ => None,
    }
}

fn parse_toggle_token(token: &str) -> Option<bool> {
    match token.to_ascii_lowercase().as_str() {
        "1" | "yes" | "on" => Some(true),
        "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_report_safe(value: &str, line: usize, key: &str) -> Result<ReportSafe, ParseError> {
    let token = single_token(value, line, key)?;
    match parse_unsigned(&token) {
        Some(0) => Ok(ReportSafe::HeadersOnly),
        Some(1) => Ok(ReportSafe::AttachMessage),
        Some(2) => Ok(ReportSafe::AttachText),
        _ => Err(ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidReportSafe { value: token },
        )),
    }
}

fn parse_rewrite_header(value: &str, line: usize, key: &str) -> Result<RewriteHeader, ParseError> {
    let values = tokens(value, line, key)?;
    let mut iterator = values.into_iter();
    let field_text = iterator
        .next()
        .ok_or_else(|| ParseError::new(line, key, ParseErrorKind::MissingValue))?;
    let field = match field_text.to_ascii_lowercase().as_str() {
        "subject" => RewriteHeaderField::Subject,
        "from" => RewriteHeaderField::From,
        "to" => RewriteHeaderField::To,
        _ => {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::InvalidRewriteHeader { value: field_text },
            ));
        }
    };
    let rest: Vec<String> = iterator.collect();
    if rest.is_empty() {
        return Err(ParseError::new(line, key, ParseErrorKind::MissingValue));
    }
    Ok(RewriteHeader {
        field,
        value: rest.join(" "),
    })
}

fn parse_score(value: &str, line: usize, key: &str) -> Result<ScoreRule, ParseError> {
    let values = tokens(value, line, key)?;
    let Some((name, score_values)) = values.split_first() else {
        return Err(ParseError::new(line, key, ParseErrorKind::MissingValue));
    };
    if !valid_test_name(name) {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidTestName {
                value: name.clone(),
            },
        ));
    }
    if score_values.len() != 1 && score_values.len() != 4 {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidScoreCount {
                count: score_values.len(),
            },
        ));
    }
    let mut scores = Vec::with_capacity(score_values.len());
    for token in score_values {
        let relative_text = token
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'));
        let (relative, numeric) = match relative_text {
            Some(inner) => (true, inner),
            None => (false, token.as_str()),
        };
        let number = parse_decimal(numeric).ok_or_else(|| {
            ParseError::new(
                line,
                key,
                ParseErrorKind::InvalidNumber {
                    value: token.clone(),
                },
            )
        })?;
        if !(-MAX_ABSOLUTE_SCORE..=MAX_ABSOLUTE_SCORE).contains(&number) {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::NumberOutOfRange {
                    value: token.clone(),
                    min: -MAX_ABSOLUTE_SCORE,
                    max: MAX_ABSOLUTE_SCORE,
                },
            ));
        }
        scores.push(if relative {
            ScoreValue::Relative(number)
        } else {
            ScoreValue::Absolute(number)
        });
    }
    Ok(ScoreRule {
        name: name.clone(),
        scores,
    })
}

fn parse_allowed_set(value: &str, line: usize, key: &str) -> Result<AllowedSet, ParseError> {
    let values = tokens(value, line, key)?;
    if values.is_empty() {
        return Err(ParseError::new(line, key, ParseErrorKind::MissingValue));
    }
    if values.iter().any(|entry| entry.eq_ignore_ascii_case("all")) {
        if values.len() == 1 {
            return Ok(AllowedSet::All);
        }
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidAllowedSet {
                value: value.to_string(),
            },
        ));
    }
    if values.iter().any(String::is_empty) {
        return Err(ParseError::new(line, key, ParseErrorKind::EmptyValue));
    }
    Ok(AllowedSet::Listed(values))
}

fn extend_addresses(
    target: &mut Vec<String>,
    value: &str,
    line: usize,
    key: &str,
) -> Result<(), ParseError> {
    let values = tokens(value, line, key)?;
    if values.is_empty() {
        return Err(ParseError::new(line, key, ParseErrorKind::MissingValue));
    }
    if values.iter().any(String::is_empty) {
        return Err(ParseError::new(line, key, ParseErrorKind::EmptyValue));
    }
    target.extend(values);
    Ok(())
}

fn extend_names(
    target: &mut Vec<String>,
    value: &str,
    line: usize,
    key: &str,
) -> Result<(), ParseError> {
    let values = tokens(value, line, key)?;
    if values.is_empty() {
        return Err(ParseError::new(line, key, ParseErrorKind::MissingValue));
    }
    if values.iter().any(String::is_empty) {
        return Err(ParseError::new(line, key, ParseErrorKind::EmptyValue));
    }
    target.extend(values);
    Ok(())
}

fn required_string(value: &str, line: usize, key: &str) -> Result<String, ParseError> {
    let token = single_token(value, line, key)?;
    if token.is_empty() {
        return Err(ParseError::new(line, key, ParseErrorKind::EmptyValue));
    }
    Ok(token)
}

fn parse_file_mode(value: &str, line: usize, key: &str) -> Result<u32, ParseError> {
    let token = single_token(value, line, key)?;
    let bytes = token.as_bytes();
    let valid_length = bytes.len() == 3 || bytes.len() == 4;
    let octal = bytes.iter().all(|byte| (b'0'..=b'7').contains(byte));
    let valid_prefix = bytes.len() != 4 || bytes.first() == Some(&b'0');
    if !valid_length || !octal || !valid_prefix {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidFileMode { value: token },
        ));
    }
    u32::from_str_radix(&token, 8).map_err(|_| {
        ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidFileMode {
                value: token.clone(),
            },
        )
    })
}

fn parse_dns_available(value: &str, line: usize, key: &str) -> Result<DnsAvailable, ParseError> {
    let values = tokens(value, line, key)?;
    let Some(first) = values.first() else {
        return Err(ParseError::new(line, key, ParseErrorKind::MissingValue));
    };
    let first_lower = first.to_ascii_lowercase();
    if first_lower == "yes" || first_lower == "1" {
        if values.len() != 1 {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::UnexpectedTokens {
                    expected: 1,
                    found: values.len(),
                },
            ));
        }
        return Ok(DnsAvailable::Yes);
    }
    if first_lower == "no" || first_lower == "0" {
        if values.len() != 1 {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::UnexpectedTokens {
                    expected: 1,
                    found: values.len(),
                },
            ));
        }
        return Ok(DnsAvailable::No);
    }
    if first_lower == "test" {
        if values.len() != 1 {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::InvalidDnsAvailable {
                    value: value.to_string(),
                },
            ));
        }
        return Ok(DnsAvailable::Test {
            domains: Vec::new(),
        });
    }
    if first_lower == "test:" {
        if values.len() < 2 {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::InvalidDnsAvailable {
                    value: value.to_string(),
                },
            ));
        }
        let mut domains = Vec::with_capacity(values.len() - 1);
        for domain in values.iter().skip(1) {
            if domain.is_empty() {
                return Err(ParseError::new(line, key, ParseErrorKind::EmptyValue));
            }
            domains.push(domain.clone());
        }
        return Ok(DnsAvailable::Test { domains });
    }
    if first_lower.starts_with("test:") {
        let domain = first.get("test:".len()..).unwrap_or_default();
        if domain.is_empty() {
            return Err(ParseError::new(
                line,
                key,
                ParseErrorKind::InvalidDnsAvailable {
                    value: value.to_string(),
                },
            ));
        }
        let mut domains = Vec::with_capacity(values.len());
        domains.push(domain.to_string());
        for extra in values.iter().skip(1) {
            if extra.is_empty() {
                return Err(ParseError::new(line, key, ParseErrorKind::EmptyValue));
            }
            domains.push(extra.clone());
        }
        return Ok(DnsAvailable::Test { domains });
    }
    Err(ParseError::new(
        line,
        key,
        ParseErrorKind::InvalidDnsAvailable {
            value: value.to_string(),
        },
    ))
}

fn parse_test_toggle(value: &str, line: usize, key: &str) -> Result<TestToggle, ParseError> {
    let values = tokens(value, line, key)?;
    let found = values.len();
    let [name, toggle] = values.as_slice() else {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::UnexpectedTokens { expected: 2, found },
        ));
    };
    if !valid_test_name(name) {
        return Err(ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidTestName {
                value: name.clone(),
            },
        ));
    }
    let enabled = parse_toggle_token(toggle).ok_or_else(|| {
        ParseError::new(
            line,
            key,
            ParseErrorKind::InvalidTestToggle {
                value: toggle.clone(),
            },
        )
    })?;
    Ok(TestToggle {
        name: name.clone(),
        enabled,
    })
}

fn valid_test_name(name: &str) -> bool {
    let Some(first) = name.bytes().next() else {
        return false;
    };
    name.len() < 128
        && (first.is_ascii_alphabetic() || first == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
