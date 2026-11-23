//! Bounded Sieve (RFC 5228) script parser and validator.
//!
//! This module validates the syntax of a Sieve script together with the
//! `require` declarations that gate optional commands, tests and tagged
//! arguments. It never executes a script, never inspects a message and performs
//! no I/O: the caller supplies the octets that arrived over ManageSieve
//! `PUTSCRIPT`/`CHECKSCRIPT` and receives either a typed, position-aware error
//! or the parsed [`Script`]. [`ManageSieveValidator`] adapts the validator to
//! the [`ScriptValidator`](crate::managesieve::ScriptValidator) seam.
//!
//! # Supported surface
//!
//! Commands: `require`, `if`/`elsif`/`else`, `stop`, `keep`, `discard`,
//! `fileinto`, `redirect`, `reject`, `vacation`, `set`, `addheader`,
//! `deleteheader`, `include`, `return` and `break`.
//!
//! Tests: `true`, `false`, `allof`, `anyof`, `not`, `exists`, `header`,
//! `address`, `size`, `envelope`, `body`, `hasflag`, `string`, `currentdate`
//! and `date`.
//!
//! Tagged arguments: `:is`, `:contains`, `:matches`, `:regex`, `:comparator`,
//! `:all`, `:localpart`, `:domain`, `:count`, `:value`, `:index`, `:last`,
//! `:zone`, `:originalzone`, `:raw`, `:text`, `:content`, plus the
//! command-specific tags (`:copy`, `:days`, `:subject`, `:from`, `:addresses`,
//! `:mime`, `:handle`, `:over`, `:under`, `:personal`, `:global`, `:once`,
//! `:optional`, `:name`).
//!
//! Extensions: see [`SUPPORTED_EXTENSIONS`]. Every command, test and tagged
//! argument introduced by an extension must be enabled with `require`; using
//! it without the declaration is an error, as is requiring a capability that
//! this validator does not implement.
//!
//! # Deliberate limitations
//!
//! - **No execution.** Actions and tests are parsed into [`Command`] and
//!   [`Test`] values but never run. Semantic checks that need a message
//!   (address validity, header existence, date parsing) are out of scope.
//! - **No variable expansion.** Strings are kept verbatim; `${...}`
//!   references are not resolved. `set` names and `include` script names must
//!   be constant strings, as required by RFC 5229 and RFC 6609.
//! - **No regular-expression compilation.** `:regex` is accepted when the
//!   `regex` extension is required, but the pattern is not compiled.
//! - **No `foreverypart`.** `break` is parsed and gated on the `foreverypart`
//!   capability, but loop membership is left to the interpreter because the
//!   validator does not model loops.
//! - **`imap4flags` is limited to `hasflag`.** The `:flags` tagged argument on
//!   `keep`/`fileinto`, the flag actions, and the `mime`/`subaddress`
//!   extensions are not implemented; they are rejected as unknown
//!   capabilities or tagged arguments.
//! - **Comparators are a closed set:** `i;octet`, `i;ascii-casemap` and
//!   `i;ascii-numeric`. Other names are rejected instead of being looked up in
//!   the collation registry.
//! - **Bracketed comments do not nest** (RFC 5228 section 2.3).
//! - **Duplicate extension names are refused.** A capability listed twice,
//!   within one `require` or across two, is reported as an error.
//! - **Line endings.** RFC 5228 only permits CRLF, except inside strings.
//!   This validator also accepts a bare LF as a line ending, because scripts
//!   are frequently edited with Unix tools; a bare CR is always an error.
//!   Multi-line string values keep the line endings they were written with.
//! - **Columns count Unicode scalar values**, not octets.
//!
//! # Limits
//!
//! Every allocation is bounded by [`Limits`]: total script bytes, token count,
//! block/test nesting depth, one decoded string, one string list, tagged and
//! positional arguments per command, and aggregate comment bytes. The defaults
//! satisfy the RFC 5228 section 2.10.7 minimum of fifteen nested blocks and
//! fifteen nested test lists.

use std::fmt;

/// Default maximum script size in octets.
pub const DEFAULT_MAX_SCRIPT_BYTES: usize = 65_536;
/// Default maximum number of tokens in one script.
pub const DEFAULT_MAX_TOKENS: usize = 32_768;
/// Default maximum block and test-list nesting depth.
pub const DEFAULT_MAX_NESTING: usize = 16;
/// Default maximum decoded size of one string in octets.
pub const DEFAULT_MAX_STRING_BYTES: usize = 16_384;
/// Default maximum number of strings in one string list.
pub const DEFAULT_MAX_STRING_LIST_ITEMS: usize = 256;
/// Default maximum number of arguments (tags, values, strings, numbers,
/// string lists) on one command or test.
pub const DEFAULT_MAX_COMMAND_ARGUMENTS: usize = 64;
/// Default maximum aggregate size of all comments in octets. Comments cost
/// nothing after parsing, so the script size cap is the real bound; webmail
/// keeps its rule settings (JSON) in one.
pub const DEFAULT_MAX_TOTAL_COMMENT_BYTES: usize = DEFAULT_MAX_SCRIPT_BYTES;

/// Capabilities understood by this validator.
///
/// Capability names are case-sensitive (RFC 5228 section 6), so only the exact
/// spellings below enable an extension.
pub const SUPPORTED_EXTENSIONS: &[&str] = &[
    "body",
    "copy",
    "date",
    "editheader",
    "envelope",
    "fileinto",
    "foreverypart",
    "imap4flags",
    "include",
    "index",
    "regex",
    "relational",
    "reject",
    "variables",
    "vacation",
];

/// Resource bounds for one validation.
///
/// Values are checked by [`Limits::validate`] and [`Validator::new`]. A depth
/// below the RFC 5228 minimum of fifteen does not describe a conforming
/// validator; the default of sixteen does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum script size in octets.
    pub max_script_bytes: usize,
    /// Maximum number of tokens in one script.
    pub max_tokens: usize,
    /// Maximum nesting depth for blocks and for test lists, counted
    /// separately.
    pub max_nesting: usize,
    /// Maximum decoded size of one string in octets.
    pub max_string_bytes: usize,
    /// Maximum number of strings in one string list.
    pub max_string_list_items: usize,
    /// Maximum number of arguments on one command or test. A string list
    /// counts once, regardless of its length.
    pub max_command_arguments: usize,
    /// Maximum aggregate size of all comments in octets.
    pub max_total_comment_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_script_bytes: DEFAULT_MAX_SCRIPT_BYTES,
            max_tokens: DEFAULT_MAX_TOKENS,
            max_nesting: DEFAULT_MAX_NESTING,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_string_list_items: DEFAULT_MAX_STRING_LIST_ITEMS,
            max_command_arguments: DEFAULT_MAX_COMMAND_ARGUMENTS,
            max_total_comment_bytes: DEFAULT_MAX_TOTAL_COMMENT_BYTES,
        }
    }
}

impl Limits {
    /// Reject zero or implausibly large policy values before allocating.
    pub fn validate(self) -> Result<(), ConfigError> {
        if !(1..=8_388_608).contains(&self.max_script_bytes)
            || !(1..=1_048_576).contains(&self.max_tokens)
            || !(1..=1_024).contains(&self.max_nesting)
            || !(1..=1_048_576).contains(&self.max_string_bytes)
            || !(1..=65_536).contains(&self.max_string_list_items)
            || !(1..=4_096).contains(&self.max_command_arguments)
            || self.max_total_comment_bytes > 8_388_608
        {
            return Err(ConfigError::InvalidLimits);
        }
        Ok(())
    }
}

/// Construction-time policy failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// One or more [`Limits`] fields are outside their accepted range.
    InvalidLimits,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Sieve configuration: {self:?}")
    }
}

impl std::error::Error for ConfigError {}

/// One-based line and column inside a script.
///
/// Columns count Unicode scalar values. The position of a token is the
/// position of its first character.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    line: u32,
    column: u32,
}

impl Span {
    const fn new(line: u32, column: u32) -> Self {
        Self { line, column }
    }

    /// One-based line number.
    pub fn line(self) -> u32 {
        self.line
    }

    /// One-based column number.
    pub fn column(self) -> u32 {
        self.column
    }
}

/// Why a script was rejected.
///
/// The span of the enclosing [`Error`] points at the construct that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The octets are not valid UTF-8.
    InvalidUtf8,
    /// The script contains a NUL octet, which RFC 5228 forbids.
    NulByte,
    /// The script exceeds [`Limits::max_script_bytes`].
    ScriptTooLarge { bytes: usize, limit: usize },
    /// The script exceeds [`Limits::max_tokens`].
    TooManyTokens { limit: usize },
    /// A character that cannot begin a Sieve token.
    UnexpectedCharacter(char),
    /// A bracketed comment has no closing `*/`.
    UnterminatedComment,
    /// The aggregate comment size exceeds [`Limits::max_total_comment_bytes`].
    CommentsTooLarge { bytes: usize, limit: usize },
    /// A quoted string has no closing quote.
    UnterminatedString,
    /// A backslash inside a quoted string is followed by a line break.
    InvalidEscape,
    /// One decoded string exceeds [`Limits::max_string_bytes`].
    StringTooLong { bytes: usize, limit: usize },
    /// A multi-line string has no line containing only `.`.
    UnterminatedMultilineString,
    /// `text:` is not followed by optional whitespace and a line break.
    InvalidMultilineStart,
    /// A number literal is malformed or overflows.
    InvalidNumber,
    /// The script contains no command.
    EmptyScript,
    /// A command name that is neither in RFC 5228 nor in a supported
    /// extension.
    UnknownCommand(String),
    /// A test name that is neither in RFC 5228 nor in a supported extension.
    UnknownTest(String),
    /// A tagged argument that the command or test does not define.
    UnknownTag {
        /// Canonical command or test name.
        command: &'static str,
        /// Tag as written, without the leading colon.
        tag: String,
    },
    /// A capability in `require` that this validator does not implement.
    UnknownExtension(String),
    /// A capability that is required more than once.
    DuplicateExtension(String),
    /// A `require` command appears after a non-`require` command.
    RequireAfterCommand,
    /// A command, test or tagged argument needs a capability that was not
    /// required.
    MissingExtension(&'static str),
    /// A tagged argument that is given twice on one command.
    DuplicateTag {
        /// Canonical command or test name.
        command: &'static str,
        /// Tag name, with the leading colon.
        tag: &'static str,
    },
    /// Two tagged arguments that exclude each other.
    ConflictingTags {
        /// Canonical command or test name.
        command: &'static str,
        /// Tag that was already present.
        first: &'static str,
        /// Tag that conflicts with it.
        second: &'static str,
    },
    /// A tagged argument follows a positional argument.
    TagAfterArgument {
        /// Canonical command or test name.
        command: &'static str,
    },
    /// A required tagged argument is missing.
    MissingTag {
        /// Canonical command or test name.
        command: &'static str,
        /// Tag or tags that are required, with leading colons.
        tag: &'static str,
    },
    /// A different token than the grammar requires.
    UnexpectedToken {
        /// Human-readable description of what was expected.
        expected: &'static str,
    },
    /// The script ended where more input was required.
    UnexpectedEndOfScript {
        /// Human-readable description of what was expected.
        expected: &'static str,
    },
    /// A string list is empty.
    EmptyStringList,
    /// A string list exceeds [`Limits::max_string_list_items`].
    StringListTooLong { count: usize, limit: usize },
    /// A command or test exceeds [`Limits::max_command_arguments`].
    TooManyArguments { count: usize, limit: usize },
    /// A block or test list exceeds [`Limits::max_nesting`].
    NestingTooDeep { limit: usize },
    /// A block is missing its closing brace.
    UnclosedBlock,
    /// A closing brace appears outside a block.
    UnexpectedClosingBrace,
    /// `else` appears without a preceding `if` or `elsif`.
    ElseWithoutIf,
    /// `elsif` appears without a preceding `if` or `elsif`.
    ElsifWithoutIf,
    /// A test list is empty.
    EmptyTestList,
    /// `:last` appears without `:index`.
    LastWithoutIndex,
    /// `:index` is zero or does not fit in 32 bits.
    InvalidIndex,
    /// A comparator name outside the supported set.
    InvalidComparator(String),
    /// A `:count`/`:value` relation outside `gt`, `ge`, `lt`, `le`, `eq`, `ne`.
    InvalidRelation(String),
    /// The name passed to `set` is not a variable name.
    InvalidVariableName(String),
    /// A header field name passed to `addheader`/`deleteheader` is not valid
    /// 7-bit US-ASCII `field-name` syntax.
    InvalidHeaderName(String),
    /// An `envelope` part other than `from` or `to`.
    InvalidEnvelopePart(String),
    /// A date part other than the RFC 5260 names.
    InvalidDatePart(String),
    /// A `:zone` value that is not `+hhmm` or `-hhmm`.
    InvalidTimeZone(String),
    /// A string that must be constant contains a variable reference.
    NonConstantString { context: &'static str },
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => formatter.write_str("script is not valid UTF-8"),
            Self::NulByte => formatter.write_str("NUL octet is not permitted in a script"),
            Self::ScriptTooLarge { bytes, limit } => {
                write!(formatter, "script is {bytes} octets, limit is {limit}")
            }
            Self::TooManyTokens { limit } => {
                write!(formatter, "script exceeds the limit of {limit} tokens")
            }
            Self::UnexpectedCharacter(character) => {
                write!(formatter, "unexpected character {character:?}")
            }
            Self::UnterminatedComment => {
                formatter.write_str("unterminated bracketed comment: expected \"*/\"")
            }
            Self::CommentsTooLarge { bytes, limit } => {
                write!(formatter, "comments total {bytes} octets, limit is {limit}")
            }
            Self::UnterminatedString => formatter.write_str("unterminated quoted string"),
            Self::InvalidEscape => formatter
                .write_str("a backslash in a quoted string must not be followed by a line break"),
            Self::StringTooLong { bytes, limit } => {
                write!(formatter, "string is {bytes} octets, limit is {limit}")
            }
            Self::UnterminatedMultilineString => formatter
                .write_str("unterminated multi-line string: expected a line containing only \".\""),
            Self::InvalidMultilineStart => formatter.write_str(
                "multi-line string must start with \"text:\", optional spaces, and a line break",
            ),
            Self::InvalidNumber => formatter.write_str("invalid or overflowing number"),
            Self::EmptyScript => formatter.write_str("script contains no commands"),
            Self::UnknownCommand(name) => write!(formatter, "unknown command \"{name}\""),
            Self::UnknownTest(name) => write!(formatter, "unknown test \"{name}\""),
            Self::UnknownTag { command, tag } => {
                write!(
                    formatter,
                    "unknown tagged argument \":{tag}\" for {command}"
                )
            }
            Self::UnknownExtension(name) => {
                write!(formatter, "unsupported capability \"{name}\" in require")
            }
            Self::DuplicateExtension(name) => {
                write!(
                    formatter,
                    "capability \"{name}\" is required more than once"
                )
            }
            Self::RequireAfterCommand => {
                formatter.write_str("require must appear before every other command")
            }
            Self::MissingExtension(name) => write!(
                formatter,
                "extension \"{name}\" is required for this construct"
            ),
            Self::DuplicateTag { command, tag } => {
                write!(
                    formatter,
                    "tagged argument \"{tag}\" is given twice to {command}"
                )
            }
            Self::ConflictingTags {
                command,
                first,
                second,
            } => write!(
                formatter,
                "tagged arguments \"{first}\" and \"{second}\" conflict on {command}"
            ),
            Self::TagAfterArgument { command } => write!(
                formatter,
                "tagged arguments must precede positional arguments on {command}"
            ),
            Self::MissingTag { command, tag } => {
                write!(formatter, "{command} requires the tagged argument {tag}")
            }
            Self::UnexpectedToken { expected } => {
                write!(formatter, "expected {expected}")
            }
            Self::UnexpectedEndOfScript { expected } => {
                write!(formatter, "unexpected end of script: expected {expected}")
            }
            Self::EmptyStringList => formatter.write_str("string list must not be empty"),
            Self::StringListTooLong { count, limit } => write!(
                formatter,
                "string list has {count} elements, limit is {limit}"
            ),
            Self::TooManyArguments { count, limit } => {
                write!(formatter, "command has {count} arguments, limit is {limit}")
            }
            Self::NestingTooDeep { limit } => {
                write!(formatter, "nesting exceeds the limit of {limit}")
            }
            Self::UnclosedBlock => formatter.write_str("unclosed block: expected \"}\""),
            Self::UnexpectedClosingBrace => formatter.write_str("unexpected \"}\""),
            Self::ElseWithoutIf => formatter.write_str("\"else\" without a preceding \"if\""),
            Self::ElsifWithoutIf => formatter.write_str("\"elsif\" without a preceding \"if\""),
            Self::EmptyTestList => formatter.write_str("test list must not be empty"),
            Self::LastWithoutIndex => {
                formatter.write_str("\":last\" requires a preceding \":index\"")
            }
            Self::InvalidIndex => formatter.write_str("index must be at least 1"),
            Self::InvalidComparator(name) => write!(formatter, "unsupported comparator \"{name}\""),
            Self::InvalidRelation(value) => write!(
                formatter,
                "invalid relational match \"{value}\": expected gt, ge, lt, le, eq, or ne"
            ),
            Self::InvalidVariableName(name) => {
                write!(formatter, "\"{name}\" is not a variable name")
            }
            Self::InvalidHeaderName(name) => {
                write!(formatter, "\"{name}\" is not a valid header field name")
            }
            Self::InvalidEnvelopePart(name) => {
                write!(formatter, "unsupported envelope part \"{name}\"")
            }
            Self::InvalidDatePart(name) => write!(formatter, "unsupported date part \"{name}\""),
            Self::InvalidTimeZone(name) => {
                write!(
                    formatter,
                    "\"{name}\" is not a valid +hhmm or -hhmm time zone"
                )
            }
            Self::NonConstantString { context } => write!(
                formatter,
                "{context} requires a constant string without variable references"
            ),
        }
    }
}

/// A rejected script with the position that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    span: Span,
}

impl Error {
    /// What went wrong.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// Position of the failing construct.
    pub fn span(&self) -> Span {
        self.span
    }

    /// One-based line number.
    pub fn line(&self) -> u32 {
        self.span.line
    }

    /// One-based column number.
    pub fn column(&self) -> u32 {
        self.span.column
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "line {}, column {}: {}",
            self.span.line, self.span.column, self.kind
        )
    }
}

impl std::error::Error for Error {}

/// A parsed, validated script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    commands: Vec<Command>,
    required: Vec<String>,
}

impl Script {
    /// Commands in source order. A top-level `if` owns its `elsif`/`else`
    /// arms, so `elsif` and `else` never appear as separate entries.
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// Capabilities required by the script, in order of first appearance.
    pub fn required_extensions(&self) -> &[String] {
        &self.required
    }

    /// Whether the script requires `extension`.
    pub fn uses_extension(&self, extension: &str) -> bool {
        self.required.iter().any(|name| name == extension)
    }
}

/// State produced by a command. Nothing here is executed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `require <string-list>;`
    Require {
        /// Capabilities named by this command.
        extensions: Vec<String>,
        /// Position of the `require` keyword.
        span: Span,
    },
    /// `if` with zero or more `elsif` arms and an optional `else`.
    If {
        /// The `if` arm followed by every `elsif` arm, in order.
        arms: Vec<Condition>,
        /// The `else` block, when present.
        otherwise: Option<Vec<Command>>,
        /// Position of the `if` keyword.
        span: Span,
    },
    /// `stop;`
    Stop {
        /// Position of the keyword.
        span: Span,
    },
    /// `keep;`
    Keep {
        /// Position of the keyword.
        span: Span,
    },
    /// `discard;`
    Discard {
        /// Position of the keyword.
        span: Span,
    },
    /// `return;` (RFC 6609)
    Return {
        /// Position of the keyword.
        span: Span,
    },
    /// `break [":name" <string>];` (RFC 5703)
    Break {
        /// Loop name from `:name`, when given.
        name: Option<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// `fileinto [":copy"] <mailbox>;`
    FileInto {
        /// `:copy` was present (RFC 3894).
        copy: bool,
        /// Target mailbox.
        mailbox: String,
        /// Position of the keyword.
        span: Span,
    },
    /// `redirect [":copy"] <address>;`
    Redirect {
        /// `:copy` was present (RFC 3894).
        copy: bool,
        /// Target address.
        address: String,
        /// Position of the keyword.
        span: Span,
    },
    /// `reject <reason>;` (RFC 5429)
    Reject {
        /// Reason text.
        reason: String,
        /// Position of the keyword.
        span: Span,
    },
    /// `vacation ...` (RFC 5230)
    Vacation(Vacation),
    /// `set ...` (RFC 5229)
    Set {
        /// Modifiers in source order.
        modifiers: Vec<SetModifier>,
        /// Variable name.
        name: String,
        /// Value expression.
        value: String,
        /// Position of the keyword.
        span: Span,
    },
    /// `addheader ...` (RFC 5293)
    AddHeader {
        /// Append at the end of the header block instead of the beginning.
        last: bool,
        /// Header field name.
        field: String,
        /// Header value.
        value: String,
        /// Position of the keyword.
        span: Span,
    },
    /// `deleteheader ...` (RFC 5293)
    DeleteHeader(DeleteHeader),
    /// `include ...` (RFC 6609)
    Include(Include),
}

/// One `if` or `elsif` arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// The condition to evaluate.
    pub test: Test,
    /// Commands run when the test is true.
    pub block: Vec<Command>,
    /// Position of the `if` or `elsif` keyword.
    pub span: Span,
}

/// The `vacation` action (RFC 5230).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vacation {
    /// Days between responses to the same correspondent.
    pub days: Option<u64>,
    /// Subject line for the response.
    pub subject: Option<String>,
    /// Envelope sender for the response.
    pub from: Option<String>,
    /// Addresses that receive replies.
    pub addresses: Option<Vec<String>>,
    /// The reason is a MIME entity.
    pub mime: bool,
    /// Opaque handle used for response tracking.
    pub handle: Option<String>,
    /// Response body.
    pub reason: String,
    /// Position of the keyword.
    pub span: Span,
}

/// The `deleteheader` action (RFC 5293).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteHeader {
    /// Delete only this occurrence, counting from 1.
    pub index: Option<u32>,
    /// Count occurrences from the end instead of the beginning.
    pub last: bool,
    /// Match options for the value patterns.
    pub options: MatchOptions,
    /// Header field name.
    pub field: String,
    /// Delete only occurrences whose value matches one of these patterns.
    pub value_patterns: Option<Vec<String>>,
    /// Position of the keyword.
    pub span: Span,
}

/// The `include` control command (RFC 6609).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Include {
    /// Repository to include from.
    pub location: IncludeLocation,
    /// Include at most once per script execution.
    pub once: bool,
    /// Continue silently when the script does not exist.
    pub optional: bool,
    /// Name of the script to include.
    pub script: String,
    /// Position of the keyword.
    pub span: Span,
}

/// Repository selector for `include`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncludeLocation {
    /// The user's personal script repository (the default).
    #[default]
    Personal,
    /// The site-wide script repository.
    Global,
}

/// `set` modifier (RFC 5229).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetModifier {
    /// Lower-case all ASCII letters.
    Lower,
    /// Upper-case all ASCII letters.
    Upper,
    /// Lower-case the first letter.
    LowerFirst,
    /// Upper-case the first letter.
    UpperFirst,
    /// Prefix `*`, `?` and `\` with a backslash.
    QuoteWildcard,
    /// Replace the value with its length in characters.
    Length,
}

impl SetModifier {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Lower => ":lower",
            Self::Upper => ":upper",
            Self::LowerFirst => ":lowerfirst",
            Self::UpperFirst => ":upperfirst",
            Self::QuoteWildcard => ":quotewildcard",
            Self::Length => ":length",
        }
    }
}

/// A Sieve test, as used by `if`, `elsif` and the logical tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Test {
    /// Always true.
    True {
        /// Position of the keyword.
        span: Span,
    },
    /// Always false.
    False {
        /// Position of the keyword.
        span: Span,
    },
    /// Logical AND of one or more tests.
    AllOf {
        /// Operands.
        tests: Vec<Test>,
        /// Position of the keyword or opening parenthesis.
        span: Span,
    },
    /// Logical OR of one or more tests.
    AnyOf {
        /// Operands.
        tests: Vec<Test>,
        /// Position of the keyword or opening parenthesis.
        span: Span,
    },
    /// Logical negation.
    Not {
        /// Operand.
        test: Box<Test>,
        /// Position of the keyword.
        span: Span,
    },
    /// True when every named header is present.
    Exists {
        /// Header names to look for.
        headers: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `header` test.
    Header {
        /// Match options.
        options: MatchOptions,
        /// Header names to examine.
        headers: Vec<String>,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `address` test.
    Address {
        /// Match options, including the address part.
        options: MatchOptions,
        /// Header names to examine.
        headers: Vec<String>,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `envelope` test (RFC 5228 section 5.4).
    Envelope {
        /// Match options, including the address part.
        options: MatchOptions,
        /// Envelope parts, limited to `from` and `to`.
        parts: Vec<String>,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `size` test.
    Size {
        /// `:over` when true, `:under` when false.
        over: bool,
        /// Size limit in octets.
        limit: u64,
        /// Position of the keyword.
        span: Span,
    },
    /// The `body` test (RFC 5173).
    Body {
        /// Match options.
        options: MatchOptions,
        /// Body transform.
        transform: BodyTransform,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `hasflag` test (RFC 5232).
    HasFlag {
        /// Match options.
        options: MatchOptions,
        /// Variables to inspect, or `None` for the internal variable.
        variables: Option<Vec<String>>,
        /// Flag patterns to match.
        flags: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `string` test (RFC 5229).
    StringMatch {
        /// Match options.
        options: MatchOptions,
        /// Strings taken from the script.
        sources: Vec<String>,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `currentdate` test (RFC 5260).
    CurrentDate {
        /// Match options.
        options: MatchOptions,
        /// Zone selector.
        zone: ZoneSpec,
        /// Date part to compare.
        part: DatePart,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
    /// The `date` test (RFC 5260).
    Date {
        /// Match options, including the time zone and index.
        options: MatchOptions,
        /// Zone selector.
        zone: ZoneSpec,
        /// Header that carries the date.
        header: String,
        /// Date part to compare.
        part: DatePart,
        /// Patterns to match.
        keys: Vec<String>,
        /// Position of the keyword.
        span: Span,
    },
}

/// Options shared by the string-matching tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MatchOptions {
    /// Match type; defaults to `:is`.
    pub match_type: MatchType,
    /// Comparator; defaults to `i;ascii-casemap`.
    pub comparator: Comparator,
    /// Address part; only meaningful for `address`, `envelope` and
    /// `deleteheader`.
    pub address_part: AddressPart,
    /// Relational match from `:count` or `:value`.
    pub relation: Option<Relation>,
    /// Header or date occurrence from `:index`.
    pub index: Option<u32>,
    /// Count occurrences from the end (`:last`).
    pub last: bool,
}

/// Sieve match types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MatchType {
    /// Exact match.
    #[default]
    Is,
    /// Substring match.
    Contains,
    /// Wildcard match with `*` and `?`.
    Matches,
    /// Regular expression match (RFC 5229 `regex` capability).
    Regex,
}

impl MatchType {
    /// Canonical tag spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Is => ":is",
            Self::Contains => ":contains",
            Self::Matches => ":matches",
            Self::Regex => ":regex",
        }
    }
}

/// Comparators supported by this validator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Comparator {
    /// Case-insensitive comparison of US-ASCII letters (the default).
    #[default]
    AsciiCasemap,
    /// Octet comparison.
    Octet,
    /// Numeric comparison defined by RFC 4790.
    AsciiNumeric,
}

impl Comparator {
    /// Registered comparator name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AsciiCasemap => "i;ascii-casemap",
            Self::Octet => "i;octet",
            Self::AsciiNumeric => "i;ascii-numeric",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("i;ascii-casemap") {
            Some(Self::AsciiCasemap)
        } else if value.eq_ignore_ascii_case("i;octet") {
            Some(Self::Octet)
        } else if value.eq_ignore_ascii_case("i;ascii-numeric") {
            Some(Self::AsciiNumeric)
        } else {
            None
        }
    }
}

/// Address part selected by `:all`, `:localpart` or `:domain`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AddressPart {
    /// The complete address (the default).
    #[default]
    All,
    /// The part before the final `@`.
    LocalPart,
    /// The part after the final `@`.
    Domain,
}

impl AddressPart {
    const fn as_str(self) -> &'static str {
        match self {
            Self::All => ":all",
            Self::LocalPart => ":localpart",
            Self::Domain => ":domain",
        }
    }
}

/// Relational match selected by `:count` or `:value` (RFC 5231).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relation {
    /// Whether to count occurrences or compare values.
    pub kind: RelationKind,
    /// Comparison operator.
    pub op: RelationOp,
}

/// The two relational match types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationKind {
    /// Compare the number of matching entities.
    Count,
    /// Compare string values.
    Value,
}

impl RelationKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Count => ":count",
            Self::Value => ":value",
        }
    }
}

/// Relational operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationOp {
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
}

impl RelationOp {
    fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("gt") {
            Some(Self::Gt)
        } else if value.eq_ignore_ascii_case("ge") {
            Some(Self::Ge)
        } else if value.eq_ignore_ascii_case("lt") {
            Some(Self::Lt)
        } else if value.eq_ignore_ascii_case("le") {
            Some(Self::Le)
        } else if value.eq_ignore_ascii_case("eq") {
            Some(Self::Eq)
        } else if value.eq_ignore_ascii_case("ne") {
            Some(Self::Ne)
        } else {
            None
        }
    }
}

/// Body transform for the `body` test (RFC 5173).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BodyTransform {
    /// Match the undecoded body as a single item.
    Raw,
    /// Extract text (the default).
    #[default]
    Text,
    /// Match selected MIME content types.
    Content(Vec<String>),
}

/// Date part compared by `date` and `currentdate` (RFC 5260).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatePart {
    /// Four-digit year.
    Year,
    /// Two-digit month.
    Month,
    /// Two-digit day of month.
    Day,
    /// `yyyy-mm-dd`.
    Date,
    /// Modified Julian day.
    Julian,
    /// Two-digit hour.
    Hour,
    /// Two-digit minute.
    Minute,
    /// Two-digit second.
    Second,
    /// `hh:mm:ss`.
    Time,
    /// Restricted ISO 8601 date and time.
    Iso8601,
    /// RFC 2822 date and time.
    Std11,
    /// Time zone offset.
    Zone,
    /// Day of week, `0` (Sunday) through `6`.
    Weekday,
}

impl DatePart {
    /// Canonical spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Year => "year",
            Self::Month => "month",
            Self::Day => "day",
            Self::Date => "date",
            Self::Julian => "julian",
            Self::Hour => "hour",
            Self::Minute => "minute",
            Self::Second => "second",
            Self::Time => "time",
            Self::Iso8601 => "iso8601",
            Self::Std11 => "std11",
            Self::Zone => "zone",
            Self::Weekday => "weekday",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "year" => Some(Self::Year),
            "month" => Some(Self::Month),
            "day" => Some(Self::Day),
            "date" => Some(Self::Date),
            "julian" => Some(Self::Julian),
            "hour" => Some(Self::Hour),
            "minute" => Some(Self::Minute),
            "second" => Some(Self::Second),
            "time" => Some(Self::Time),
            "iso8601" => Some(Self::Iso8601),
            "std11" => Some(Self::Std11),
            "zone" => Some(Self::Zone),
            "weekday" => Some(Self::Weekday),
            _ => None,
        }
    }
}

/// Time zone selector for the `date` test.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZoneSpec {
    /// Use the server's local time zone (the default).
    #[default]
    Local,
    /// Keep the zone from the header value.
    Original,
    /// Shift to a fixed offset from UTC.
    Fixed {
        /// Offset in minutes east of UTC.
        offset_minutes: i16,
    },
}

/// Validated Sieve parser with a fixed resource policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Validator {
    limits: Limits,
}

impl Validator {
    /// Build a validator, rejecting unusable [`Limits`].
    pub fn new(limits: Limits) -> Result<Self, ConfigError> {
        limits.validate()?;
        Ok(Self { limits })
    }

    /// Policy in force.
    pub fn limits(self) -> Limits {
        self.limits
    }

    /// Parse and validate one script.
    pub fn validate(self, script: &[u8]) -> Result<Script, Error> {
        if script.len() > self.limits.max_script_bytes {
            return Err(Error {
                kind: ErrorKind::ScriptTooLarge {
                    bytes: script.len(),
                    limit: self.limits.max_script_bytes,
                },
                span: Span::new(1, 1),
            });
        }
        let input = match std::str::from_utf8(script) {
            Ok(input) => input,
            Err(error) => {
                return Err(Error {
                    kind: ErrorKind::InvalidUtf8,
                    span: position_of(script, error.valid_up_to()),
                });
            }
        };
        if let Some(offset) = script.iter().position(|octet| *octet == 0) {
            return Err(Error {
                kind: ErrorKind::NulByte,
                span: position_of(script, offset),
            });
        }
        let (tokens, end) = Lexer::new(input, self.limits).tokenize()?;
        Parser::new(tokens, end, self.limits).parse()
    }
}

/// Parse and validate a script with [`Limits::default`].
pub fn validate(script: &[u8]) -> Result<Script, Error> {
    Validator::default().validate(script)
}

/// Adapter that plugs this validator into the ManageSieve session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ManageSieveValidator {
    validator: Validator,
}

impl ManageSieveValidator {
    /// Build an adapter with explicit limits.
    pub fn new(limits: Limits) -> Result<Self, ConfigError> {
        Ok(Self {
            validator: Validator::new(limits)?,
        })
    }

    /// Policy in force.
    pub fn limits(self) -> Limits {
        self.validator.limits()
    }

    /// Validate and return the parsed script.
    pub fn check(self, script: &[u8]) -> Result<Script, Error> {
        self.validator.validate(script)
    }
}

impl crate::managesieve::ScriptValidator for ManageSieveValidator {
    fn validate(&self, script: &[u8]) -> Result<(), String> {
        self.validator
            .validate(script)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }
}

/// Line and column of a byte offset in a valid UTF-8 prefix.
fn position_of(bytes: &[u8], offset: usize) -> Span {
    let prefix = std::str::from_utf8(&bytes[..offset.min(bytes.len())]).unwrap_or("");
    let mut line = 1;
    let mut column = 1;
    for character in prefix.chars() {
        if character == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    Span::new(line, column)
}

fn is_supported_extension(name: &str) -> bool {
    SUPPORTED_EXTENSIONS.contains(&name)
}

fn is_identifier_start(character: char) -> bool {
    character.is_ascii_alphabetic() || character == '_'
}

fn is_identifier_continue(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

fn is_field_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|octet| (33..=57).contains(&octet) || (59..=126).contains(&octet))
}

fn is_variable_name(value: &str) -> bool {
    let mut characters = value.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    if first.is_ascii_digit() {
        return characters.all(|character| character.is_ascii_digit());
    }
    is_identifier_start(first) && characters.all(is_identifier_continue)
}

fn parse_zone(value: &str) -> Option<ZoneSpec> {
    let octets = value.as_bytes();
    if octets.len() != 5 {
        return None;
    }
    let negative = match octets[0] {
        b'+' => false,
        b'-' => true,
        _ => return None,
    };
    if !octets[1..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let hours = u32::from(octets[1] - b'0') * 10 + u32::from(octets[2] - b'0');
    let minutes = u32::from(octets[3] - b'0') * 10 + u32::from(octets[4] - b'0');
    if hours > 23 || minutes > 59 {
        return None;
    }
    let offset = i16::try_from(hours * 60 + minutes).ok()?;
    Some(ZoneSpec::Fixed {
        offset_minutes: if negative { -offset } else { offset },
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    Identifier(String),
    Tag(String),
    Number(u64),
    String(String),
    OpenBracket,
    CloseBracket,
    OpenParen,
    CloseParen,
    OpenBrace,
    CloseBrace,
    Comma,
    Semicolon,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    span: Span,
}

#[derive(Clone, Debug)]
struct Spanned<T> {
    value: T,
    span: Span,
}

/// Byte-oriented tokenizer for the RFC 5228 lexical grammar.
struct Lexer<'a> {
    input: &'a str,
    offset: usize,
    line: u32,
    column: u32,
    limits: Limits,
    tokens: Vec<Token>,
    comment_bytes: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str, limits: Limits) -> Self {
        Self {
            input,
            offset: 0,
            line: 1,
            column: 1,
            limits,
            tokens: Vec::new(),
            comment_bytes: 0,
        }
    }

    fn tokenize(mut self) -> Result<(Vec<Token>, Span), Error> {
        loop {
            self.skip_whitespace()?;
            let Some(character) = self.peek() else {
                break;
            };
            let span = self.span();
            let kind = match character {
                '"' => TokenKind::String(self.quoted_string(span)?),
                '[' => {
                    self.bump();
                    TokenKind::OpenBracket
                }
                ']' => {
                    self.bump();
                    TokenKind::CloseBracket
                }
                '(' => {
                    self.bump();
                    TokenKind::OpenParen
                }
                ')' => {
                    self.bump();
                    TokenKind::CloseParen
                }
                '{' => {
                    self.bump();
                    TokenKind::OpenBrace
                }
                '}' => {
                    self.bump();
                    TokenKind::CloseBrace
                }
                ',' => {
                    self.bump();
                    TokenKind::Comma
                }
                ';' => {
                    self.bump();
                    TokenKind::Semicolon
                }
                ':' => {
                    self.bump();
                    if !self.peek().is_some_and(is_identifier_start) {
                        return Err(self.error(span, ErrorKind::UnexpectedCharacter(':')));
                    }
                    TokenKind::Tag(self.identifier())
                }
                character if character.is_ascii_digit() => TokenKind::Number(self.number(span)?),
                character if is_identifier_start(character) => {
                    if self.starts_with_multiline_keyword() {
                        TokenKind::String(self.multiline_string(span)?)
                    } else {
                        TokenKind::Identifier(self.identifier())
                    }
                }
                character => {
                    return Err(self.error(span, ErrorKind::UnexpectedCharacter(character)));
                }
            };
            self.tokens.push(Token { kind, span });
            if self.tokens.len() > self.limits.max_tokens {
                return Err(self.error(
                    span,
                    ErrorKind::TooManyTokens {
                        limit: self.limits.max_tokens,
                    },
                ));
            }
        }
        let end = self.span();
        Ok((self.tokens, end))
    }

    fn peek(&self) -> Option<char> {
        self.input[self.offset..].chars().next()
    }

    fn peek_next(&self) -> Option<char> {
        let mut characters = self.input[self.offset..].chars();
        characters.next();
        characters.next()
    }

    fn bump(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.offset += character.len_utf8();
        if character == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(character)
    }

    fn span(&self) -> Span {
        Span::new(self.line, self.column)
    }

    fn error(&self, span: Span, kind: ErrorKind) -> Error {
        Error { kind, span }
    }

    fn starts_with(&self, pattern: &str) -> bool {
        self.input[self.offset..].starts_with(pattern)
    }

    fn starts_with_multiline_keyword(&self) -> bool {
        self.input[self.offset..]
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("text:"))
    }

    fn line_break(&mut self) -> bool {
        match self.peek() {
            Some('\n') => {
                self.bump();
                true
            }
            Some('\r') if self.peek_next() == Some('\n') => {
                self.bump();
                self.bump();
                true
            }
            _ => false,
        }
    }

    fn skip_whitespace(&mut self) -> Result<(), Error> {
        loop {
            match self.peek() {
                Some(' ') | Some('\t') => {
                    self.bump();
                }
                Some('\n') => {
                    self.bump();
                }
                Some('\r') => {
                    if self.line_break() {
                        continue;
                    }
                    return Err(self.error(self.span(), ErrorKind::UnexpectedCharacter('\r')));
                }
                Some('#') => self.hash_comment()?,
                Some('/') if self.peek_next() == Some('*') => self.bracket_comment()?,
                Some('\0') => return Err(self.error(self.span(), ErrorKind::NulByte)),
                _ => return Ok(()),
            }
        }
    }

    fn hash_comment(&mut self) -> Result<(), Error> {
        let span = self.span();
        let mut bytes = 1;
        self.bump();
        loop {
            match self.peek() {
                None => break,
                Some('\n') => {
                    self.bump();
                    bytes += 1;
                    break;
                }
                Some('\r') if self.peek_next() == Some('\n') => {
                    self.bump();
                    self.bump();
                    bytes += 2;
                    break;
                }
                Some('\r') => {
                    return Err(self.error(self.span(), ErrorKind::UnexpectedCharacter('\r')));
                }
                Some('\0') => return Err(self.error(self.span(), ErrorKind::NulByte)),
                Some(character) => {
                    self.bump();
                    bytes += character.len_utf8();
                }
            }
        }
        self.account_comment(bytes, span)
    }

    fn bracket_comment(&mut self) -> Result<(), Error> {
        let span = self.span();
        let mut bytes = 2;
        self.bump();
        self.bump();
        loop {
            if self.starts_with("*/") {
                self.bump();
                self.bump();
                bytes += 2;
                break;
            }
            match self.bump() {
                None => return Err(self.error(span, ErrorKind::UnterminatedComment)),
                Some('\0') => return Err(self.error(self.span(), ErrorKind::NulByte)),
                Some(character) => bytes += character.len_utf8(),
            }
        }
        self.account_comment(bytes, span)
    }

    fn account_comment(&mut self, bytes: usize, span: Span) -> Result<(), Error> {
        self.comment_bytes = self.comment_bytes.saturating_add(bytes);
        if self.comment_bytes > self.limits.max_total_comment_bytes {
            return Err(self.error(
                span,
                ErrorKind::CommentsTooLarge {
                    bytes: self.comment_bytes,
                    limit: self.limits.max_total_comment_bytes,
                },
            ));
        }
        Ok(())
    }

    fn quoted_string(&mut self, start: Span) -> Result<String, Error> {
        self.bump();
        let mut value = String::new();
        loop {
            let Some(character) = self.peek() else {
                return Err(self.error(start, ErrorKind::UnterminatedString));
            };
            match character {
                '"' => {
                    self.bump();
                    break;
                }
                '\\' => {
                    let escape = self.span();
                    self.bump();
                    match self.peek() {
                        None => return Err(self.error(start, ErrorKind::UnterminatedString)),
                        Some('\\') | Some('"') => {
                            if let Some(escaped) = self.bump() {
                                value.push(escaped);
                            }
                        }
                        Some('\r') | Some('\n') => {
                            return Err(self.error(escape, ErrorKind::InvalidEscape));
                        }
                        Some('\0') => return Err(self.error(self.span(), ErrorKind::NulByte)),
                        Some(_) => {
                            if let Some(escaped) = self.bump() {
                                value.push(escaped);
                            }
                        }
                    }
                }
                '\r' if self.peek_next() == Some('\n') => {
                    self.bump();
                    value.push('\r');
                    self.bump();
                    value.push('\n');
                }
                '\r' => {
                    return Err(self.error(self.span(), ErrorKind::UnexpectedCharacter('\r')));
                }
                '\0' => return Err(self.error(self.span(), ErrorKind::NulByte)),
                _ => {
                    if let Some(plain) = self.bump() {
                        value.push(plain);
                    }
                }
            }
            if value.len() > self.limits.max_string_bytes {
                return Err(self.error(
                    start,
                    ErrorKind::StringTooLong {
                        bytes: value.len(),
                        limit: self.limits.max_string_bytes,
                    },
                ));
            }
        }
        Ok(value)
    }

    fn multiline_string(&mut self, start: Span) -> Result<String, Error> {
        for _ in 0..5 {
            self.bump();
        }
        while matches!(self.peek(), Some(' ') | Some('\t')) {
            self.bump();
        }
        if self.peek() == Some('#') {
            self.hash_comment()?;
        } else if !self.line_break() {
            return Err(self.error(self.span(), ErrorKind::InvalidMultilineStart));
        }
        let mut value = String::new();
        loop {
            let mut line = String::new();
            let ending = self.read_line(&mut line)?;
            if line == "." {
                if ending.is_none() {
                    return Err(self.error(start, ErrorKind::UnterminatedMultilineString));
                }
                break;
            }
            let content = if line.starts_with("..") {
                &line[1..]
            } else {
                line.as_str()
            };
            value.push_str(content);
            match ending {
                Some("\r\n") => value.push_str("\r\n"),
                Some("\n") => value.push('\n'),
                _ => return Err(self.error(start, ErrorKind::UnterminatedMultilineString)),
            }
            if value.len() > self.limits.max_string_bytes {
                return Err(self.error(
                    start,
                    ErrorKind::StringTooLong {
                        bytes: value.len(),
                        limit: self.limits.max_string_bytes,
                    },
                ));
            }
        }
        Ok(value)
    }

    fn read_line(&mut self, line: &mut String) -> Result<Option<&'static str>, Error> {
        loop {
            match self.peek() {
                None => return Ok(None),
                Some('\n') => {
                    self.bump();
                    return Ok(Some("\n"));
                }
                Some('\r') if self.peek_next() == Some('\n') => {
                    self.bump();
                    self.bump();
                    return Ok(Some("\r\n"));
                }
                Some('\r') => {
                    return Err(self.error(self.span(), ErrorKind::UnexpectedCharacter('\r')));
                }
                Some('\0') => return Err(self.error(self.span(), ErrorKind::NulByte)),
                Some(character) => {
                    self.bump();
                    line.push(character);
                }
            }
        }
    }

    fn identifier(&mut self) -> String {
        let mut value = String::new();
        if let Some(first) = self.bump() {
            value.push(first);
        }
        while let Some(character) = self.peek() {
            if !is_identifier_continue(character) {
                break;
            }
            self.bump();
            value.push(character);
        }
        value
    }

    fn number(&mut self, start: Span) -> Result<u64, Error> {
        let mut value: u64 = 0;
        let mut digits = 0_u32;
        while let Some(character) = self.peek() {
            let Some(digit) = character.to_digit(10) else {
                break;
            };
            self.bump();
            value = value
                .checked_mul(10)
                .and_then(|current| current.checked_add(u64::from(digit)))
                .ok_or_else(|| self.error(start, ErrorKind::InvalidNumber))?;
            digits += 1;
            if digits > 19 {
                return Err(self.error(start, ErrorKind::InvalidNumber));
            }
        }
        let multiplier = match self.peek() {
            Some('k') | Some('K') => Some(1_024_u64),
            Some('m') | Some('M') => Some(1_048_576_u64),
            Some('g') | Some('G') => Some(1_073_741_824_u64),
            _ => None,
        };
        if let Some(multiplier) = multiplier {
            self.bump();
            value = value
                .checked_mul(multiplier)
                .ok_or_else(|| self.error(start, ErrorKind::InvalidNumber))?;
        }
        if self.peek().is_some_and(is_identifier_continue) {
            return Err(self.error(start, ErrorKind::InvalidNumber));
        }
        Ok(value)
    }
}

/// Recursive-descent parser over the token stream.
struct Parser {
    tokens: Vec<Token>,
    index: usize,
    end: Span,
    limits: Limits,
    required: Vec<String>,
    arguments: usize,
    saw_non_require: bool,
}

/// Which optional constructs a test accepts.
#[derive(Clone, Copy, Default)]
struct Caps {
    address_part: bool,
    index: bool,
    index_extension: bool,
    relational: bool,
    zone: bool,
    body: bool,
}

impl Parser {
    fn new(tokens: Vec<Token>, end: Span, limits: Limits) -> Self {
        Self {
            tokens,
            index: 0,
            end,
            limits,
            required: Vec::new(),
            arguments: 0,
            saw_non_require: false,
        }
    }

    fn parse(mut self) -> Result<Script, Error> {
        let mut commands = Vec::new();
        while self.peek().is_some() {
            commands.push(self.parse_command(0)?);
        }
        if commands.is_empty() {
            return Err(self.error(Span::new(1, 1), ErrorKind::EmptyScript));
        }
        Ok(Script {
            commands,
            required: self.required,
        })
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.index)
    }

    fn peek_span(&self) -> Span {
        self.peek().map_or(self.end, |token| token.span)
    }

    fn error(&self, span: Span, kind: ErrorKind) -> Error {
        Error { kind, span }
    }

    fn peek_identifier(&self) -> Option<(String, Span)> {
        match self.peek()? {
            Token {
                kind: TokenKind::Identifier(name),
                span,
            } => Some((name.clone(), *span)),
            _ => None,
        }
    }

    fn peek_tag(&self) -> Option<(String, Span)> {
        match self.peek()? {
            Token {
                kind: TokenKind::Tag(tag),
                span,
            } => Some((tag.clone(), *span)),
            _ => None,
        }
    }

    fn peek_string(&self) -> Option<(String, Span)> {
        match self.peek()? {
            Token {
                kind: TokenKind::String(value),
                span,
            } => Some((value.clone(), *span)),
            _ => None,
        }
    }

    fn peek_number(&self) -> Option<(u64, Span)> {
        match self.peek()? {
            Token {
                kind: TokenKind::Number(value),
                span,
            } => Some((*value, *span)),
            _ => None,
        }
    }

    fn at_open_paren(&self) -> bool {
        matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::OpenParen,
                ..
            })
        )
    }

    fn at_close_paren(&self) -> bool {
        matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::CloseParen,
                ..
            })
        )
    }

    fn at_open_bracket(&self) -> bool {
        matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::OpenBracket,
                ..
            })
        )
    }

    fn at_comma(&self) -> bool {
        matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::Comma,
                ..
            })
        )
    }

    fn expect_identifier(&mut self, expected: &'static str) -> Result<(String, Span), Error> {
        let Some(token) = self.peek() else {
            return Err(self.error(self.end, ErrorKind::UnexpectedEndOfScript { expected }));
        };
        let (kind, span) = (token.kind.clone(), token.span);
        if let TokenKind::Identifier(name) = kind {
            self.index += 1;
            return Ok((name, span));
        }
        Err(self.error(span, ErrorKind::UnexpectedToken { expected }))
    }

    fn take_tag(&mut self) -> Result<Option<(String, Span)>, Error> {
        let Some((tag, span)) = self.peek_tag() else {
            return Ok(None);
        };
        self.index += 1;
        self.count_argument(span)?;
        Ok(Some((tag, span)))
    }

    fn take_string(&mut self, command: &'static str) -> Result<Spanned<String>, Error> {
        if let Some((value, span)) = self.peek_string() {
            self.index += 1;
            self.count_argument(span)?;
            return Ok(Spanned { value, span });
        }
        if let Some((_, span)) = self.peek_tag() {
            return Err(self.error(span, ErrorKind::TagAfterArgument { command }));
        }
        if self.peek().is_none() {
            return Err(self.error(
                self.end,
                ErrorKind::UnexpectedEndOfScript {
                    expected: "a string",
                },
            ));
        }
        Err(self.error(
            self.peek_span(),
            ErrorKind::UnexpectedToken {
                expected: "a string",
            },
        ))
    }

    fn take_number(&mut self, command: &'static str) -> Result<Spanned<u64>, Error> {
        if let Some((value, span)) = self.peek_number() {
            self.index += 1;
            self.count_argument(span)?;
            return Ok(Spanned { value, span });
        }
        if let Some((_, span)) = self.peek_tag() {
            return Err(self.error(span, ErrorKind::TagAfterArgument { command }));
        }
        if self.peek().is_none() {
            return Err(self.error(
                self.end,
                ErrorKind::UnexpectedEndOfScript {
                    expected: "a number",
                },
            ));
        }
        Err(self.error(
            self.peek_span(),
            ErrorKind::UnexpectedToken {
                expected: "a number",
            },
        ))
    }

    fn take_string_list(&mut self, command: &'static str) -> Result<Vec<Spanned<String>>, Error> {
        let start = self.peek_span();
        self.count_argument(start)?;
        if let Some((value, span)) = self.peek_string() {
            self.index += 1;
            return Ok(vec![Spanned { value, span }]);
        }
        if !self.at_open_bracket() {
            if let Some((_, span)) = self.peek_tag() {
                return Err(self.error(span, ErrorKind::TagAfterArgument { command }));
            }
            if self.peek().is_none() {
                return Err(self.error(
                    self.end,
                    ErrorKind::UnexpectedEndOfScript {
                        expected: "a string or a string list",
                    },
                ));
            }
            return Err(self.error(
                self.peek_span(),
                ErrorKind::UnexpectedToken {
                    expected: "a string or \"[\"",
                },
            ));
        }
        self.index += 1;
        if matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::CloseBracket,
                ..
            })
        ) {
            return Err(self.error(self.peek_span(), ErrorKind::EmptyStringList));
        }
        let mut items = Vec::new();
        loop {
            let Some((value, span)) = self.peek_string() else {
                if self.peek().is_none() {
                    return Err(self.error(
                        self.end,
                        ErrorKind::UnexpectedEndOfScript {
                            expected: "a string",
                        },
                    ));
                }
                return Err(self.error(
                    self.peek_span(),
                    ErrorKind::UnexpectedToken {
                        expected: "a string",
                    },
                ));
            };
            self.index += 1;
            items.push(Spanned { value, span });
            if items.len() > self.limits.max_string_list_items {
                return Err(self.error(
                    start,
                    ErrorKind::StringListTooLong {
                        count: items.len(),
                        limit: self.limits.max_string_list_items,
                    },
                ));
            }
            if self.at_comma() {
                self.index += 1;
                continue;
            }
            break;
        }
        match self.peek() {
            Some(Token {
                kind: TokenKind::CloseBracket,
                ..
            }) => {
                self.index += 1;
                Ok(items)
            }
            None => Err(self.error(
                self.end,
                ErrorKind::UnexpectedEndOfScript {
                    expected: "\",\" or \"]\"",
                },
            )),
            Some(token) => Err(self.error(
                token.span,
                ErrorKind::UnexpectedToken {
                    expected: "\",\" or \"]\"",
                },
            )),
        }
    }

    fn count_argument(&mut self, span: Span) -> Result<(), Error> {
        self.arguments += 1;
        if self.arguments > self.limits.max_command_arguments {
            return Err(self.error(
                span,
                ErrorKind::TooManyArguments {
                    count: self.arguments,
                    limit: self.limits.max_command_arguments,
                },
            ));
        }
        Ok(())
    }

    fn check_nesting(&self, depth: usize, span: Span) -> Result<(), Error> {
        if depth > self.limits.max_nesting {
            return Err(self.error(
                span,
                ErrorKind::NestingTooDeep {
                    limit: self.limits.max_nesting,
                },
            ));
        }
        Ok(())
    }

    fn expect_semicolon(&mut self, command: &'static str) -> Result<(), Error> {
        if let Some((_, span)) = self.peek_tag() {
            return Err(self.error(span, ErrorKind::TagAfterArgument { command }));
        }
        match self.peek() {
            Some(Token {
                kind: TokenKind::Semicolon,
                ..
            }) => {
                self.index += 1;
                Ok(())
            }
            Some(token) => {
                Err(self.error(token.span, ErrorKind::UnexpectedToken { expected: "\";\"" }))
            }
            None => Err(self.error(
                self.end,
                ErrorKind::UnexpectedEndOfScript { expected: "\";\"" },
            )),
        }
    }

    fn reject_tags(&mut self, command: &'static str) -> Result<(), Error> {
        if let Some((tag, span)) = self.peek_tag() {
            return Err(self.error(span, ErrorKind::UnknownTag { command, tag }));
        }
        Ok(())
    }

    fn require_extension(&mut self, extension: &'static str, span: Span) -> Result<(), Error> {
        if self.required.iter().any(|name| name == extension) {
            return Ok(());
        }
        Err(self.error(span, ErrorKind::MissingExtension(extension)))
    }

    fn parse_block(&mut self, command: &'static str, depth: usize) -> Result<Vec<Command>, Error> {
        if let Some((_, span)) = self.peek_tag() {
            return Err(self.error(span, ErrorKind::TagAfterArgument { command }));
        }
        let open = match self.peek() {
            Some(Token {
                kind: TokenKind::OpenBrace,
                span,
            }) => *span,
            Some(token) => {
                return Err(
                    self.error(token.span, ErrorKind::UnexpectedToken { expected: "\"{\"" })
                );
            }
            None => {
                return Err(self.error(
                    self.end,
                    ErrorKind::UnexpectedEndOfScript { expected: "\"{\"" },
                ));
            }
        };
        self.check_nesting(depth, open)?;
        self.index += 1;
        let mut commands = Vec::new();
        loop {
            match self.peek() {
                None => return Err(self.error(self.end, ErrorKind::UnclosedBlock)),
                Some(Token {
                    kind: TokenKind::CloseBrace,
                    ..
                }) => {
                    self.index += 1;
                    return Ok(commands);
                }
                Some(_) => commands.push(self.parse_command(depth)?),
            }
        }
    }

    fn parse_command(&mut self, depth: usize) -> Result<Command, Error> {
        self.arguments = 0;
        if matches!(
            self.peek(),
            Some(Token {
                kind: TokenKind::CloseBrace,
                ..
            })
        ) {
            return Err(self.error(self.peek_span(), ErrorKind::UnexpectedClosingBrace));
        }
        let (name, span) = self.expect_identifier("a command")?;
        if !name.eq_ignore_ascii_case("require") {
            self.saw_non_require = true;
        }
        match name.to_ascii_lowercase().as_str() {
            "require" => self.parse_require(span),
            "if" => self.parse_if(span, depth),
            "elsif" => Err(self.error(span, ErrorKind::ElsifWithoutIf)),
            "else" => Err(self.error(span, ErrorKind::ElseWithoutIf)),
            "stop" => {
                self.reject_tags("stop")?;
                self.expect_semicolon("stop")?;
                Ok(Command::Stop { span })
            }
            "keep" => {
                self.reject_tags("keep")?;
                self.expect_semicolon("keep")?;
                Ok(Command::Keep { span })
            }
            "discard" => {
                self.reject_tags("discard")?;
                self.expect_semicolon("discard")?;
                Ok(Command::Discard { span })
            }
            "return" => {
                self.reject_tags("return")?;
                self.require_extension("include", span)?;
                self.expect_semicolon("return")?;
                Ok(Command::Return { span })
            }
            "break" => self.parse_break(span),
            "fileinto" => self.parse_file_into(span),
            "redirect" => self.parse_redirect(span),
            "reject" => self.parse_reject(span),
            "vacation" => self.parse_vacation(span),
            "set" => self.parse_set(span),
            "addheader" => self.parse_add_header(span),
            "deleteheader" => self.parse_delete_header(span),
            "include" => self.parse_include(span),
            _ => Err(self.error(span, ErrorKind::UnknownCommand(name))),
        }
    }

    fn parse_require(&mut self, span: Span) -> Result<Command, Error> {
        if self.saw_non_require {
            return Err(self.error(span, ErrorKind::RequireAfterCommand));
        }
        let items = self.take_string_list("require")?;
        self.expect_semicolon("require")?;
        let mut extensions = Vec::new();
        for item in items {
            if !is_supported_extension(&item.value) {
                return Err(self.error(item.span, ErrorKind::UnknownExtension(item.value)));
            }
            if self.required.iter().any(|name| name == &item.value) {
                return Err(self.error(item.span, ErrorKind::DuplicateExtension(item.value)));
            }
            self.required.push(item.value.clone());
            extensions.push(item.value);
        }
        Ok(Command::Require { extensions, span })
    }

    fn parse_if(&mut self, span: Span, depth: usize) -> Result<Command, Error> {
        let test = self.parse_condition(0)?;
        let block = self.parse_block("if", depth + 1)?;
        let mut arms = vec![Condition { test, block, span }];
        let mut otherwise = None;
        while let Some((name, name_span)) = self.peek_identifier() {
            match name.to_ascii_lowercase().as_str() {
                "elsif" => {
                    self.index += 1;
                    let test = self.parse_condition(0)?;
                    let block = self.parse_block("elsif", depth + 1)?;
                    arms.push(Condition {
                        test,
                        block,
                        span: name_span,
                    });
                }
                "else" => {
                    self.index += 1;
                    otherwise = Some(self.parse_block("else", depth + 1)?);
                    break;
                }
                _ => break,
            }
        }
        Ok(Command::If {
            arms,
            otherwise,
            span,
        })
    }

    fn parse_condition(&mut self, depth: usize) -> Result<Test, Error> {
        if self.at_open_paren() {
            let span = self.peek_span();
            let tests = self.parse_test_list(depth + 1)?;
            return Ok(Test::AllOf { tests, span });
        }
        self.parse_test(depth)
    }

    fn parse_test_list(&mut self, depth: usize) -> Result<Vec<Test>, Error> {
        let open = match self.peek() {
            Some(Token {
                kind: TokenKind::OpenParen,
                span,
            }) => *span,
            Some(token) => {
                return Err(
                    self.error(token.span, ErrorKind::UnexpectedToken { expected: "\"(\"" })
                );
            }
            None => {
                return Err(self.error(
                    self.end,
                    ErrorKind::UnexpectedEndOfScript { expected: "\"(\"" },
                ));
            }
        };
        self.check_nesting(depth, open)?;
        self.index += 1;
        if self.at_close_paren() {
            return Err(self.error(open, ErrorKind::EmptyTestList));
        }
        let mut tests = Vec::new();
        loop {
            tests.push(self.parse_test(depth)?);
            if self.at_comma() {
                self.index += 1;
                continue;
            }
            break;
        }
        match self.peek() {
            Some(Token {
                kind: TokenKind::CloseParen,
                ..
            }) => {
                self.index += 1;
                Ok(tests)
            }
            Some(token) => Err(self.error(
                token.span,
                ErrorKind::UnexpectedToken {
                    expected: "\",\" or \")\"",
                },
            )),
            None => Err(self.error(
                self.end,
                ErrorKind::UnexpectedEndOfScript {
                    expected: "\",\" or \")\"",
                },
            )),
        }
    }

    fn parse_test(&mut self, depth: usize) -> Result<Test, Error> {
        self.arguments = 0;
        let (name, span) = self.expect_identifier("a test")?;
        match name.to_ascii_lowercase().as_str() {
            "true" => {
                self.reject_tags("true")?;
                Ok(Test::True { span })
            }
            "false" => {
                self.reject_tags("false")?;
                Ok(Test::False { span })
            }
            "allof" => {
                self.reject_tags("allof")?;
                let tests = self.parse_test_list(depth + 1)?;
                Ok(Test::AllOf { tests, span })
            }
            "anyof" => {
                self.reject_tags("anyof")?;
                let tests = self.parse_test_list(depth + 1)?;
                Ok(Test::AnyOf { tests, span })
            }
            "not" => {
                self.reject_tags("not")?;
                self.check_nesting(depth + 1, span)?;
                let test = self.parse_test(depth + 1)?;
                Ok(Test::Not {
                    test: Box::new(test),
                    span,
                })
            }
            "exists" => {
                self.reject_tags("exists")?;
                let headers = self.take_string_list("exists")?;
                Ok(Test::Exists {
                    headers: values(headers),
                    span,
                })
            }
            "header" => {
                let (options, _, _) = self.parse_test_options(
                    "header",
                    Caps {
                        index: true,
                        index_extension: true,
                        relational: true,
                        ..Caps::default()
                    },
                )?;
                let headers = self.take_string_list("header")?;
                let keys = self.take_string_list("header")?;
                Ok(Test::Header {
                    options,
                    headers: values(headers),
                    keys: values(keys),
                    span,
                })
            }
            "address" => {
                let (options, _, _) = self.parse_test_options(
                    "address",
                    Caps {
                        address_part: true,
                        index: true,
                        index_extension: true,
                        relational: true,
                        ..Caps::default()
                    },
                )?;
                let headers = self.take_string_list("address")?;
                let keys = self.take_string_list("address")?;
                Ok(Test::Address {
                    options,
                    headers: values(headers),
                    keys: values(keys),
                    span,
                })
            }
            "envelope" => {
                self.require_extension("envelope", span)?;
                let (options, _, _) = self.parse_test_options(
                    "envelope",
                    Caps {
                        address_part: true,
                        relational: true,
                        ..Caps::default()
                    },
                )?;
                let parts = self.take_string_list("envelope")?;
                for part in &parts {
                    if !part.value.eq_ignore_ascii_case("from")
                        && !part.value.eq_ignore_ascii_case("to")
                    {
                        return Err(self.error(
                            part.span,
                            ErrorKind::InvalidEnvelopePart(part.value.clone()),
                        ));
                    }
                }
                let keys = self.take_string_list("envelope")?;
                Ok(Test::Envelope {
                    options,
                    parts: values(parts),
                    keys: values(keys),
                    span,
                })
            }
            "size" => self.parse_size(span),
            "body" => {
                self.require_extension("body", span)?;
                let (options, _, transform) = self.parse_test_options(
                    "body",
                    Caps {
                        relational: true,
                        body: true,
                        ..Caps::default()
                    },
                )?;
                let keys = self.take_string_list("body")?;
                Ok(Test::Body {
                    options,
                    transform: transform.unwrap_or_default(),
                    keys: values(keys),
                    span,
                })
            }
            "hasflag" => {
                self.require_extension("imap4flags", span)?;
                let (options, _, _) = self.parse_test_options(
                    "hasflag",
                    Caps {
                        relational: true,
                        ..Caps::default()
                    },
                )?;
                let first = self.take_string_list("hasflag")?;
                let second = if self.peek_string().is_some() || self.at_open_bracket() {
                    Some(self.take_string_list("hasflag")?)
                } else {
                    None
                };
                let (variables, flags) = match second {
                    Some(flags) => (Some(values(first)), values(flags)),
                    None => (None, values(first)),
                };
                Ok(Test::HasFlag {
                    options,
                    variables,
                    flags,
                    span,
                })
            }
            "string" => {
                self.require_extension("variables", span)?;
                let (options, _, _) = self.parse_test_options(
                    "string",
                    Caps {
                        relational: true,
                        ..Caps::default()
                    },
                )?;
                let sources = self.take_string_list("string")?;
                let keys = self.take_string_list("string")?;
                Ok(Test::StringMatch {
                    options,
                    sources: values(sources),
                    keys: values(keys),
                    span,
                })
            }
            "currentdate" => {
                self.require_extension("date", span)?;
                let (options, zone, _) = self.parse_test_options(
                    "currentdate",
                    Caps {
                        relational: true,
                        zone: true,
                        ..Caps::default()
                    },
                )?;
                let part = self.take_string("currentdate")?;
                let Some(part) = DatePart::parse(&part.value) else {
                    return Err(self.error(part.span, ErrorKind::InvalidDatePart(part.value)));
                };
                let keys = self.take_string_list("currentdate")?;
                Ok(Test::CurrentDate {
                    options,
                    zone: zone.unwrap_or_default(),
                    part,
                    keys: values(keys),
                    span,
                })
            }
            "date" => {
                self.require_extension("date", span)?;
                let (options, zone, _) = self.parse_test_options(
                    "date",
                    Caps {
                        index: true,
                        index_extension: true,
                        relational: true,
                        zone: true,
                        ..Caps::default()
                    },
                )?;
                let header = self.take_string("date")?;
                let part = self.take_string("date")?;
                let Some(part) = DatePart::parse(&part.value) else {
                    return Err(self.error(part.span, ErrorKind::InvalidDatePart(part.value)));
                };
                let keys = self.take_string_list("date")?;
                Ok(Test::Date {
                    options,
                    zone: zone.unwrap_or_default(),
                    header: header.value,
                    part,
                    keys: values(keys),
                    span,
                })
            }
            _ => Err(self.error(span, ErrorKind::UnknownTest(name))),
        }
    }

    fn parse_size(&mut self, span: Span) -> Result<Test, Error> {
        let mut over = None;
        while let Some((tag, tag_span)) = self.take_tag()? {
            let value = match tag.as_str() {
                "over" => true,
                "under" => false,
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "size",
                            tag,
                        },
                    ));
                }
            };
            if over.is_some() {
                return Err(self.error(
                    tag_span,
                    ErrorKind::DuplicateTag {
                        command: "size",
                        tag: if value { ":over" } else { ":under" },
                    },
                ));
            }
            over = Some(value);
        }
        let Some(over) = over else {
            return Err(self.error(
                span,
                ErrorKind::MissingTag {
                    command: "size",
                    tag: "\":over\" or \":under\"",
                },
            ));
        };
        let limit = self.take_number("size")?;
        Ok(Test::Size {
            over,
            limit: limit.value,
            span,
        })
    }

    fn parse_test_options(
        &mut self,
        command: &'static str,
        caps: Caps,
    ) -> Result<(MatchOptions, Option<ZoneSpec>, Option<BodyTransform>), Error> {
        let mut options = MatchOptions::default();
        let mut zone = None;
        let mut transform = None;
        let mut match_seen: Option<&'static str> = None;
        let mut comparator_seen = false;
        let mut address_part_seen = false;
        let mut index_seen = false;
        let mut zone_seen = false;
        let mut transform_seen = false;

        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "is" | "contains" | "matches" | "regex" => {
                    let match_type = match tag.as_str() {
                        "is" => MatchType::Is,
                        "contains" => MatchType::Contains,
                        "matches" => MatchType::Matches,
                        _ => {
                            self.require_extension("regex", tag_span)?;
                            MatchType::Regex
                        }
                    };
                    if let Some(previous) = match_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::ConflictingTags {
                                command,
                                first: previous,
                                second: match_type.as_str(),
                            },
                        ));
                    }
                    match_seen = Some(match_type.as_str());
                    options.match_type = match_type;
                }
                "count" | "value" => {
                    if !caps.relational {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    self.require_extension("relational", tag_span)?;
                    let kind = if tag == "count" {
                        RelationKind::Count
                    } else {
                        RelationKind::Value
                    };
                    if let Some(previous) = match_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::ConflictingTags {
                                command,
                                first: previous,
                                second: kind.as_str(),
                            },
                        ));
                    }
                    let operator = self.take_string(command)?;
                    let Some(op) = RelationOp::parse(&operator.value) else {
                        return Err(
                            self.error(operator.span, ErrorKind::InvalidRelation(operator.value))
                        );
                    };
                    match_seen = Some(kind.as_str());
                    options.relation = Some(Relation { kind, op });
                }
                "comparator" => {
                    if comparator_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command,
                                tag: ":comparator",
                            },
                        ));
                    }
                    comparator_seen = true;
                    let name = self.take_string(command)?;
                    let Some(comparator) = Comparator::parse(&name.value) else {
                        return Err(self.error(name.span, ErrorKind::InvalidComparator(name.value)));
                    };
                    options.comparator = comparator;
                }
                "all" | "localpart" | "domain" => {
                    if !caps.address_part {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    let part = match tag.as_str() {
                        "localpart" => AddressPart::LocalPart,
                        "domain" => AddressPart::Domain,
                        _ => AddressPart::All,
                    };
                    if address_part_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::ConflictingTags {
                                command,
                                first: options.address_part.as_str(),
                                second: part.as_str(),
                            },
                        ));
                    }
                    address_part_seen = true;
                    options.address_part = part;
                }
                "index" => {
                    if !caps.index {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    if caps.index_extension {
                        self.require_extension("index", tag_span)?;
                    }
                    if index_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command,
                                tag: ":index",
                            },
                        ));
                    }
                    index_seen = true;
                    let number = self.take_number(command)?;
                    let index = u32::try_from(number.value).ok().filter(|value| *value > 0);
                    let Some(index) = index else {
                        return Err(self.error(number.span, ErrorKind::InvalidIndex));
                    };
                    options.index = Some(index);
                }
                "last" => {
                    if !caps.index {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    if options.last {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command,
                                tag: ":last",
                            },
                        ));
                    }
                    if options.index.is_none() {
                        return Err(self.error(tag_span, ErrorKind::LastWithoutIndex));
                    }
                    options.last = true;
                }
                "zone" => {
                    if !caps.zone {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    if zone_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command,
                                tag: ":zone",
                            },
                        ));
                    }
                    zone_seen = true;
                    let value = self.take_string(command)?;
                    let Some(parsed) = parse_zone(&value.value) else {
                        return Err(self.error(value.span, ErrorKind::InvalidTimeZone(value.value)));
                    };
                    zone = Some(parsed);
                }
                "originalzone" => {
                    if !caps.zone {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    if zone_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::ConflictingTags {
                                command,
                                first: ":zone",
                                second: ":originalzone",
                            },
                        ));
                    }
                    zone_seen = true;
                    zone = Some(ZoneSpec::Original);
                }
                "raw" | "text" | "content" => {
                    if !caps.body {
                        return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                    }
                    if transform_seen {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::ConflictingTags {
                                command,
                                first: ":raw",
                                second: ":content",
                            },
                        ));
                    }
                    transform_seen = true;
                    transform = Some(if tag == "raw" {
                        BodyTransform::Raw
                    } else if tag == "text" {
                        BodyTransform::Text
                    } else {
                        BodyTransform::Content(values(self.take_string_list(command)?))
                    });
                }
                _ => {
                    return Err(self.error(tag_span, ErrorKind::UnknownTag { command, tag }));
                }
            }
        }
        Ok((options, zone, transform))
    }

    fn parse_break(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("foreverypart", span)?;
        let mut name = None;
        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "name" => {
                    if name.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "break",
                                tag: ":name",
                            },
                        ));
                    }
                    name = Some(self.take_string("break")?.value);
                }
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "break",
                            tag,
                        },
                    ));
                }
            }
        }
        self.expect_semicolon("break")?;
        Ok(Command::Break { name, span })
    }

    fn parse_file_into(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("fileinto", span)?;
        let mut copy = false;
        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "copy" => {
                    if copy {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "fileinto",
                                tag: ":copy",
                            },
                        ));
                    }
                    self.require_extension("copy", tag_span)?;
                    copy = true;
                }
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "fileinto",
                            tag,
                        },
                    ));
                }
            }
        }
        let mailbox = self.take_string("fileinto")?;
        self.expect_semicolon("fileinto")?;
        Ok(Command::FileInto {
            copy,
            mailbox: mailbox.value,
            span,
        })
    }

    fn parse_redirect(&mut self, span: Span) -> Result<Command, Error> {
        let mut copy = false;
        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "copy" => {
                    if copy {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "redirect",
                                tag: ":copy",
                            },
                        ));
                    }
                    self.require_extension("copy", tag_span)?;
                    copy = true;
                }
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "redirect",
                            tag,
                        },
                    ));
                }
            }
        }
        let address = self.take_string("redirect")?;
        self.expect_semicolon("redirect")?;
        Ok(Command::Redirect {
            copy,
            address: address.value,
            span,
        })
    }

    fn parse_reject(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("reject", span)?;
        self.reject_tags("reject")?;
        let reason = self.take_string("reject")?;
        self.expect_semicolon("reject")?;
        Ok(Command::Reject {
            reason: reason.value,
            span,
        })
    }

    fn parse_vacation(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("vacation", span)?;
        let mut vacation = Vacation {
            days: None,
            subject: None,
            from: None,
            addresses: None,
            mime: false,
            handle: None,
            reason: String::new(),
            span,
        };
        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "days" => {
                    if vacation.days.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "vacation",
                                tag: ":days",
                            },
                        ));
                    }
                    vacation.days = Some(self.take_number("vacation")?.value);
                }
                "subject" => {
                    if vacation.subject.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "vacation",
                                tag: ":subject",
                            },
                        ));
                    }
                    vacation.subject = Some(self.take_string("vacation")?.value);
                }
                "from" => {
                    if vacation.from.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "vacation",
                                tag: ":from",
                            },
                        ));
                    }
                    vacation.from = Some(self.take_string("vacation")?.value);
                }
                "addresses" => {
                    if vacation.addresses.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "vacation",
                                tag: ":addresses",
                            },
                        ));
                    }
                    vacation.addresses = Some(values(self.take_string_list("vacation")?));
                }
                "mime" => {
                    if vacation.mime {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "vacation",
                                tag: ":mime",
                            },
                        ));
                    }
                    vacation.mime = true;
                }
                "handle" => {
                    if vacation.handle.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "vacation",
                                tag: ":handle",
                            },
                        ));
                    }
                    vacation.handle = Some(self.take_string("vacation")?.value);
                }
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "vacation",
                            tag,
                        },
                    ));
                }
            }
        }
        vacation.reason = self.take_string("vacation")?.value;
        self.expect_semicolon("vacation")?;
        Ok(Command::Vacation(vacation))
    }

    fn parse_set(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("variables", span)?;
        let mut modifiers: Vec<SetModifier> = Vec::new();
        while let Some((tag, tag_span)) = self.take_tag()? {
            let modifier = match tag.as_str() {
                "lower" => SetModifier::Lower,
                "upper" => SetModifier::Upper,
                "lowerfirst" => SetModifier::LowerFirst,
                "upperfirst" => SetModifier::UpperFirst,
                "quotewildcard" => SetModifier::QuoteWildcard,
                "length" => SetModifier::Length,
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "set",
                            tag,
                        },
                    ));
                }
            };
            if modifiers.contains(&modifier) {
                return Err(self.error(
                    tag_span,
                    ErrorKind::DuplicateTag {
                        command: "set",
                        tag: modifier.as_str(),
                    },
                ));
            }
            if let Some(previous) = modifiers
                .iter()
                .find(|existing| set_modifiers_conflict(**existing, modifier))
            {
                return Err(self.error(
                    tag_span,
                    ErrorKind::ConflictingTags {
                        command: "set",
                        first: previous.as_str(),
                        second: modifier.as_str(),
                    },
                ));
            }
            modifiers.push(modifier);
        }
        let name = self.take_string("set")?;
        if !is_variable_name(&name.value) {
            return Err(self.error(name.span, ErrorKind::InvalidVariableName(name.value)));
        }
        let value = self.take_string("set")?;
        self.expect_semicolon("set")?;
        Ok(Command::Set {
            modifiers,
            name: name.value,
            value: value.value,
            span,
        })
    }

    fn parse_add_header(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("editheader", span)?;
        let mut last = false;
        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "last" => {
                    if last {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "addheader",
                                tag: ":last",
                            },
                        ));
                    }
                    last = true;
                }
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "addheader",
                            tag,
                        },
                    ));
                }
            }
        }
        let field = self.take_string("addheader")?;
        if !is_field_name(&field.value) {
            return Err(self.error(field.span, ErrorKind::InvalidHeaderName(field.value)));
        }
        let value = self.take_string("addheader")?;
        self.expect_semicolon("addheader")?;
        Ok(Command::AddHeader {
            last,
            field: field.value,
            value: value.value,
            span,
        })
    }

    fn parse_delete_header(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("editheader", span)?;
        let (options, _, _) = self.parse_test_options(
            "deleteheader",
            Caps {
                index: true,
                relational: true,
                ..Caps::default()
            },
        )?;
        let field = self.take_string("deleteheader")?;
        if !is_field_name(&field.value) {
            return Err(self.error(field.span, ErrorKind::InvalidHeaderName(field.value)));
        }
        let value_patterns = if self.peek_string().is_some() || self.at_open_bracket() {
            Some(values(self.take_string_list("deleteheader")?))
        } else {
            None
        };
        self.expect_semicolon("deleteheader")?;
        Ok(Command::DeleteHeader(DeleteHeader {
            index: options.index,
            last: options.last,
            options,
            field: field.value,
            value_patterns,
            span,
        }))
    }

    fn parse_include(&mut self, span: Span) -> Result<Command, Error> {
        self.require_extension("include", span)?;
        let mut location = None;
        let mut once = false;
        let mut optional = false;
        while let Some((tag, tag_span)) = self.take_tag()? {
            match tag.as_str() {
                "personal" | "global" => {
                    let selected = if tag == "global" {
                        IncludeLocation::Global
                    } else {
                        IncludeLocation::Personal
                    };
                    if location.is_some() {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "include",
                                tag: if selected == IncludeLocation::Global {
                                    ":global"
                                } else {
                                    ":personal"
                                },
                            },
                        ));
                    }
                    location = Some(selected);
                }
                "once" => {
                    if once {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "include",
                                tag: ":once",
                            },
                        ));
                    }
                    once = true;
                }
                "optional" => {
                    if optional {
                        return Err(self.error(
                            tag_span,
                            ErrorKind::DuplicateTag {
                                command: "include",
                                tag: ":optional",
                            },
                        ));
                    }
                    optional = true;
                }
                _ => {
                    return Err(self.error(
                        tag_span,
                        ErrorKind::UnknownTag {
                            command: "include",
                            tag,
                        },
                    ));
                }
            }
        }
        let script = self.take_string("include")?;
        if script.value.contains("${") {
            return Err(self.error(
                script.span,
                ErrorKind::NonConstantString { context: "include" },
            ));
        }
        self.expect_semicolon("include")?;
        Ok(Command::Include(Include {
            location: location.unwrap_or_default(),
            once,
            optional,
            script: script.value,
            span,
        }))
    }
}

fn values(items: Vec<Spanned<String>>) -> Vec<String> {
    items.into_iter().map(|item| item.value).collect()
}

fn set_modifiers_conflict(left: SetModifier, right: SetModifier) -> bool {
    matches!(
        (left, right),
        (
            SetModifier::Lower | SetModifier::Upper,
            SetModifier::Lower | SetModifier::Upper
        ) | (
            SetModifier::LowerFirst | SetModifier::UpperFirst,
            SetModifier::LowerFirst | SetModifier::UpperFirst
        ) | (SetModifier::QuoteWildcard, SetModifier::QuoteWildcard)
            | (SetModifier::Length, SetModifier::Length)
    )
}
