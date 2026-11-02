//! Bounded string preprocessing adapted from haraka-utils 2.2.1 (MIT).
//! See LICENSES/haraka-utils-MIT.txt for the upstream notice.
//!
//! Input starts at FROM:/TO:, after the verb. Output is data before address
//! parsing and parameter-map construction, not SMTP admission or authorization.
use crate::ecma_string::is_whitespace;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathCommand {
    Mail,
    Rcpt,
}

/// Explicit local resource policy, separate from grammar and wire limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparseLimits {
    pub max_input_bytes: usize,
    /// Accepted trailing tokens, including any later promoted to the address.
    pub max_tail_tokens: usize,
    /// Conservative linear scan/copy allowance: 16 * input bytes + 2.
    pub work_units: usize,
}

impl Default for PreparseLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 65_536,
            max_tail_tokens: 4_096,
            work_units: 8_000_000,
        }
    }
}

/// Metadata only: errors never retain the supplied address or parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreparseError {
    InvalidLimits,
    LimitExceeded,
    MissingPrefix,
    InvalidParameters,
    RequiresBrackets,
}

impl std::fmt::Display for PreparseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SMTP path preprocessing: {self:?}")
    }
}

impl std::error::Error for PreparseError {}

/// Unvalidated address and ordered raw parameters. No send-as or queue rights.
pub struct PathCommandParts {
    address: String,
    parameters: Vec<String>,
}

impl PathCommandParts {
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn parameters(&self) -> &[String] {
        &self.parameters
    }

    pub(crate) fn into_parameters(self) -> Vec<String> {
        self.parameters
    }
}

/// Preserve the copied helper's string results within explicit resource limits.
///
/// `strict` controls command preprocessing only; it does not select the separate
/// envelope parser's Strict/Postel profile or assert the live configuration.
pub fn parse_path_command(
    kind: PathCommand,
    input: &str,
    strict: bool,
    limits: PreparseLimits,
) -> Result<PathCommandParts, PreparseError> {
    if limits.max_input_bytes == 0
        || limits.max_input_bytes > 1_048_576
        || limits.max_tail_tokens == 0
        || limits.max_tail_tokens > 65_536
        || limits.work_units == 0
        || limits.work_units > 64_000_000
    {
        return Err(PreparseError::InvalidLimits);
    }
    // The hard byte ceiling makes this multiplication safe, including on
    // 32-bit targets. Charge before scanning or allocating any input data.
    if input.len() > limits.max_input_bytes || 16 * input.len() + 2 > limits.work_units {
        return Err(PreparseError::LimitExceeded);
    }
    let mut line = input.trim_end_matches(is_space);
    let prefix = match kind {
        PathCommand::Mail => "FROM:",
        PathCommand::Rcpt => "TO:",
    };
    if !line
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    {
        return Err(PreparseError::MissingPrefix);
    }
    line = &line[prefix.len()..];
    if !strict {
        line = line.trim_start_matches(is_space);
    }

    // Unlike the source's repeated end-anchored regex search, each removed
    // suffix and separator is visited only once. No recursive backtracking.
    let mut tail = Vec::new();
    while let Some((index, separator)) = line.char_indices().rfind(|&(_, c)| is_space(c)) {
        let token = &line[index + separator.len_utf8()..];
        if !is_parameter(token) {
            break;
        }
        if tail.len() >= limits.max_tail_tokens {
            return Err(PreparseError::LimitExceeded);
        }
        tail.push(token);
        line = line[..index].trim_end_matches(is_space);
    }
    tail.reverse();
    let mut parameters = tail.into_iter();
    let address = if line.is_empty() {
        parameters.next().unwrap_or("")
    } else {
        if line.chars().any(is_space) && !is_bracketed(line) {
            return Err(PreparseError::InvalidParameters);
        }
        line
    };
    let bracketed = is_bracketed(address);
    if strict && !bracketed {
        return Err(PreparseError::RequiresBrackets);
    }
    let address = match kind {
        PathCommand::Mail if address.is_empty() => "<>".to_owned(),
        PathCommand::Rcpt if address.contains('@') && !bracketed => format!("<{address}>"),
        _ => address.to_owned(),
    };
    Ok(PathCommandParts {
        address,
        parameters: parameters.map(str::to_owned).collect(),
    })
}

fn is_space(c: char) -> bool {
    is_whitespace(c as u32)
}

fn is_bracketed(value: &str) -> bool {
    value.starts_with('<')
        && value.ends_with('>')
        && !value.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
}

fn is_parameter(token: &str) -> bool {
    let (keyword, value) = match token.split_once('=') {
        Some((keyword, value)) => (keyword, Some(value)),
        None => (token, None),
    };
    keyword
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && keyword
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && value
            .is_none_or(|value| !value.is_empty() && !value.bytes().any(|b| b <= 0x20 || b == b'='))
}
