//! Pure decisions from the captured Legacy limits hook. These functions consume
//! observations; none authenticates a caller or authorizes DATA/publication.

const MAX_COUNTER_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SubmissionLimitError {
    Resource,
    InvalidState,
    InvalidOrigin,
    MissingPolicy,
    InvalidPolicy,
    Busy,
    Timeout,
    Unavailable,
    CommitOutcomeUnknown,
}

impl std::fmt::Display for SubmissionLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Resource => "submission limits resource budget exceeded",
            Self::InvalidState => "invalid submission limits state",
            Self::InvalidOrigin => "invalid submission origin",
            Self::MissingPolicy => "submission limits policy is missing",
            Self::InvalidPolicy => "invalid submission limits policy",
            Self::Busy => "submission limits service is busy",
            Self::Timeout => "submission limits operation timed out",
            Self::Unavailable => "submission limits service is unavailable",
            Self::CommitOutcomeUnknown => "submission limits commit outcome is unknown",
        })
    }
}

impl std::error::Error for SubmissionLimitError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Gate {
    Pass,
    EarlyReject,
    SingleReject,
}

/// Source `parseInt(raw) || 0`, with an explicit target resource boundary.
/// Redis strings are decoded as UTF-8 with replacement, like their JS values;
/// an invalid byte terminates an ASCII digit prefix rather than erasing it.
pub(super) fn counter_number(raw: Option<&[u8]>) -> Result<f64, SubmissionLimitError> {
    let Some(raw) = raw else {
        return Ok(0.0);
    };
    if raw.len() > MAX_COUNTER_BYTES {
        return Err(SubmissionLimitError::Resource);
    }
    let decoded = String::from_utf8_lossy(raw);
    let trimmed = decoded.trim_start_matches(ecmascript_space);
    let mut digits = trimmed.as_bytes();
    let negative = match digits.first() {
        Some(b'-') => {
            digits = &digits[1..];
            true
        }
        Some(b'+') => {
            digits = &digits[1..];
            false
        }
        _ => false,
    };
    let number = if digits.starts_with(b"0x") || digits.starts_with(b"0X") {
        digits = &digits[2..];
        let end = digits
            .iter()
            .position(|byte| !byte.is_ascii_hexdigit())
            .unwrap_or(digits.len());
        hex_integer_number(&digits[..end])
    } else {
        let end = digits
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .unwrap_or(digits.len());
        if end == 0 {
            0.0
        } else {
            // The scanned prefix is ASCII decimal, including leading zeroes.
            // Parsing once rounds the complete integer; per-digit f64 multiply
            // and addition would lose the integer's correct rounding.
            std::str::from_utf8(&digits[..end])
                .map_err(|_| SubmissionLimitError::InvalidState)?
                .parse::<f64>()
                .map_err(|_| SubmissionLimitError::InvalidState)?
        }
    };
    if number == 0.0 {
        // JS's `|| 0` replaces negative zero as well as NaN/no digit prefix.
        Ok(0.0)
    } else if negative {
        Ok(-number)
    } else {
        Ok(number)
    }
}

fn ecmascript_space(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'..='\u{000d}'
            | '\u{0020}'
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

fn hex_digit(byte: u8) -> u64 {
    match byte {
        b'0'..=b'9' => u64::from(byte - b'0'),
        b'a'..=b'f' => u64::from(byte - b'a' + 10),
        b'A'..=b'F' => u64::from(byte - b'A' + 10),
        _ => unreachable!("hexadecimal prefix was validated"),
    }
}

fn hex_integer_number(digits: &[u8]) -> f64 {
    let Some(first) = digits.iter().position(|byte| *byte != b'0') else {
        return 0.0;
    };
    let digits = &digits[first..];
    let first_digit = hex_digit(digits[0]);
    let first_bits = (u64::BITS - first_digit.leading_zeros()) as usize;
    let bits = (digits.len() - 1) * 4 + first_bits;
    if bits > 1024 {
        return f64::INFINITY;
    }
    if bits <= 53 {
        let integer = digits
            .iter()
            .fold(0_u64, |integer, &byte| integer * 16 + hex_digit(byte));
        return integer as f64;
    }

    // Preserve the leading binary significand and all information needed for
    // one round-to-nearest, ties-to-even operation, without a bigint allocation.
    let mut significand = 0_u64;
    let mut seen = 0_usize;
    let mut guard = false;
    let mut sticky = false;
    for (index, &byte) in digits.iter().enumerate() {
        let width = if index == 0 { first_bits } else { 4 };
        let digit = hex_digit(byte);
        for shift in (0..width).rev() {
            let bit = (digit >> shift) & 1;
            if seen < 53 {
                significand = (significand << 1) | bit;
            } else if seen == 53 {
                guard = bit != 0;
            } else {
                sticky |= bit != 0;
            }
            seen += 1;
        }
    }
    if guard && (sticky || significand & 1 != 0) {
        significand += 1;
    }
    // bits<=1024 bounds the exponent at971. A rounding carry at the largest
    // exponent correctly overflows to infinity in this final multiplication.
    significand as f64 * 2.0_f64.powi((bits - 53) as i32)
}

/// HGETALL observations must have an object root and a string block value.
/// Redis `"false"` and `"0"` are nonempty strings and therefore block in JS.
pub(super) fn guard_blocks(raw: &serde_json::Value) -> Result<bool, SubmissionLimitError> {
    let object = raw.as_object().ok_or(SubmissionLimitError::InvalidState)?;
    match object.get("block") {
        None => Ok(false),
        Some(serde_json::Value::String(value)) => Ok(!value.is_empty()),
        Some(_) => Err(SubmissionLimitError::InvalidState),
    }
}

/// Box/domain numeric comparison, including their blocking zero limit.
/// `None` denotes an existing rule's NULL dayLimit (Source numeric zero), not
/// the absence of a rule. Rule selection/absence belongs to the DB service.
pub(super) fn numeric_gate(
    counter: Option<&[u8]>,
    day_limit: Option<i64>,
    recipients: usize,
) -> Result<Gate, SubmissionLimitError> {
    let total = counter_number(counter)? + recipients as f64;
    let limit = day_limit.unwrap_or(0) as f64;
    if total > limit {
        if recipients > 1 {
            Ok(Gate::EarlyReject)
        } else {
            Ok(Gate::SingleReject)
        }
    } else {
        Ok(Gate::Pass)
    }
}

#[cfg(test)]
#[path = "submission_limits_tests.rs"]
mod tests;
