//! Bounded raw string operations for the Haraka/JavaScript comparison profile.
//!
//! These functions do not parse or validate addresses and grant no permission.
//! In particular, whitespace, ASCII controls and empty strings remain data.
//! Address admission, parser IDNA conversion and credential identity are separate.

const MAX_INPUT_BYTES: usize = 4_096;
const MAX_OUTPUT_BYTES: usize = 16_384;
const MAX_ENCODED_LABEL_SCALARS: usize = 1_024;

// The captured Node v24.22.1 profile uses Unicode 17.0. A compiler upgrade
// changing these data must get an explicit differential/profile review.
const _: () = assert!(
    char::UNICODE_VERSION.0 == 17 && char::UNICODE_VERSION.1 == 0 && char::UNICODE_VERSION.2 == 0
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalizationError {
    LimitExceeded,
    EncodingFailed,
}

/// JavaScript-style Unicode lowercase on valid UTF-8 within this pinned profile.
///
/// Whole-string conversion preserves contextual final sigma. Input is limited
/// to 4096 bytes and output to 16384 bytes; failure never returns a truncation.
pub fn javascript_lowercase(input: &str) -> Result<String, NormalizationError> {
    check_input(input)?;
    let output = input.to_lowercase();
    if output.len() > MAX_OUTPUT_BYTES {
        return Err(NormalizationError::LimitExceeded);
    }
    Ok(output)
}

/// Raw `punycode.toASCII` string mapping, without URL/UTS46 or DNS validation.
///
/// Preserves ASCII case and controls. Maps the three Unicode dot variants to
/// ASCII dots and encodes only labels containing non-ASCII scalars. Like Node's
/// builtin, an `@` preserves the first prefix and uses only the second part as
/// domain, discarding further parts. This is not a mailbox parser.
///
/// Input/output limits are 4096/16384 bytes. Each label requiring encoding is
/// limited to 1024 scalars to bound work and stay within Node's integer range.
pub fn punycode_to_ascii(input: &str) -> Result<String, NormalizationError> {
    check_input(input)?;
    let mut output = String::new();
    let domain = if let Some((prefix, rest)) = input.split_once('@') {
        append(&mut output, prefix)?;
        append(&mut output, "@")?;
        rest.split('@').next().unwrap_or_default()
    } else {
        input
    };
    for (index, label) in domain
        .split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
        .enumerate()
    {
        if index != 0 {
            append(&mut output, ".")?;
        }
        if label.is_ascii() {
            append(&mut output, label)?;
        } else {
            if label.chars().count() > MAX_ENCODED_LABEL_SCALARS {
                return Err(NormalizationError::LimitExceeded);
            }
            let encoded =
                idna::punycode::encode_str(label).ok_or(NormalizationError::EncodingFailed)?;
            append(&mut output, "xn--")?;
            append(&mut output, &encoded)?;
        }
    }
    Ok(output)
}

fn check_input(input: &str) -> Result<(), NormalizationError> {
    if input.len() > MAX_INPUT_BYTES {
        Err(NormalizationError::LimitExceeded)
    } else {
        Ok(())
    }
}

fn append(output: &mut String, value: &str) -> Result<(), NormalizationError> {
    if value.len() > MAX_OUTPUT_BYTES - output.len() {
        return Err(NormalizationError::LimitExceeded);
    }
    output.push_str(value);
    Ok(())
}
