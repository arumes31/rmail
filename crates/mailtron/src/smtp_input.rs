//! Bounded Node Buffer and Haraka command-expression projections.
//! Command expressions adapted from Haraka 3.3.5 (MIT), see
//! LICENSES/haraka-MIT.txt. These are data adapters, not SMTP admission,
//! dispatch, session transitions, DATA framing or authorization.
use crate::ecma_string;
use std::ops::Range;
use zeroize::Zeroizing;

/// Explicit server-selected profile; Latin1 is Node's `binary`, not CP1252.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferEncoding {
    Utf8,
    Latin1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputLimits {
    pub max_input_bytes: usize,
    /// Bounds initial decoded text and final current-line + method text bytes.
    /// Not a process-wide RSS or allocator-capacity guarantee.
    pub max_output_bytes: usize,
    /// Conservative linear preflight: 32 * raw input bytes + 32.
    pub work_units: usize,
}

impl Default for InputLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 65_536,
            max_output_bytes: 262_144,
            work_units: 8_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    InvalidLimits,
    LimitExceeded,
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SMTP input projection: {self:?}")
    }
}

impl std::error::Error for InputError {}

/// Decoded data, which may contain controls or credentials. No display traits.
pub struct DecodedInput {
    text: String,
}

impl DecodedInput {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn into_string(self) -> String {
        self.text
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Command,
    UnrecognizedLine,
    HeloNonAscii,
    TlsOnPlainSocket,
}

/// Projection of the source's preliminary checks and CMD regex only.
/// This does not assert that a method exists or that dispatch is permitted.
pub struct CommandInput {
    current_line: Zeroizing<String>,
    kind: InputKind,
    command: Option<Range<usize>>,
    remaining: Option<Range<usize>>,
    method: Option<Zeroizing<String>>,
}

impl CommandInput {
    pub fn current_line(&self) -> &str {
        &self.current_line
    }

    pub fn kind(&self) -> InputKind {
        self.kind
    }

    pub fn command(&self) -> Option<&str> {
        self.command.clone().map(|range| &self.current_line[range])
    }

    pub fn method(&self) -> Option<&str> {
        self.method.as_ref().map(|method| method.as_str())
    }

    pub fn remaining(&self) -> Option<&str> {
        self.remaining
            .clone()
            .map(|range| &self.current_line[range])
    }
}

/// Decode each supplied buffer independently, preserving BOM and controls.
/// Malformed UTF8 uses maximal invalid subsequences as in the pinned oracle.
pub fn decode_buffer(
    input: &[u8],
    encoding: BufferEncoding,
    limits: InputLimits,
) -> Result<DecodedInput, InputError> {
    validate(input.len(), limits)?;
    let output_len = match encoding {
        BufferEncoding::Utf8 => input
            .utf8_chunks()
            .map(|chunk| chunk.valid().len() + usize::from(!chunk.invalid().is_empty()) * 3)
            .sum(),
        BufferEncoding::Latin1 => input
            .iter()
            .map(|&byte| if byte < 128 { 1 } else { 2 })
            .sum(),
    };
    if output_len > limits.max_output_bytes {
        return Err(InputError::LimitExceeded);
    }
    let mut text = String::with_capacity(output_len);
    match encoding {
        BufferEncoding::Utf8 => {
            for chunk in input.utf8_chunks() {
                text.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    text.push('\u{fffd}');
                }
            }
        }
        BufferEncoding::Latin1 => {
            for &byte in input {
                text.push(char::from(byte));
            }
        }
    }
    Ok(DecodedInput { text })
}

/// Project the copied core's non-DATA preliminary checks and CMD expressions.
/// `helo_active` means the server's stored greeting verb is exactly HELO.
/// Connection and transaction profiles/transitions remain the caller's concern.
pub fn project_command(
    input: &[u8],
    encoding: BufferEncoding,
    helo_active: bool,
    limits: InputLimits,
) -> Result<CommandInput, InputError> {
    // A command can contain a SASL initial response. Owned projection fields
    // are erased on all return paths, including errors.
    let mut line = Zeroizing::new(decode_buffer(input, encoding, limits)?.text);
    if let Some(lf) = line.find('\n') {
        let start = if lf > 0 && line.as_bytes()[lf - 1] == b'\r' {
            lf - 1
        } else {
            lf
        };
        // ASCII newline offsets are UTF8 boundaries. Only the FIRST CR?LF.
        line.drain(start..lf + 1);
    }
    let mut result = CommandInput {
        current_line: line,
        kind: InputKind::Command,
        command: None,
        remaining: None,
        method: None,
    };
    let line = &result.current_line;
    if !line.is_ascii() {
        let mut units = line.encode_utf16();
        let fingerprint = match (units.next(), units.next(), units.next()) {
            (Some(first), Some(second), Some(third)) => {
                first as u8 == 0x16 && second as u8 == 0x03 && matches!(third as u8, 0x00 | 0x01)
            }
            _ => false,
        };
        if fingerprint {
            result.kind = InputKind::TlsOnPlainSocket;
            return Ok(result);
        }
        if helo_active {
            result.kind = InputKind::HeloNonAscii;
            return Ok(result);
        }
    }
    let command_end = line.find(' ').unwrap_or(line.len());
    let mut remaining_start = command_end;
    while line.as_bytes().get(remaining_start) == Some(&b' ') {
        remaining_start += 1;
    }
    // The first [^ ]* capture permits line terminators, the (.*) does not.
    if line[remaining_start..].contains(['\r', '\n', '\u{2028}', '\u{2029}']) {
        result.kind = InputKind::UnrecognizedLine;
        return Ok(result);
    }
    let command = &line[..command_end];
    let method_len = 4 + ecma_string::lowercase_utf8_len(command);
    if line.len() + method_len > limits.max_output_bytes {
        return Err(InputError::LimitExceeded);
    }
    let mut method = Zeroizing::new(String::with_capacity(method_len));
    method.push_str("cmd_");
    if command.is_ascii() {
        // Includes AUTH and accidentally pasted Base64 response lines. Write
        // directly into the capacity-bounded zeroizing destination, with no
        // ordinary lowercase temporary or credential-bearing reallocation.
        for byte in command.bytes() {
            method.push(char::from(byte.to_ascii_lowercase()));
        }
    } else {
        // Preserve contextual Unicode casing for other command names. Protect
        // this owned temporary too; do not claim control over std's internal
        // Unicode conversion allocations.
        let lowercase = Zeroizing::new(ecma_string::lowercase(command));
        method.push_str(&lowercase);
    }
    result.method = Some(method);
    result.command = Some(0..command_end);
    result.remaining = Some(remaining_start..line.len());
    Ok(result)
}

fn validate(input_len: usize, limits: InputLimits) -> Result<(), InputError> {
    if limits.max_input_bytes == 0
        || limits.max_input_bytes > 1_048_576
        || limits.max_output_bytes == 0
        || limits.max_output_bytes > 8_388_608
        || limits.work_units == 0
        || limits.work_units > 64_000_000
    {
        return Err(InputError::InvalidLimits);
    }
    // Short-circuit on the hard input ceiling before arithmetic, also on 32-bit.
    if input_len > limits.max_input_bytes || 32 * input_len + 32 > limits.work_units {
        return Err(InputError::LimitExceeded);
    }
    Ok(())
}
