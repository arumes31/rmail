//! Bounded RFC 5322 header-section parser: unfolded, CRLF-only, no body
//! content. Bounces (DSN) use it to quote the original headers.

use std::fmt;

pub const MAX_HEADERS: usize = 256;
pub const MAX_HEADER_NAME_BYTES: usize = 128;
pub const MAX_HEADER_VALUE_BYTES: usize = 4096;
pub const MAX_TOTAL_HEADER_BYTES: usize = 65_536;
pub const MAX_SCAN_BYTES: usize = 100 * 1024 * 1024;

/// Header values can be sensitive, so `Debug` redacts them.
#[derive(Clone, PartialEq, Eq)]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

impl fmt::Debug for HeaderPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderPair")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderLimits {
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_message_bytes: usize,
}

impl Default for HeaderLimits {
    fn default() -> Self {
        Self {
            max_headers: MAX_HEADERS,
            max_header_bytes: MAX_TOTAL_HEADER_BYTES,
            max_message_bytes: MAX_SCAN_BYTES,
        }
    }
}

impl HeaderLimits {
    pub fn validate(self) -> Result<(), HeaderError> {
        if self.max_headers == 0
            || self.max_headers > MAX_HEADERS
            || self.max_header_bytes == 0
            || self.max_header_bytes > MAX_TOTAL_HEADER_BYTES
            || self.max_message_bytes == 0
            || self.max_message_bytes > MAX_SCAN_BYTES
            || self.max_header_bytes > self.max_message_bytes
        {
            return Err(HeaderError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    InvalidLimits,
    MessageTooLarge,
    HeaderSectionTooLarge,
    MalformedHeaders,
    TooManyHeaders,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid header limits",
            Self::MessageTooLarge => "message exceeds the header scan limit",
            Self::HeaderSectionTooLarge => "header section exceeds the limit",
            Self::MalformedHeaders => "malformed header section",
            Self::TooManyHeaders => "too many headers",
        })
    }
}

impl std::error::Error for HeaderError {}

/// Parse and validate the RFC 5322 header section. Folding is unfolded with a
/// single space; the terminating empty line ends the section.
pub fn parse_headers(message: &[u8], limits: HeaderLimits) -> Result<Vec<HeaderPair>, HeaderError> {
    limits.validate()?;
    if message.len() > limits.max_message_bytes {
        return Err(HeaderError::MessageTooLarge);
    }
    let mut headers: Vec<HeaderPair> = Vec::new();
    let mut total = 0usize;
    let mut index = 0usize;
    let mut header_bytes = 0usize;
    loop {
        let Some(end) = find_crlf(message, index) else {
            // No separator: a message with no header block is malformed for a
            // snapshot; a header-only message must still end with CRLF.
            if index == message.len() {
                break;
            }
            return Err(HeaderError::MalformedHeaders);
        };
        let line = &message[index..end];
        index = end + 2;
        header_bytes = header_bytes.saturating_add(line.len() + 2);
        if header_bytes > limits.max_header_bytes {
            return Err(HeaderError::HeaderSectionTooLarge);
        }
        if line.is_empty() {
            break;
        }
        if message.get(end + 2).is_none() && !message.ends_with(b"\r\n\r\n") {
            return Err(HeaderError::MalformedHeaders);
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let Some(last) = headers.last_mut() else {
                return Err(HeaderError::MalformedHeaders);
            };
            let addition = std::str::from_utf8(line).map_err(|_| HeaderError::MalformedHeaders)?;
            // Same value contract as a first line: a bare CR/LF or NUL inside a
            // fold would otherwise reach DSN rendering as an injected line.
            if last.value.len() + addition.len() > MAX_HEADER_VALUE_BYTES
                || addition
                    .bytes()
                    .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
            {
                return Err(HeaderError::MalformedHeaders);
            }
            last.value.push(' ');
            last.value
                .push_str(addition.trim_start_matches([' ', '\t']));
            total = total.saturating_add(addition.len() + 1);
            if total > limits.max_header_bytes {
                return Err(HeaderError::HeaderSectionTooLarge);
            }
            continue;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return Err(HeaderError::MalformedHeaders);
        };
        let name = &line[..colon];
        if name.is_empty()
            || name.len() > MAX_HEADER_NAME_BYTES
            || !name
                .iter()
                .all(|byte| (33..=126).contains(byte) && *byte != b':')
        {
            return Err(HeaderError::MalformedHeaders);
        }
        let value = &line[colon + 1..];
        let value = trim_leading_space(value);
        if value.len() > MAX_HEADER_VALUE_BYTES
            || value.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        {
            return Err(HeaderError::MalformedHeaders);
        }
        if headers.len() >= limits.max_headers {
            return Err(HeaderError::TooManyHeaders);
        }
        total = total
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(4);
        headers.push(HeaderPair {
            name: std::str::from_utf8(name)
                .map_err(|_| HeaderError::MalformedHeaders)?
                .to_owned(),
            value: std::str::from_utf8(value)
                .map_err(|_| HeaderError::MalformedHeaders)?
                .to_owned(),
        });
    }
    Ok(headers)
}

fn find_crlf(message: &[u8], from: usize) -> Option<usize> {
    if from >= message.len() {
        return None;
    }
    message[from..]
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|offset| from + offset)
}

fn trim_leading_space(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> HeaderLimits {
        HeaderLimits::default()
    }

    fn message(headers: &str) -> Vec<u8> {
        format!("{headers}\r\n\r\nbody\r\n").into_bytes()
    }

    #[test]
    fn parses_and_unfolds_headers_without_body_content() {
        let raw =
            message("Subject: hello\r\nX-Test: one\r\n\t two\r\nMessage-ID: <id@example.test>");
        let headers = parse_headers(&raw, limits()).unwrap();
        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].name, "Subject");
        assert_eq!(headers[0].value, "hello");
        assert_eq!(headers[1].value, "one two");
        assert_eq!(headers[2].value, "<id@example.test>");
        assert!(!headers.iter().any(|header| header.value.contains("body")));
    }

    #[test]
    fn malformed_and_oversized_input_fails_closed() {
        for raw in [
            b"Subject: no terminator".as_slice(),
            b"Subject: bare\nLF\r\n\r\n".as_slice(),
            b": empty name\r\n\r\n".as_slice(),
            b"Bad Name: x\r\n\r\n".as_slice(),
            b" continuation first\r\n\r\n".as_slice(),
            b"Subject: x\r\nBadHeader\r\n\r\n".as_slice(),
            b"Subject: x\r\n\tfold\nInjected: y\r\n\r\n".as_slice(),
            b"Subject: x\r\n\tfold\0nul\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                parse_headers(raw, limits()),
                Err(HeaderError::MalformedHeaders),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        let many: String = (0..MAX_HEADERS + 1)
            .map(|index| format!("X-{index}: v\r\n"))
            .collect();
        assert_eq!(
            parse_headers(&message(&many), limits()),
            Err(HeaderError::TooManyHeaders)
        );
        let long_value = format!("Subject: {}\r\n", "x".repeat(MAX_HEADER_VALUE_BYTES + 1));
        assert_eq!(
            parse_headers(&message(&long_value), limits()),
            Err(HeaderError::MalformedHeaders)
        );
    }

    #[test]
    fn size_bounds_and_limits_are_enforced() {
        let raw = message("Subject: x");
        let policy = HeaderLimits {
            max_message_bytes: 8,
            max_header_bytes: 8,
            ..limits()
        };
        assert_eq!(
            parse_headers(&raw, policy),
            Err(HeaderError::MessageTooLarge)
        );
        let policy = HeaderLimits {
            max_header_bytes: 8,
            ..limits()
        };
        assert_eq!(
            parse_headers(&message("Subject: a-long-value"), policy),
            Err(HeaderError::HeaderSectionTooLarge)
        );
        for bad in [
            HeaderLimits {
                max_headers: 0,
                ..limits()
            },
            HeaderLimits {
                max_header_bytes: 0,
                ..limits()
            },
            HeaderLimits {
                max_message_bytes: 0,
                ..limits()
            },
        ] {
            assert_eq!(bad.validate(), Err(HeaderError::InvalidLimits));
        }
    }
}
