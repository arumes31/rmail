//! Shared ECMAScript whitespace set for the copied string parsers.
//! Deliberately excludes U+0085 and includes U+FEFF.

// The copied Node v24.22.1 profile uses Unicode 17.0. Compiler upgrades that
// change these data require explicit differential/profile review.
const _: () = assert!(
    char::UNICODE_VERSION.0 == 17 && char::UNICODE_VERSION.1 == 0 && char::UNICODE_VERSION.2 == 0
);

pub(crate) fn lowercase(input: &str) -> String {
    input.to_lowercase()
}

/// Canonical ECMAScript array-index property names, excluding 2^32-1.
pub(crate) fn array_index(name: &str) -> Option<u32> {
    if name.is_empty() || (name.len() > 1 && name.starts_with('0')) {
        return None;
    }
    let mut value = 0u32;
    for byte in name.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    (value != u32::MAX).then_some(value)
}

/// Exact UTF8 length in this pinned epoch. Contextual final sigma changes
/// spelling, but both sigma forms occupy the same number of UTF8 bytes.
pub(crate) fn lowercase_utf8_len(input: &str) -> usize {
    input
        .chars()
        .flat_map(char::to_lowercase)
        .map(char::len_utf8)
        .sum()
}

pub(crate) fn is_whitespace(codepoint: u32) -> bool {
    matches!(
        codepoint,
        0x0009..=0x000d
            | 0x0020
            | 0x00a0
            | 0x1680
            | 0x2000..=0x200a
            | 0x2028
            | 0x2029
            | 0x202f
            | 0x205f
            | 0x3000
            | 0xfeff
    )
}
