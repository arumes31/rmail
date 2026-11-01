//! Shared ECMAScript whitespace set for the copied string parsers.
//! Deliberately excludes U+0085 and includes U+FEFF.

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
