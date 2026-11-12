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
