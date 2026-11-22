//! DMARC policy vocabulary (RFC 7489) shared by aggregate-report parsing.
//! Inbound SPF/DMARC evaluation is done by rspamd.

use std::fmt;

/// Requested or effective message disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarcDisposition {
    None,
    Quarantine,
    Reject,
}

impl DmarcDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

impl fmt::Display for DmarcDisposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identifier alignment mode. RFC 7489 defaults both `adkim` and `aspf` to
/// relaxed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignmentMode {
    Relaxed,
    Strict,
}

impl AlignmentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "r",
            Self::Strict => "s",
        }
    }
}

impl fmt::Display for AlignmentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Options requested through the `fo` tag. All false means `fo=0` (the
/// default): a failure report only when every mechanism fails to align.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureOptions {
    /// `1`: report when any mechanism did not produce an aligned pass.
    pub all_failures: bool,
    /// `d`: report DKIM signature failures regardless of alignment.
    pub dkim_failure: bool,
    /// `s`: report SPF failures regardless of alignment.
    pub spf_failure: bool,
}
