//! Sender-policy decisions over already parsed and normalized addresses.
//!
//! This module performs no parsing, normalization, I/O or identity verification.
//! Lookup values must come from the caller's current, identity-bound reads.
//! Neither `Allowed` nor `Skip` authorizes relay or durable queue acceptance.
//! The caller must preserve the exact grant identity separately from comparison
//! addresses and recheck policy under the eventual queue-commit lock contract.

#[derive(Clone, Copy)]
pub enum AccountLookup {
    Pending,
    Unavailable,
    Missing,
    Found {
        disabled: Option<bool>,
        strict_from_disabled: Option<bool>,
    },
}

#[derive(Clone, Copy)]
pub enum AliasLookup {
    Pending,
    Unavailable,
    /// The lookup did not return a collection. A successful empty collection
    /// must instead be `Resolved { sender_allowed: false }`.
    Missing,
    /// A direct relationship for this sender and authenticated identity.
    /// Routing recursion and raw redirect-string matching are not performed here.
    Resolved {
        sender_allowed: bool,
    },
}

/// Trusted caller inputs, not authentication or permission proofs.
/// Address fields contain complete parsed/normalized comparison addresses;
/// `None` denotes a missing required field, not an SMTP null reverse-path.
/// Null reverse-path and malformed/multiple-header handling belong to the
/// parser and transport contract, which is not implemented by this reducer.
pub struct PolicyInput<'a> {
    pub enabled: bool,
    pub authenticated_login: Option<&'a str>,
    pub envelope_sender: Option<&'a str>,
    pub header_sender: Option<&'a str>,
    pub account: AccountLookup,
    pub aliases: AliasLookup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    MissingEnvelope,
    MissingHeader,
    AccountDisabled,
    HeaderEnvelopeMismatch,
    SenderNotAuthorized,
}

/// Only a decision of this sender-check stage. No SMTP response mapping or
/// durable permission is implied. Missing/backend-error reads never allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Skip,
    NeedAccount,
    NeedAliases,
    Allowed,
    Rejected(Rejection),
    TemporarilyUnavailable,
}

pub fn evaluate(input: PolicyInput<'_>) -> PolicyDecision {
    use PolicyDecision::*;
    if !input.enabled || input.authenticated_login.is_none() {
        return Skip;
    }
    let Some(envelope) = input.envelope_sender else {
        return Rejected(Rejection::MissingEnvelope);
    };
    let Some(header) = input.header_sender else {
        return Rejected(Rejection::MissingHeader);
    };
    // Presence is guaranteed above. This is an internal comparison-size guard,
    // not an RFC mailbox parser and not a claim about SMTPUTF8 support.
    let login = input.authenticated_login.unwrap_or_default();
    if [login, envelope, header].iter().any(|value| {
        value.is_empty() || value.len() > 320 || value.bytes().any(|b| b.is_ascii_control())
    }) {
        return TemporarilyUnavailable;
    }
    let strict_disabled = match input.account {
        AccountLookup::Pending => return NeedAccount,
        AccountLookup::Unavailable | AccountLookup::Missing => return TemporarilyUnavailable,
        AccountLookup::Found {
            disabled: Some(true),
            ..
        } => return Rejected(Rejection::AccountDisabled),
        AccountLookup::Found { disabled: None, .. } => return TemporarilyUnavailable,
        AccountLookup::Found {
            disabled: Some(false),
            strict_from_disabled,
        } => strict_from_disabled == Some(true),
    };
    // Unlike the reference's cached fast path, both branches above require
    // current known-enabled account data. NULL disabled never means enabled.
    if (login == envelope && envelope == header) || strict_disabled {
        return Allowed;
    }
    if envelope != header {
        return Rejected(Rejection::HeaderEnvelopeMismatch);
    }
    match input.aliases {
        AliasLookup::Pending => NeedAliases,
        AliasLookup::Unavailable | AliasLookup::Missing => TemporarilyUnavailable,
        AliasLookup::Resolved {
            sender_allowed: true,
        } => Allowed,
        AliasLookup::Resolved {
            sender_allowed: false,
        } => Rejected(Rejection::SenderNotAuthorized),
    }
}
