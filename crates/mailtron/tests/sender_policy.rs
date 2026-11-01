//! Pure sender-policy decisions over already parsed, normalized addresses.
//! No SMTP parser, database query or mail acceptance is exercised here.
use mailtron::sender_policy::{
    AccountLookup, AliasLookup, PolicyDecision, PolicyInput, Rejection, evaluate,
};

fn input() -> PolicyInput<'static> {
    PolicyInput {
        enabled: true,
        authenticated_login: Some("login@example.invalid"),
        envelope_sender: Some("login@example.invalid"),
        header_sender: Some("login@example.invalid"),
        account: AccountLookup::Pending,
        aliases: AliasLookup::Pending,
    }
}

fn account(disabled: Option<bool>, strict_from_disabled: Option<bool>) -> AccountLookup {
    AccountLookup::Found {
        disabled,
        strict_from_disabled,
    }
}

#[test]
fn disabled_plugin_skips_before_missing_fields_or_failed_lookups() {
    let request = PolicyInput {
        enabled: false,
        authenticated_login: Some(""),
        envelope_sender: None,
        header_sender: None,
        account: AccountLookup::Unavailable,
        aliases: AliasLookup::Unavailable,
    };
    assert!(matches!(evaluate(request), PolicyDecision::Skip));
}

#[test]
fn unauthenticated_messages_skip_before_missing_fields_or_failed_lookups() {
    let mut request = input();
    request.authenticated_login = None;
    request.envelope_sender = None;
    request.header_sender = None;
    request.account = AccountLookup::Unavailable;
    assert!(matches!(evaluate(request), PolicyDecision::Skip));
}

#[test]
fn missing_envelope_precedes_missing_header_and_account_lookup() {
    let mut request = input();
    request.envelope_sender = None;
    request.header_sender = None;
    request.account = AccountLookup::Unavailable;
    assert!(matches!(
        evaluate(request),
        PolicyDecision::Rejected(Rejection::MissingEnvelope)
    ));
}

#[test]
fn missing_header_precedes_account_lookup_and_user_override() {
    let mut request = input();
    request.header_sender = None;
    request.account = account(Some(false), Some(true));
    assert!(matches!(
        evaluate(request),
        PolicyDecision::Rejected(Rejection::MissingHeader)
    ));
}

#[test]
fn identical_senders_require_a_fresh_account_instead_of_cached_auth_notes() {
    assert!(matches!(evaluate(input()), PolicyDecision::NeedAccount));
}

#[test]
fn unavailable_or_missing_account_cannot_produce_an_allow() {
    for account in [AccountLookup::Unavailable, AccountLookup::Missing] {
        let mut request = input();
        request.account = account;
        assert!(matches!(
            evaluate(request),
            PolicyDecision::TemporarilyUnavailable
        ));
    }
}

#[test]
fn disabled_account_is_rejected_even_with_matching_senders_or_user_override() {
    for same_senders in [true, false] {
        let mut request = input();
        if !same_senders {
            request.header_sender = Some("different@example.invalid");
        }
        request.account = account(Some(true), Some(true));
        assert!(matches!(
            evaluate(request),
            PolicyDecision::Rejected(Rejection::AccountDisabled)
        ));
    }
}

#[test]
fn unknown_account_status_fails_closed_even_with_user_override() {
    let mut request = input();
    request.account = account(None, Some(true));
    assert!(matches!(
        evaluate(request),
        PolicyDecision::TemporarilyUnavailable
    ));
}

#[test]
fn current_enabled_account_with_matching_senders_does_not_need_aliases() {
    for strict in [Some(false), None] {
        let mut request = input();
        request.account = account(Some(false), strict);
        request.aliases = AliasLookup::Unavailable;
        assert!(matches!(evaluate(request), PolicyDecision::Allowed));
    }
}

#[test]
fn explicit_user_override_allows_mismatched_senders_after_account_check() {
    let mut request = input();
    request.envelope_sender = Some("envelope@example.invalid");
    request.header_sender = Some("header@example.invalid");
    request.account = account(Some(false), Some(true));
    request.aliases = AliasLookup::Unavailable;
    assert!(matches!(evaluate(request), PolicyDecision::Allowed));
}

#[test]
fn absent_or_false_override_rejects_header_envelope_mismatch_without_alias_query() {
    for strict in [Some(false), None] {
        let mut request = input();
        request.header_sender = Some("header@example.invalid");
        request.account = account(Some(false), strict);
        assert!(matches!(
            evaluate(request),
            PolicyDecision::Rejected(Rejection::HeaderEnvelopeMismatch)
        ));
    }
}

fn alias_input() -> PolicyInput<'static> {
    let mut request = input();
    request.envelope_sender = Some("alias@example.invalid");
    request.header_sender = Some("alias@example.invalid");
    request.account = account(Some(false), Some(false));
    request
}

#[test]
fn matching_alternate_senders_require_direct_alias_lookup() {
    assert!(matches!(
        evaluate(alias_input()),
        PolicyDecision::NeedAliases
    ));
}

#[test]
fn alias_lookup_missing_or_unavailable_is_a_temporary_failure() {
    for aliases in [AliasLookup::Missing, AliasLookup::Unavailable] {
        let mut request = alias_input();
        request.aliases = aliases;
        assert!(matches!(
            evaluate(request),
            PolicyDecision::TemporarilyUnavailable
        ));
    }
}

#[test]
fn resolved_alias_decision_distinguishes_allowed_from_no_matching_address() {
    let mut allowed = alias_input();
    allowed.aliases = AliasLookup::Resolved {
        sender_allowed: true,
    };
    assert!(matches!(evaluate(allowed), PolicyDecision::Allowed));
    let mut denied = alias_input();
    denied.aliases = AliasLookup::Resolved {
        sender_allowed: false,
    };
    assert!(matches!(
        evaluate(denied),
        PolicyDecision::Rejected(Rejection::SenderNotAuthorized)
    ));
}

#[test]
fn evaluator_does_not_implicitly_lowercase_addresses() {
    let mut request = input();
    request.header_sender = Some("Login@example.invalid");
    request.account = account(Some(false), Some(false));
    assert!(matches!(
        evaluate(request),
        PolicyDecision::Rejected(Rejection::HeaderEnvelopeMismatch)
    ));
}

#[test]
fn empty_supplied_addresses_are_invalid_even_with_user_override() {
    for field in 0..3 {
        let mut request = input();
        request.account = account(Some(false), Some(true));
        match field {
            0 => request.authenticated_login = Some(""),
            1 => request.envelope_sender = Some(""),
            _ => request.header_sender = Some(""),
        }
        assert!(matches!(
            evaluate(request),
            PolicyDecision::TemporarilyUnavailable
        ));
    }
}

#[test]
fn overlong_or_control_containing_addresses_never_produce_an_allow() {
    let overlong = "a".repeat(321);
    for value in [
        overlong.as_str(),
        "a\r@example.invalid",
        "a\0@example.invalid",
    ] {
        for field in 0..3 {
            let mut request = PolicyInput {
                enabled: true,
                authenticated_login: Some("login@example.invalid"),
                envelope_sender: Some("login@example.invalid"),
                header_sender: Some("login@example.invalid"),
                account: account(Some(false), Some(true)),
                aliases: AliasLookup::Resolved {
                    sender_allowed: true,
                },
            };
            match field {
                0 => request.authenticated_login = Some(value),
                1 => request.envelope_sender = Some(value),
                _ => request.header_sender = Some(value),
            }
            assert!(matches!(
                evaluate(request),
                PolicyDecision::TemporarilyUnavailable
            ));
        }
    }
}
