//! Out-of-office, inbox rules and the Sieve script.

use super::*;

/// Marks a script written from these settings (and carries them back).
pub(super) const SETTINGS_MARKER: &str = "# rmail-settings: ";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(crate) struct Vacation {
    #[serde(default)]
    pub(crate) enabled: bool,
    #[serde(default)]
    pub(super) subject: String,
    #[serde(default)]
    pub(crate) message: String,
    #[serde(default = "default_days")]
    pub(super) days: u64,
    /// Reply only from `start` until before `end` (Unix seconds, UTC); set
    /// by ActiveSync (OofState 2), kept by webmail saves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) start: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) end: Option<u64>,
    /// Senders outside `domain` get this reply instead of `message` (none
    /// when it is empty); set by ActiveSync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) external: Option<ExternalReply>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(crate) struct ExternalReply {
    pub(crate) domain: String,
    #[serde(default)]
    pub(crate) message: String,
}

pub(super) fn default_days() -> u64 {
    7
}

// Not derived: a fresh setting replies every 7 days, as deserialising gives.
impl Default for Vacation {
    fn default() -> Self {
        Self {
            enabled: false,
            subject: String::new(),
            message: String::new(),
            days: default_days(),
            start: None,
            end: None,
            external: None,
        }
    }
}

/// RFC 5260 `iso8601` text of Unix seconds in UTC, as `currentdate :zone "+0000"` gives it.
fn iso8601_utc(secs: u64) -> String {
    let (y, m, d) = crate::util::civil_from_days((secs / 86_400) as i64);
    let s = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(super) struct RuleCondition {
    /// `from`, `to`, `subject` or `body`.
    pub(super) field: String,
    pub(super) contains: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(super) struct InboxRule {
    /// The single condition of rules saved before conditions existed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) field: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(super) contains: String,
    /// Conditions; all must match, or any when `match_any`.
    #[serde(default)]
    pub(super) conditions: Vec<RuleCondition>,
    #[serde(default)]
    pub(super) match_any: bool,
    /// `move`, `copy`, `delete`, `forward` or `keep` (stay in the inbox and
    /// skip later rules).
    pub(super) action: String,
    #[serde(default)]
    pub(super) target: String,
    /// A rule turned off stays saved but is left out of the script.
    #[serde(default = "enabled_default", skip_serializing_if = "is_true")]
    pub(super) enabled: bool,
}

pub(super) fn enabled_default() -> bool {
    true
}

pub(super) fn is_true(value: &bool) -> bool {
    *value
}

impl InboxRule {
    pub(super) fn all_conditions(&self) -> Vec<RuleCondition> {
        if self.conditions.is_empty() {
            vec![RuleCondition {
                field: self.field.clone(),
                contains: self.contains.clone(),
            }]
        } else {
            self.conditions.clone()
        }
    }
}

pub(super) const MAX_RULE_CONDITIONS: usize = 10;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub(crate) struct MailSettings {
    #[serde(default)]
    pub(crate) vacation: Vacation,
    #[serde(default)]
    pub(super) rules: Vec<InboxRule>,
    /// File mail the spam filter tagged (`X-Spam: Yes`) into Junk (on unless
    /// the user turned it off; delivery does it for mailboxes with no script).
    #[serde(default = "spam_to_junk_default")]
    pub(super) spam_to_junk: bool,
}

pub(super) fn spam_to_junk_default() -> bool {
    true
}

pub(super) fn sieve_string(value: &str) -> String {
    let escaped: String = value
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// The Sieve script for `settings`, or the reason it cannot be built.
pub(crate) fn settings_script(settings: &MailSettings) -> Result<String, &'static str> {
    if settings.rules.len() > 50 {
        return Err("at most 50 rules");
    }
    let mut body = String::new();
    let mut fileinto = false;
    let mut copy = false;
    let mut body_test = false;
    let mut window = false;
    // First, so later rules and automatic replies never see spam.
    if settings.spam_to_junk {
        fileinto = true;
        body.push_str(
            "if anyof (header :is \"x-spam\" \"yes\", header :is \"x-spam-flag\" \"yes\") \
{ fileinto \"Junk\"; stop; }\n",
        );
    }
    for rule in &settings.rules {
        let conditions = rule.all_conditions();
        if conditions.is_empty() || conditions.len() > MAX_RULE_CONDITIONS {
            return Err("a rule needs 1 to 10 conditions");
        }
        // Needles per field, in first-seen order. "Any" conditions on one
        // field share a single test with a string list, so delivery searches
        // the field once per rule; "all" conditions each need their own test.
        let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
        for condition in &conditions {
            let needle = condition.contains.trim();
            if needle.is_empty() || needle.len() > 200 {
                return Err("every condition needs a text to look for");
            }
            let field = condition.field.as_str();
            if !["from", "to", "subject", "body"].contains(&field) {
                return Err("unknown rule condition");
            }
            match groups
                .iter_mut()
                .find(|(f, _)| rule.match_any && *f == field)
            {
                Some((_, needles)) => needles.push(sieve_string(needle)),
                None => groups.push((field, vec![sieve_string(needle)])),
            }
        }
        let mut tests = Vec::new();
        for (field, needles) in groups {
            let keys = if needles.len() == 1 {
                needles.concat()
            } else {
                format!("[{}]", needles.join(", "))
            };
            tests.push(match field {
                "from" => format!("address :contains \"from\" {keys}"),
                "to" => format!("address :contains [\"to\", \"cc\"] {keys}"),
                "subject" => format!("header :contains \"subject\" {keys}"),
                _ => {
                    body_test = true;
                    format!("body :text :contains {keys}")
                }
            });
        }
        let test = if tests.len() == 1 {
            tests.remove(0)
        } else {
            format!(
                "{} ({})",
                if rule.match_any { "anyof" } else { "allof" },
                tests.join(", ")
            )
        };
        let target = rule.target.trim();
        let folder_ok = !target.is_empty()
            && target.len() <= 128
            && !target.contains(['/', '\\'])
            && !target.chars().any(char::is_control);
        let action = match rule.action.as_str() {
            "move" if folder_ok => {
                fileinto = true;
                format!("fileinto {}; stop;", sieve_string(target))
            }
            // A copy keeps the original in the inbox and lets later rules run.
            "copy" if folder_ok => {
                fileinto = true;
                copy = true;
                format!("fileinto :copy {};", sieve_string(target))
            }
            "delete" => "discard; stop;".to_owned(),
            "keep" => "keep; stop;".to_owned(),
            "forward" if valid_address(target) => format!("redirect {};", sieve_string(target)),
            _ => return Err("check the rule actions and targets"),
        };
        // Checked like the others, so turning it back on cannot fail.
        if rule.enabled {
            body.push_str(&format!("if {test} {{ {action} }}\n"));
        }
    }
    let vacation = &settings.vacation;
    if vacation.enabled {
        let message = vacation.message.trim();
        // Empty is fine when only outside senders get a reply.
        let outside_only = vacation
            .external
            .as_ref()
            .is_some_and(|e| !e.message.trim().is_empty());
        if (message.is_empty() && !outside_only) || message.len() > 8000 {
            return Err("write an out-of-office message");
        }
        let subject = vacation.subject.trim();
        let subject = if subject.is_empty() {
            String::new()
        } else {
            format!(":subject {} ", sieve_string(subject))
        };
        let reply = |text: &str| {
            format!(
                "vacation :days {} {subject}{};",
                vacation.days.clamp(1, 30),
                sieve_string(text)
            )
        };
        let mut action = reply(message);
        if let Some(external) = &vacation.external {
            let domain = external.domain.trim();
            let outside = external.message.trim();
            if domain.is_empty() || domain.len() > 253 || outside.len() > 8000 {
                return Err("check the out-of-office message for outside senders");
            }
            // shortcut: "inside" is the From domain, which a sender can
            // forge; upgrade to envelope or DKIM-aligned checks if it matters.
            let inside = format!("address :domain :is \"from\" {}", sieve_string(domain));
            action = match (message.is_empty(), outside.is_empty()) {
                (false, true) => format!("if {inside} {{ {action} }}"),
                (false, false) => {
                    format!("if {inside} {{ {action} }} else {{ {} }}", reply(outside))
                }
                (true, _) => format!("if not {inside} {{ {} }}", reply(outside)),
            };
        }
        match (vacation.start, vacation.end) {
            (None, None) => {}
            (Some(start), Some(end)) if start < end => {
                window = true;
                action = format!(
                    "if allof (currentdate :zone \"+0000\" :value \"ge\" \"iso8601\" {}, \
currentdate :zone \"+0000\" :value \"lt\" \"iso8601\" {}) {{ {action} }}",
                    sieve_string(&iso8601_utc(start)),
                    sieve_string(&iso8601_utc(end))
                );
            }
            _ => return Err("the out-of-office end must be after its start"),
        }
        body.push_str(&action);
        body.push('\n');
    }
    // Always a script: with none, delivery files MX-marked spam in Junk.
    if body.is_empty() {
        body.push_str("keep;\n");
    }
    let mut extensions = Vec::new();
    if fileinto {
        extensions.push("\"fileinto\"");
    }
    if copy {
        extensions.push("\"copy\"");
    }
    if body_test {
        extensions.push("\"body\"");
    }
    if vacation.enabled {
        extensions.push("\"vacation\"");
    }
    if window {
        extensions.push("\"date\"");
        extensions.push("\"relational\"");
    }
    let json = serde_json::to_string(settings).map_err(|_| "settings cannot be stored")?;
    let mut script = format!("{SETTINGS_MARKER}{json}\n");
    if !extensions.is_empty() {
        script.push_str(&format!("require [{}];\n", extensions.join(", ")));
    }
    script.push_str(&body);
    if script.len() > crate::sieve_store::MAX_SCRIPT_BYTES {
        return Err("the rules are too long; shorten or remove some");
    }
    Ok(script)
}

/// Settings stored in a script we wrote; `None` for a hand-written script.
pub(super) fn settings_of(script: &str) -> Option<MailSettings> {
    let json = script.lines().next()?.strip_prefix(SETTINGS_MARKER)?;
    serde_json::from_str(json).ok()
}

/// The settings behind the stored script; `None` for a hand-written one.
pub(crate) fn stored_settings(script: Option<&str>) -> Option<MailSettings> {
    match script {
        // No script yet: spam goes to Junk (delivery applies this default).
        None => Some(MailSettings {
            spam_to_junk: true,
            ..MailSettings::default()
        }),
        Some(text) => settings_of(text),
    }
}

pub(super) async fn get_settings(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(sieve) = state.sieve.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "mail rules are not configured",
        );
    };
    blocking(move || {
        let script = sieve
            .read(&address)
            .map_err(|_| reply(StatusCode::SERVICE_UNAVAILABLE, "mail rules unavailable"))?;
        let (settings, custom) = match stored_settings(script.as_deref()) {
            Some(settings) => (settings, false),
            None => (MailSettings::default(), true),
        };
        Ok(Json(json!({
            "vacation": settings.vacation,
            "rules": settings.rules,
            "spam_to_junk": settings.spam_to_junk,
            "custom_script": custom,
            "script": script.unwrap_or_default(),
        }))
        .into_response())
    })
    .await
}

pub(super) async fn put_settings(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(settings): Json<MailSettings>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(sieve) = state.sieve.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "mail rules are not configured",
        );
    };
    let script = match settings_script(&settings) {
        Ok(script) => script,
        Err(problem) => return reply(StatusCode::BAD_REQUEST, problem),
    };
    blocking(move || {
        sieve.write(&address, &script).map_err(|_| {
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "mail rules could not be saved",
            )
        })?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct RawScript {
    pub(super) script: String,
}

/// A hand-written script: checked like ManageSieve, or the problem with it.
pub(super) fn check_raw_script(text: &str) -> Result<String, String> {
    // Without the settings marker the form treats it as hand-written.
    let text = match text.lines().next() {
        Some(first) if first.starts_with(SETTINGS_MARKER) => {
            text.split_once('\n').map_or("", |(_, rest)| rest)
        }
        _ => text,
    };
    if text.len() > crate::sieve_store::MAX_SCRIPT_BYTES {
        return Err("the script is larger than 64 KB".into());
    }
    let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
        .map_err(|_| "the script cannot be checked".to_owned())?
        .validate(text.as_bytes())
        .map_err(|error| format!("script error at {error}"))?;
    crate::sieve_exec::check_supported(&parsed)
        .map_err(|_| "the script uses a command delivery cannot run".to_owned())?;
    Ok(text.to_owned())
}

pub(super) async fn put_sieve(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(request): Json<RawScript>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(sieve) = state.sieve.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "mail rules are not configured",
        );
    };
    let script = if request.script.trim().is_empty() {
        None
    } else {
        match check_raw_script(&request.script) {
            Ok(text) => Some(text),
            Err(problem) => return reply(StatusCode::BAD_REQUEST, &problem),
        }
    };
    blocking(move || {
        let result = match script {
            Some(text) => sieve.write(&address, &text),
            None => sieve.remove(&address),
        };
        result.map_err(|_| {
            reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "mail rules could not be saved",
            )
        })?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}
