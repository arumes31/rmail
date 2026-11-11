//! Bounded Haraka plugin-order plan.
//!
//! Turns the documented inbound chain and an operator override import into a
//! validated, de-duplicated execution order. This module does not run plugins,
//! open sockets or decide SMTP replies; it only produces the order a runtime
//! would iterate.
//!
//! `INBOUND_ORDER` mirrors the the legacy server 2.5.22 `haraka-smtp` plugin file order
//! recorded in `docs/plans/2026-11-08-legacy-docker-feature-inventory.md`.
//! Submission has a separate vendor order that is not part of the recorded
//! evidence; callers can pass their own built-in list to [`build`], so the
//! planner is not hard-wired to inbound.

use std::fmt;

use crate::haraka_import::{HarakaImport, HarakaLaneName, MAX_NAME_BYTES, MAX_PLUGIN_BYTES};

/// Documented inbound (`haraka-smtp`) plugin order, before custom plugins.
pub const INBOUND_ORDER: &[&str] = &[
    "auth/legacy",
    "status_http",
    "legacy",
    "limits",
    "stats",
    "guard",
    "hello_block",
    "block_bad_connections",
    "karma",
    "early_talker",
    "asn",
    "helo.checks",
    "p0f",
    "fcrdns",
    "geoip",
    "dns-list",
    "mail_from.is_resolvable",
    "mailauth/verify",
    "uribl",
    "headers",
    "known-senders",
    "bounce",
    "log",
    "redis",
    "relay",
    "tls",
    "rspamd",
    "outbound_parameters",
    "queue/decide",
    "srs",
    "rcpt_database",
    "mailauth/dkim_sign",
    "mailauth/arc",
    "attachment",
    "clamd",
    "strict_from",
    "privacy",
    "inspection",
    "queue/dmarc-report-save",
    "queue/quarantine",
    "queue/generic",
    "watch",
    "limit",
];

/// Vendor submission (`haraka-submission`) plugin order, before operator
/// plugins, extracted from `opt/haraka-submission/config/plugins` in the
/// the legacy server 2.5.22 rootfs (`legacy-io-rootfs.tar`).
///
/// The image listens on 587, 465 and `/run/submission.sock` with one chain
/// (`smtp.ini`), so there is no per-port plugin difference. `#rspamd` is
/// commented out in that file and is therefore absent here; `copy_to_sent`
/// follows the file's "custom plugins" marker but is active in the vendor
/// configuration.
pub const SUBMISSION_ORDER: &[&str] = &[
    "status_http",
    "legacy",
    "known-senders",
    "stats",
    "guard",
    "hello_block",
    "block_bad_connections",
    "limits",
    "geoip",
    "log",
    "relay",
    "tls",
    "redis",
    "auth/legacy",
    "outbound_parameters",
    "rcpt_database",
    "srs",
    "attachment",
    "clamd",
    "strict_from",
    "privacy",
    "inspection",
    "mailauth/dkim_sign",
    "mailauth/arc",
    "queue/generic",
    "watch",
    "limit",
    "copy_to_sent",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderLimits {
    pub max_plugins: usize,
}

impl Default for OrderLimits {
    fn default() -> Self {
        Self { max_plugins: 128 }
    }
}

impl OrderLimits {
    pub fn validate(self) -> Result<(), OrderError> {
        if !(1..=1024).contains(&self.max_plugins) {
            return Err(OrderError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedPlugin {
    pub name: String,
    /// True for a plugin appended from the operator's `plugins` file.
    pub custom: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginPlan {
    pub lane: HarakaLaneName,
    pub plugins: Vec<PlannedPlugin>,
    /// Custom names already present in the built-in order; they were not
    /// appended twice.
    pub duplicates: Vec<String>,
}

impl PluginPlan {
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.plugins.iter().any(|plugin| plugin.name == name)
    }

    pub fn position(&self, name: &str) -> Option<usize> {
        self.plugins.iter().position(|plugin| plugin.name == name)
    }

    pub fn custom_count(&self) -> usize {
        self.plugins.iter().filter(|plugin| plugin.custom).count()
    }

    /// Deterministic `NNNN name` lines, bounded by the plan's own length.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(self.plugins.len() * 32);
        out.push_str("lane=");
        out.push_str(self.lane.as_str());
        out.push('\n');
        for (index, plugin) in self.plugins.iter().enumerate() {
            out.push_str(&format!("{:04} {}\n", index + 1, plugin.name));
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderError {
    InvalidLimits,
    InvalidPlugin,
    DuplicateBuiltIn,
    EmptyOrder,
    TooManyPlugins,
}

impl fmt::Display for OrderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid plugin order limits",
            Self::InvalidPlugin => "invalid plugin name",
            Self::DuplicateBuiltIn => "duplicate built-in plugin name",
            Self::EmptyOrder => "plugin order is empty",
            Self::TooManyPlugins => "plugin order exceeds its bound",
        })
    }
}

impl std::error::Error for OrderError {}

/// Build the order for one lane from a caller-supplied built-in list and the
/// lane's imported custom plugins. Custom plugins keep their file order after
/// the built-ins; a custom name already in the built-in list is reported in
/// `duplicates` instead of being appended twice.
pub fn build(
    built_in: &[&str],
    import: &HarakaImport,
    lane: HarakaLaneName,
    limits: OrderLimits,
) -> Result<PluginPlan, OrderError> {
    limits.validate()?;
    if built_in.is_empty() {
        return Err(OrderError::EmptyOrder);
    }
    if built_in.len() > limits.max_plugins {
        return Err(OrderError::TooManyPlugins);
    }
    let mut plugins: Vec<PlannedPlugin> = Vec::with_capacity(built_in.len());
    for name in built_in {
        if !valid_plugin(name) {
            return Err(OrderError::InvalidPlugin);
        }
        if plugins.iter().any(|plugin| plugin.name == *name) {
            return Err(OrderError::DuplicateBuiltIn);
        }
        plugins.push(PlannedPlugin {
            name: (*name).to_owned(),
            custom: false,
        });
    }
    let mut duplicates = Vec::new();
    for name in &import.lane(lane).plugins {
        if !valid_plugin(name) {
            return Err(OrderError::InvalidPlugin);
        }
        if plugins.iter().any(|plugin| plugin.name == *name) {
            duplicates.push(name.clone());
            continue;
        }
        if plugins.len() >= limits.max_plugins {
            return Err(OrderError::TooManyPlugins);
        }
        plugins.push(PlannedPlugin {
            name: name.clone(),
            custom: true,
        });
    }
    Ok(PluginPlan {
        lane,
        plugins,
        duplicates,
    })
}

/// Convenience for the documented inbound chain.
pub fn build_inbound(import: &HarakaImport, limits: OrderLimits) -> Result<PluginPlan, OrderError> {
    build(INBOUND_ORDER, import, HarakaLaneName::Smtp, limits)
}

/// Convenience for the extracted submission chain.
pub fn build_submission(
    import: &HarakaImport,
    limits: OrderLimits,
) -> Result<PluginPlan, OrderError> {
    build(SUBMISSION_ORDER, import, HarakaLaneName::Submission, limits)
}

/// Same plugin-name grammar as the override import: `plugin` or
/// `group/plugin`, ASCII alphanumerics plus `. _ -`, no traversal or
/// separators.
pub fn valid_plugin(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_PLUGIN_BYTES
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("..")
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return false;
    }
    name.split('/').all(|part| {
        !part.is_empty()
            && part.len() <= MAX_NAME_BYTES
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::haraka_import::{HarakaLane, HarakaLaneName};

    fn import_with(plugins: &[&str]) -> HarakaImport {
        let lane = HarakaLane {
            plugins: plugins.iter().map(|name| (*name).to_owned()).collect(),
            ..HarakaLane::default()
        };
        HarakaImport {
            smtp: lane,
            submission: HarakaLane::default(),
            absent: Vec::new(),
            files_read: 0,
            bytes_read: 0,
        }
    }

    #[test]
    fn documented_inbound_order_is_complete_valid_and_unique() {
        assert_eq!(INBOUND_ORDER.len(), 43);
        assert_eq!(INBOUND_ORDER[0], "auth/legacy");
        assert_eq!(INBOUND_ORDER[28], "queue/decide");
        assert_eq!(INBOUND_ORDER[42], "limit");
        let mut seen = Vec::new();
        for name in INBOUND_ORDER {
            assert!(valid_plugin(name), "{name}");
            assert!(!seen.contains(name), "duplicate {name}");
            seen.push(*name);
        }
        let plan = build_inbound(&import_with(&[]), OrderLimits::default()).unwrap();
        assert_eq!(plan.len(), INBOUND_ORDER.len());
        assert_eq!(plan.lane, HarakaLaneName::Smtp);
        assert_eq!(plan.custom_count(), 0);
        assert_eq!(plan.position("rspamd"), Some(26));
    }

    #[test]
    fn submission_order_matches_the_extracted_vendor_file() {
        assert_eq!(SUBMISSION_ORDER.len(), 28);
        assert_eq!(SUBMISSION_ORDER[0], "status_http");
        assert_eq!(SUBMISSION_ORDER[13], "auth/legacy");
        assert_eq!(SUBMISSION_ORDER[27], "copy_to_sent");
        assert!(!SUBMISSION_ORDER.contains(&"rspamd"));
        assert!(!SUBMISSION_ORDER.contains(&"karma"));
        let mut seen = Vec::new();
        for name in SUBMISSION_ORDER {
            assert!(valid_plugin(name), "{name}");
            assert!(!seen.contains(name), "duplicate {name}");
            seen.push(*name);
        }
        let plan = build_submission(&import_with(&[]), OrderLimits::default()).unwrap();
        assert_eq!(plan.lane, HarakaLaneName::Submission);
        assert_eq!(plan.len(), SUBMISSION_ORDER.len());
        assert_eq!(plan.position("auth/legacy"), Some(13));
        assert_eq!(
            build_inbound(&import_with(&[]), OrderLimits::default())
                .unwrap()
                .position("auth/legacy"),
            Some(0)
        );
    }

    #[test]
    fn submission_extras_append_and_duplicates_are_reported() {
        let mut import = import_with(&[]);
        import.submission.plugins = vec!["custom/submission".to_owned(), "status_http".to_owned()];
        let plan = build_submission(&import, OrderLimits::default()).unwrap();
        assert_eq!(plan.len(), SUBMISSION_ORDER.len() + 1);
        assert_eq!(
            plan.plugins[SUBMISSION_ORDER.len()].name,
            "custom/submission"
        );
        assert_eq!(plan.duplicates, vec!["status_http"]);
        assert_eq!(plan.custom_count(), 1);
        let rendered = plan.render();
        assert!(rendered.starts_with("lane=submission\n"));
        assert!(rendered.contains("0014 auth/legacy\n"), "{rendered}");
    }

    #[test]
    fn custom_plugins_are_appended_in_file_order() {
        let import = import_with(&["custom/one", "custom/two"]);
        let plan = build_inbound(&import, OrderLimits::default()).unwrap();
        assert_eq!(plan.len(), INBOUND_ORDER.len() + 2);
        assert_eq!(plan.plugins[INBOUND_ORDER.len()].name, "custom/one");
        assert!(plan.plugins[INBOUND_ORDER.len()].custom);
        assert_eq!(plan.plugins[INBOUND_ORDER.len() + 1].name, "custom/two");
        assert_eq!(plan.custom_count(), 2);
        assert_eq!(plan.position("custom/two"), Some(INBOUND_ORDER.len() + 1));
        assert!(plan.contains("queue/generic"));
        assert!(!plan.contains("missing"));
    }

    #[test]
    fn custom_duplicates_of_builtins_are_reported_not_appended() {
        let import = import_with(&["rspamd", "custom/one", "queue/decide"]);
        let plan = build_inbound(&import, OrderLimits::default()).unwrap();
        assert_eq!(plan.len(), INBOUND_ORDER.len() + 1);
        assert_eq!(plan.duplicates, vec!["rspamd", "queue/decide"]);
        assert_eq!(plan.custom_count(), 1);
        let rendered = plan.render();
        assert!(rendered.starts_with("lane=smtp\n"));
        assert!(rendered.contains("0018 mailauth/verify\n"), "{rendered}");
        assert!(rendered.contains(&format!("{:04} custom/one\n", INBOUND_ORDER.len() + 1)));
        assert_eq!(rendered.matches("rspamd").count(), 1);
    }

    #[test]
    fn invalid_names_and_limits_fail_closed() {
        for bad in [
            "",
            "/absolute",
            "../escape",
            "a//b",
            "a b",
            "a\\b",
            "group/..",
            "custom/",
        ] {
            assert!(!valid_plugin(bad), "{bad:?}");
        }
        let limits = OrderLimits { max_plugins: 0 };
        assert_eq!(limits.validate(), Err(OrderError::InvalidLimits));
        assert_eq!(
            build_inbound(&import_with(&[]), limits),
            Err(OrderError::InvalidLimits)
        );
        assert_eq!(
            build(
                &[],
                &import_with(&[]),
                HarakaLaneName::Smtp,
                OrderLimits::default()
            ),
            Err(OrderError::EmptyOrder)
        );
        let built_in: Vec<&str> = INBOUND_ORDER.to_vec();
        let mut duplicated = built_in.clone();
        duplicated.push("rspamd");
        assert_eq!(
            build(
                &duplicated,
                &import_with(&[]),
                HarakaLaneName::Smtp,
                OrderLimits::default()
            ),
            Err(OrderError::DuplicateBuiltIn)
        );
        let mut invalid = built_in.clone();
        invalid.push("../escape");
        assert_eq!(
            build(
                &invalid,
                &import_with(&[]),
                HarakaLaneName::Smtp,
                OrderLimits::default()
            ),
            Err(OrderError::InvalidPlugin)
        );
    }

    #[test]
    fn plugin_count_is_bounded() {
        let limits = OrderLimits {
            max_plugins: INBOUND_ORDER.len(),
        };
        assert_eq!(
            build_inbound(&import_with(&["custom/one"]), limits),
            Err(OrderError::TooManyPlugins)
        );
        let exact = build_inbound(&import_with(&[]), limits).unwrap();
        assert_eq!(exact.len(), INBOUND_ORDER.len());
        let small = OrderLimits { max_plugins: 10 };
        assert_eq!(
            build_inbound(&import_with(&[]), small),
            Err(OrderError::TooManyPlugins)
        );
    }

    #[test]
    fn a_custom_built_in_list_uses_the_same_rules() {
        // Stand-in for a lane whose vendor order is not recorded yet.
        let built_in = ["auth/legacy", "limits", "queue/generic"];
        let mut import = import_with(&[]);
        import.submission.plugins = vec!["custom/submission".to_owned()];
        let plan = build(
            &built_in,
            &import,
            HarakaLaneName::Submission,
            OrderLimits::default(),
        )
        .unwrap();
        assert_eq!(plan.lane, HarakaLaneName::Submission);
        assert_eq!(plan.len(), 4);
        assert_eq!(plan.plugins[3].name, "custom/submission");
        assert!(plan.render().starts_with("lane=submission\n"));
    }
}
