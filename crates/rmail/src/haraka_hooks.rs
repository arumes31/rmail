//! Evidence-based Haraka hook map for Legacy custom plugins.
//!
//! Extracted from the the legacy server 2.5.22 rootfs: `opt/haraka-smtp/plugins/**/*.js`
//! (`register_hook('…')` and `hook_… =` assignments). Only the 21 plugins whose
//! source ships in the image are mapped. Stock Haraka plugins are installed at
//! runtime and are reported as `unmapped` instead of being guessed.
//!
//! [`plan`] turns a validated [`PluginPlan`] into ordered hook stages. It does
//! not execute plugins, select replies or log; it is the execution order a
//! future runtime would iterate.

use std::collections::BTreeMap;

use crate::haraka_order::PluginPlan;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hook {
    InitMaster,
    InitChild,
    Capabilities,
    Connect,
    ConnectInit,
    Helo,
    Ehlo,
    Mail,
    Rcpt,
    RcptOk,
    Data,
    DataPost,
    PreSendTransEmail,
    Queue,
    QueueOk,
    GetMx,
    QueueOutbound,
    Delivered,
    Deferred,
    Bounce,
    Deny,
    ResetTransaction,
    Log,
    Disconnect,
}

impl Hook {
    /// SMTP-transaction order used for the stage plan.
    pub const ORDER: [Self; 24] = [
        Self::InitMaster,
        Self::InitChild,
        Self::Capabilities,
        Self::Connect,
        Self::ConnectInit,
        Self::Helo,
        Self::Ehlo,
        Self::Mail,
        Self::Rcpt,
        Self::RcptOk,
        Self::Data,
        Self::DataPost,
        Self::PreSendTransEmail,
        Self::Queue,
        Self::QueueOk,
        Self::GetMx,
        Self::QueueOutbound,
        Self::Delivered,
        Self::Deferred,
        Self::Bounce,
        Self::Deny,
        Self::ResetTransaction,
        Self::Log,
        Self::Disconnect,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::InitMaster => "init_master",
            Self::InitChild => "init_child",
            Self::Capabilities => "capabilities",
            Self::Connect => "connect",
            Self::ConnectInit => "connect_init",
            Self::Helo => "helo",
            Self::Ehlo => "ehlo",
            Self::Mail => "mail",
            Self::Rcpt => "rcpt",
            Self::RcptOk => "rcpt_ok",
            Self::Data => "data",
            Self::DataPost => "data_post",
            Self::PreSendTransEmail => "pre_send_trans_email",
            Self::Queue => "queue",
            Self::QueueOk => "queue_ok",
            Self::GetMx => "get_mx",
            Self::QueueOutbound => "queue_outbound",
            Self::Delivered => "delivered",
            Self::Deferred => "deferred",
            Self::Bounce => "bounce",
            Self::Deny => "deny",
            Self::ResetTransaction => "reset_transaction",
            Self::Log => "log",
            Self::Disconnect => "disconnect",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ORDER
            .iter()
            .copied()
            .find(|hook| hook.as_str() == value)
    }
}

pub const PLUGIN_HOOKS: &[(&str, &[Hook])] = &[
    ("auth/legacy", &[Hook::Capabilities]),
    (
        "block_bad_connections",
        &[Hook::Disconnect, Hook::Rcpt, Hook::RcptOk],
    ),
    ("copy_to_sent", &[Hook::DataPost]),
    (
        "guard",
        &[
            Hook::Connect,
            Hook::ConnectInit,
            Hook::Deny,
            Hook::Disconnect,
            Hook::InitChild,
            Hook::InitMaster,
            Hook::Mail,
        ],
    ),
    ("hello_block", &[Hook::Ehlo, Hook::Helo]),
    ("inspection", &[Hook::DataPost]),
    ("limits", &[Hook::Data, Hook::QueueOk]),
    (
        "log",
        &[
            Hook::Bounce,
            Hook::Deferred,
            Hook::Delivered,
            Hook::Disconnect,
            Hook::Log,
            Hook::Mail,
            Hook::ResetTransaction,
        ],
    ),
    (
        "mailauth/arc",
        &[Hook::PreSendTransEmail, Hook::QueueOutbound],
    ),
    (
        "mailauth/dkim_sign",
        &[Hook::PreSendTransEmail, Hook::QueueOutbound],
    ),
    (
        "mailauth/verify",
        &[Hook::DataPost, Hook::Ehlo, Hook::Helo, Hook::Mail],
    ),
    ("outbound_parameters", &[Hook::GetMx, Hook::QueueOutbound]),
    (
        "legacy",
        &[Hook::InitChild, Hook::InitMaster, Hook::Mail, Hook::Rcpt],
    ),
    ("privacy", &[Hook::QueueOutbound]),
    ("queue/decide", &[Hook::DataPost, Hook::Deny, Hook::QueueOk]),
    ("queue/dmarc-report-save", &[Hook::Data, Hook::Queue]),
    ("queue/generic", &[Hook::Queue]),
    (
        "rcpt_database",
        &[
            Hook::Bounce,
            Hook::DataPost,
            Hook::GetMx,
            Hook::Mail,
            Hook::Rcpt,
        ],
    ),
    ("srs", &[Hook::Bounce, Hook::DataPost, Hook::Rcpt]),
    (
        "stats",
        &[
            Hook::Bounce,
            Hook::Delivered,
            Hook::Disconnect,
            Hook::QueueOk,
            Hook::ResetTransaction,
        ],
    ),
    ("strict_from", &[Hook::DataPost]),
];

pub fn hooks_for(plugin: &str) -> Option<&'static [Hook]> {
    PLUGIN_HOOKS
        .iter()
        .find(|(name, _)| *name == plugin)
        .map(|(_, hooks)| *hooks)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookStage<'a> {
    pub hook: Hook,
    pub plugins: Vec<&'a str>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HookPlan<'a> {
    /// Non-empty stages in SMTP-transaction order.
    pub stages: Vec<HookStage<'a>>,
    /// Plugins without source evidence in the image; never guessed.
    pub unmapped: Vec<&'a str>,
}

/// Build the ordered hook stages for a validated plugin plan.
pub fn plan<'a>(plugins: &'a PluginPlan) -> HookPlan<'a> {
    let mut stages: BTreeMap<Hook, Vec<&'a str>> = BTreeMap::new();
    let mut unmapped = Vec::new();
    for plugin in &plugins.plugins {
        match hooks_for(&plugin.name) {
            Some(hooks) => {
                for hook in hooks {
                    let entry = stages.entry(*hook).or_default();
                    if !entry.contains(&plugin.name.as_str()) {
                        entry.push(plugin.name.as_str());
                    }
                }
            }
            None => unmapped.push(plugin.name.as_str()),
        }
    }
    let stages = Hook::ORDER
        .iter()
        .filter_map(|hook| {
            stages.remove(hook).map(|plugins| HookStage {
                hook: *hook,
                plugins,
            })
        })
        .collect();
    HookPlan { stages, unmapped }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::haraka_import::{HarakaImport, HarakaLane, HarakaLaneName};
    use crate::haraka_order::{OrderLimits, build, build_inbound};

    fn import(plugins: &[&str]) -> HarakaImport {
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
    fn extracted_hooks_cover_the_custom_plugins() {
        assert_eq!(PLUGIN_HOOKS.len(), 21);
        assert_eq!(
            hooks_for("guard"),
            Some(
                &[
                    Hook::Connect,
                    Hook::ConnectInit,
                    Hook::Deny,
                    Hook::Disconnect,
                    Hook::InitChild,
                    Hook::InitMaster,
                    Hook::Mail,
                ][..]
            )
        );
        assert_eq!(
            hooks_for("srs"),
            Some(&[Hook::Bounce, Hook::DataPost, Hook::Rcpt][..])
        );
        assert_eq!(hooks_for("strict_from"), Some(&[Hook::DataPost][..]));
        assert_eq!(hooks_for("unknown/plugin"), None);
        for (name, hooks) in PLUGIN_HOOKS {
            assert!(!name.is_empty());
            assert!(!hooks.is_empty(), "{name}");
            let mut unique = hooks.to_vec();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), hooks.len(), "{name}");
        }
    }

    #[test]
    fn stages_follow_transaction_order_and_keep_plugin_order() {
        let plugin_plan = build(
            &[
                "auth/legacy",
                "guard",
                "srs",
                "mailauth/verify",
                "strict_from",
            ],
            &import(&[]),
            HarakaLaneName::Smtp,
            OrderLimits::default(),
        )
        .unwrap();
        let hooks = plan(&plugin_plan);
        assert!(hooks.unmapped.is_empty());
        let names: Vec<&str> = hooks
            .stages
            .iter()
            .map(|stage| stage.hook.as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "init_master",
                "init_child",
                "capabilities",
                "connect",
                "connect_init",
                "helo",
                "ehlo",
                "mail",
                "rcpt",
                "data_post",
                "bounce",
                "deny",
                "disconnect",
            ]
        );
        let connect = hooks
            .stages
            .iter()
            .find(|stage| stage.hook == Hook::Connect)
            .unwrap();
        assert_eq!(connect.plugins, vec!["guard"]);
        let mail = hooks
            .stages
            .iter()
            .find(|stage| stage.hook == Hook::Mail)
            .unwrap();
        assert_eq!(mail.plugins, vec!["guard", "mailauth/verify"]);
        let data_post = hooks
            .stages
            .iter()
            .find(|stage| stage.hook == Hook::DataPost)
            .unwrap();
        assert_eq!(
            data_post.plugins,
            vec!["srs", "mailauth/verify", "strict_from"]
        );
    }

    #[test]
    fn a_full_inbound_plan_separates_mapped_from_stock_plugins() {
        let plugin_plan = build_inbound(&import(&[]), OrderLimits::default()).unwrap();
        let hooks = plan(&plugin_plan);
        let mut covered: Vec<&str> = hooks
            .stages
            .iter()
            .flat_map(|stage| stage.plugins.iter().copied())
            .collect();
        covered.extend(hooks.unmapped.iter().copied());
        covered.sort_unstable();
        covered.dedup();
        let mut expected: Vec<&str> = plugin_plan
            .plugins
            .iter()
            .map(|plugin| plugin.name.as_str())
            .collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(covered, expected);
        assert!(hooks.unmapped.contains(&"karma"));
        assert!(hooks.unmapped.contains(&"rspamd"));
        assert!(!hooks.unmapped.contains(&"guard"));
        assert!(!hooks.stages.is_empty());
    }

    #[test]
    fn hook_names_round_trip() {
        for hook in Hook::ORDER {
            assert_eq!(Hook::parse(hook.as_str()), Some(hook));
        }
        assert_eq!(Hook::parse("nope"), None);
        assert_eq!(Hook::Capabilities.as_str(), "capabilities");
        assert_eq!(Hook::QueueOutbound.as_str(), "queue_outbound");
    }
}
