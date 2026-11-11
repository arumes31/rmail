//! Bounded execution of the ordered Haraka hook stages.
//!
//! [`crate::haraka_hooks::plan`] maps the extracted plugin sources to ordered
//! hooks but never runs them. This module executes one hook chain against an
//! injected [`HookHandler`]: each stage's plugins run in plan order, a plugin
//! can continue, accept (stop the current stage) or deny (stop the whole
//! chain). Denials select the hook's configured reply — permanent `5xx` or
//! temporary `4xx` — and every decision is recorded as a bounded [`Event`] for
//! logging.
//!
//! Plugins without source evidence are never guessed: they appear once as
//! `SkippedUnmapped` events. The module performs no I/O, opens no socket and
//! decides no SMTP reply outside [`ChainPolicy`].

use std::collections::BTreeMap;
use std::fmt;

use crate::haraka_hooks::{Hook, HookPlan};

pub const MAX_EVENTS: usize = 4096;
pub const MAX_REPLY_TEXT: usize = 256;
pub const MAX_PLUGIN_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Decision {
    #[default]
    Continue,
    Accept,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub enhanced: &'static str,
    pub text: String,
}

impl Reply {
    pub fn new(
        code: u16,
        enhanced: &'static str,
        text: impl Into<String>,
    ) -> Result<Self, ChainError> {
        let text = text.into();
        let class_matches = match code {
            400..=499 => enhanced.starts_with("4."),
            500..=599 => enhanced.starts_with("5."),
            _ => false,
        };
        if !class_matches
            || enhanced.len() > 7
            || text.is_empty()
            || text.len() > MAX_REPLY_TEXT
            || text.chars().any(char::is_control)
        {
            return Err(ChainError::InvalidReply);
        }
        Ok(Self {
            code,
            enhanced,
            text,
        })
    }

    /// `code enhanced text`, bounded and free of control characters.
    pub fn render(&self) -> String {
        format!("{} {} {}", self.code, self.enhanced, self.text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginOutcome {
    Continue,
    /// Stop the remaining plugins of the current stage, then continue.
    Accept,
    Deny {
        temporary: bool,
        text: String,
    },
}

pub trait HookHandler {
    fn run(&mut self, plugin: &str, hook: Hook) -> PluginOutcome;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyPolicy {
    pub deny: Reply,
    pub deny_soft: Reply,
}

impl ReplyPolicy {
    /// Default replies for one hook. Denials are permanent `5xx`, soft denials
    /// temporary `4xx`; `connect` refusals use `421` so the client can retry.
    pub fn for_hook(hook: Hook) -> Self {
        let (deny, deny_text, soft, soft_text) = match hook {
            Hook::Connect | Hook::ConnectInit => (
                (554, "5.7.1"),
                "Connection refused",
                (421, "4.7.1"),
                "Connection temporarily rejected",
            ),
            Hook::Helo | Hook::Ehlo => (
                (550, "5.5.2"),
                "HELO rejected",
                (451, "4.7.1"),
                "HELO temporarily rejected",
            ),
            Hook::Mail => (
                (550, "5.7.1"),
                "Sender rejected",
                (451, "4.7.1"),
                "Sender temporarily rejected",
            ),
            Hook::Rcpt | Hook::RcptOk => (
                (550, "5.7.1"),
                "Recipient rejected",
                (451, "4.7.1"),
                "Recipient temporarily rejected",
            ),
            Hook::Data | Hook::DataPost => (
                (554, "5.7.1"),
                "Message rejected",
                (451, "4.7.1"),
                "Message temporarily rejected",
            ),
            Hook::Queue | Hook::QueueOk | Hook::QueueOutbound => (
                (554, "5.7.1"),
                "Message cannot be queued",
                (451, "4.7.1"),
                "Queue is temporarily unavailable",
            ),
            _ => (
                (550, "5.7.1"),
                "Rejected",
                (451, "4.7.1"),
                "Temporarily rejected",
            ),
        };
        Self {
            deny: Reply {
                code: deny.0,
                enhanced: deny.1,
                text: deny_text.to_owned(),
            },
            deny_soft: Reply {
                code: soft.0,
                enhanced: soft.1,
                text: soft_text.to_owned(),
            },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainPolicy {
    overrides: BTreeMap<Hook, ReplyPolicy>,
}

impl ChainPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, hook: Hook, policy: ReplyPolicy) {
        self.overrides.insert(hook, policy);
    }

    pub fn with(mut self, hook: Hook, policy: ReplyPolicy) -> Self {
        self.set(hook, policy);
        self
    }

    pub fn reply(&self, hook: Hook, temporary: bool) -> Reply {
        let policy = self
            .overrides
            .get(&hook)
            .cloned()
            .unwrap_or_else(|| ReplyPolicy::for_hook(hook));
        if temporary {
            policy.deny_soft
        } else {
            policy.deny
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Continue,
    Accept,
    Deny { temporary: bool },
    SkippedUnmapped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub hook: Option<Hook>,
    pub plugin: String,
    pub kind: EventKind,
    pub reply: Option<Reply>,
}

impl Event {
    /// Deterministic one-line rendering without message content.
    pub fn render(&self) -> String {
        let hook = self.hook.map(Hook::as_str).unwrap_or("-");
        let kind = match self.kind {
            EventKind::Continue => "continue".to_owned(),
            EventKind::Accept => "accept".to_owned(),
            EventKind::Deny { temporary: false } => "deny".to_owned(),
            EventKind::Deny { temporary: true } => "deny-soft".to_owned(),
            EventKind::SkippedUnmapped => "skipped-unmapped".to_owned(),
        };
        let reply = self
            .reply
            .as_ref()
            .map(|reply| format!(" reply=\"{}\"", reply.render()))
            .unwrap_or_default();
        format!(
            "hook={hook} plugin={} outcome={kind}{reply}",
            self.plugin.replace(' ', "_")
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainOutcome {
    pub decision: Decision,
    pub denied_at: Option<Hook>,
    pub reply: Option<Reply>,
    pub events: Vec<Event>,
    pub stages_run: usize,
    pub plugins_run: usize,
}

impl ChainOutcome {
    pub fn is_denied(&self) -> bool {
        self.decision == Decision::Deny
    }

    /// One line per event, bounded by [`MAX_EVENTS`].
    pub fn render_log(&self) -> String {
        let mut out = String::with_capacity(self.events.len() * 64);
        for event in self.events.iter().take(MAX_EVENTS) {
            out.push_str(&event.render());
            out.push('\n');
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    InvalidPlan,
    InvalidReply,
    TooManyEvents,
}

impl fmt::Display for ChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPlan => "invalid hook chain plan",
            Self::InvalidReply => "invalid hook chain reply",
            Self::TooManyEvents => "hook chain produced too many events",
        })
    }
}

impl std::error::Error for ChainError {}

/// Run the plan's stages in order. A denial returns immediately with the hook
/// and reply that stopped the chain.
pub fn execute(
    plan: &HookPlan<'_>,
    policy: &ChainPolicy,
    handler: &mut impl HookHandler,
) -> Result<ChainOutcome, ChainError> {
    let mut outcome = ChainOutcome {
        decision: Decision::Continue,
        ..ChainOutcome::default()
    };
    for plugin in &plan.unmapped {
        event(&mut outcome, None, plugin, EventKind::SkippedUnmapped, None)?;
    }
    for stage in &plan.stages {
        outcome.stages_run += 1;
        for plugin in &stage.plugins {
            if plugin.is_empty() || plugin.len() > MAX_PLUGIN_BYTES {
                return Err(ChainError::InvalidPlan);
            }
            let result = handler.run(plugin, stage.hook);
            outcome.plugins_run += 1;
            match result {
                PluginOutcome::Continue => {
                    event(
                        &mut outcome,
                        Some(stage.hook),
                        plugin,
                        EventKind::Continue,
                        None,
                    )?;
                }
                PluginOutcome::Accept => {
                    event(
                        &mut outcome,
                        Some(stage.hook),
                        plugin,
                        EventKind::Accept,
                        None,
                    )?;
                    break;
                }
                PluginOutcome::Deny { temporary, text } => {
                    let mut reply = policy.reply(stage.hook, temporary);
                    if !text.is_empty() && text.len() <= MAX_REPLY_TEXT {
                        let text: String = text.chars().filter(|c| !c.is_control()).collect();
                        if !text.is_empty() {
                            reply.text = text;
                        }
                    }
                    Reply::new(reply.code, reply.enhanced, reply.text.clone())?;
                    event(
                        &mut outcome,
                        Some(stage.hook),
                        plugin,
                        EventKind::Deny { temporary },
                        Some(reply.clone()),
                    )?;
                    outcome.decision = Decision::Deny;
                    outcome.denied_at = Some(stage.hook);
                    outcome.reply = Some(reply);
                    return Ok(outcome);
                }
            }
        }
    }
    // Every hook returned Continue: the chain accepted the message so far.
    outcome.decision = Decision::Accept;
    Ok(outcome)
}

fn event(
    outcome: &mut ChainOutcome,
    hook: Option<Hook>,
    plugin: &str,
    kind: EventKind,
    reply: Option<Reply>,
) -> Result<(), ChainError> {
    if outcome.events.len() >= MAX_EVENTS {
        return Err(ChainError::TooManyEvents);
    }
    outcome.events.push(Event {
        hook,
        plugin: plugin.to_owned(),
        kind,
        reply,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::haraka_hooks;
    use crate::haraka_import::HarakaImport;
    use crate::haraka_order::{self, OrderLimits};

    struct Map {
        answers: BTreeMap<(String, Hook), PluginOutcome>,
        calls: Vec<(String, Hook)>,
    }

    impl Map {
        fn new(answers: &[(&str, Hook, PluginOutcome)]) -> Self {
            Self {
                answers: answers
                    .iter()
                    .map(|(plugin, hook, outcome)| ((plugin.to_string(), *hook), outcome.clone()))
                    .collect(),
                calls: Vec::new(),
            }
        }
    }

    impl HookHandler for Map {
        fn run(&mut self, plugin: &str, hook: Hook) -> PluginOutcome {
            self.calls.push((plugin.to_owned(), hook));
            self.answers
                .get(&(plugin.to_owned(), hook))
                .cloned()
                .unwrap_or(PluginOutcome::Continue)
        }
    }

    fn inbound() -> crate::haraka_order::PluginPlan {
        haraka_order::build_inbound(&HarakaImport::default(), OrderLimits::default()).unwrap()
    }

    #[test]
    fn every_mapped_stage_runs_in_plan_order() {
        let plan = inbound();
        let hooks = haraka_hooks::plan(&plan);
        let mut handler = Map::new(&[]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        assert_eq!(outcome.decision, Decision::Accept);
        assert!(!outcome.is_denied());
        assert_eq!(outcome.stages_run, hooks.stages.len());
        assert_eq!(
            outcome.events.len(),
            outcome.plugins_run + hooks.unmapped.len()
        );
        assert_eq!(handler.calls.len(), outcome.plugins_run);
        // `guard` handles mail in the extracted map.
        assert!(handler.calls.contains(&("guard".to_owned(), Hook::Mail)));
        assert!(
            outcome
                .events
                .iter()
                .filter(|event| event.hook.is_some())
                .all(|event| event.kind == EventKind::Continue)
        );
    }

    #[test]
    fn permanent_and_soft_denials_select_the_hook_reply() {
        let plan = inbound();
        let hooks = haraka_hooks::plan(&plan);
        let mut handler = Map::new(&[(
            "guard",
            Hook::Mail,
            PluginOutcome::Deny {
                temporary: false,
                text: "blocked sender".into(),
            },
        )]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        assert!(outcome.is_denied());
        assert_eq!(outcome.denied_at, Some(Hook::Mail));
        let reply = outcome.reply.unwrap();
        assert_eq!(reply.code, 550);
        assert_eq!(reply.enhanced, "5.7.1");
        assert_eq!(reply.text, "blocked sender");
        let last = outcome.events.last().unwrap();
        assert_eq!(last.hook, Some(Hook::Mail));
        assert_eq!(last.kind, EventKind::Deny { temporary: false });
        // The denial stops the chain: no stage after `mail` ran.
        assert!(
            outcome
                .events
                .iter()
                .all(|event| event.hook != Some(Hook::Rcpt))
        );

        let mut handler = Map::new(&[(
            "srs",
            Hook::Rcpt,
            PluginOutcome::Deny {
                temporary: true,
                text: String::new(),
            },
        )]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        let reply = outcome.reply.unwrap();
        assert_eq!(reply.code, 451);
        assert_eq!(reply.enhanced, "4.7.1");
        assert_eq!(reply.text, "Recipient temporarily rejected");
    }

    #[test]
    fn accept_skips_the_rest_of_the_stage_but_continues() {
        let plan = inbound();
        let hooks = haraka_hooks::plan(&plan);
        let stage = hooks
            .stages
            .iter()
            .find(|stage| stage.plugins.len() > 1)
            .unwrap();
        let first = stage.plugins[0];
        let mut handler = Map::new(&[(first, stage.hook, PluginOutcome::Accept)]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        assert_eq!(outcome.decision, Decision::Accept);
        assert_eq!(outcome.stages_run, hooks.stages.len());
        assert_eq!(handler.calls.first(), Some(&(first.to_owned(), stage.hook)));
        assert_eq!(
            handler
                .calls
                .iter()
                .filter(|(_, hook)| *hook == stage.hook)
                .count(),
            1
        );
        assert!(handler.calls.iter().any(|(_, hook)| *hook != stage.hook));
    }

    #[test]
    fn unmapped_plugins_are_skipped_exactly_once() {
        let mut import = HarakaImport::default();
        import.smtp.plugins.push("vendor/unknown".to_owned());
        let plan = haraka_order::build_inbound(&import, OrderLimits::default()).unwrap();
        let hooks = haraka_hooks::plan(&plan);
        assert_eq!(hooks.unmapped.last(), Some(&"vendor/unknown"));
        let mut handler = Map::new(&[]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        let skipped: Vec<&Event> = outcome
            .events
            .iter()
            .filter(|event| event.kind == EventKind::SkippedUnmapped)
            .collect();
        assert_eq!(skipped.len(), hooks.unmapped.len());
        let vendor: Vec<&&Event> = skipped
            .iter()
            .filter(|event| event.plugin == "vendor/unknown")
            .collect();
        assert_eq!(vendor.len(), 1);
        assert_eq!(vendor[0].hook, None);
        assert!(
            !handler
                .calls
                .iter()
                .any(|(plugin, _)| plugin == "vendor/unknown")
        );
        assert!(outcome.render_log().contains("vendor/unknown"));
    }

    #[test]
    fn custom_policy_overrides_and_reply_validation() {
        let policy = ChainPolicy::new().with(
            Hook::DataPost,
            ReplyPolicy {
                deny: Reply::new(554, "5.6.0", "Content rejected").unwrap(),
                deny_soft: Reply::new(450, "4.6.0", "Try later").unwrap(),
            },
        );
        let plan = inbound();
        let hooks = haraka_hooks::plan(&plan);
        let mut handler = Map::new(&[(
            "strict_from",
            Hook::DataPost,
            PluginOutcome::Deny {
                temporary: false,
                text: String::new(),
            },
        )]);
        let outcome = execute(&hooks, &policy, &mut handler).unwrap();
        let reply = outcome.reply.unwrap();
        assert_eq!(reply.code, 554);
        assert_eq!(reply.enhanced, "5.6.0");
        assert_eq!(reply.text, "Content rejected");

        assert_eq!(
            Reply::new(200, "5.7.1", "wrong class"),
            Err(ChainError::InvalidReply)
        );
        assert_eq!(Reply::new(550, "5.7.1", ""), Err(ChainError::InvalidReply));
        assert_eq!(
            Reply::new(550, "5.7.1", "x".repeat(MAX_REPLY_TEXT + 1)),
            Err(ChainError::InvalidReply)
        );
    }

    #[test]
    fn submission_plan_executes_with_the_same_per_hook_rules() {
        let plan = haraka_order::build_submission(&HarakaImport::default(), OrderLimits::default())
            .unwrap();
        let hooks = haraka_hooks::plan(&plan);
        assert_eq!(plan.lane, crate::haraka_import::HarakaLaneName::Submission);
        let mut handler = Map::new(&[(
            "copy_to_sent",
            Hook::DataPost,
            PluginOutcome::Deny {
                temporary: true,
                text: String::new(),
            },
        )]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        assert_eq!(outcome.decision, Decision::Deny);
        assert_eq!(outcome.denied_at, Some(Hook::DataPost));
        assert_eq!(outcome.reply.unwrap().code, 451);
    }

    #[test]
    fn logs_are_bounded_and_carry_no_message_content() {
        let plan = inbound();
        let hooks = haraka_hooks::plan(&plan);
        let mut handler = Map::new(&[(
            "guard",
            Hook::Mail,
            PluginOutcome::Deny {
                temporary: false,
                text: "no\r\ninjection".into(),
            },
        )]);
        let outcome = execute(&hooks, &ChainPolicy::new(), &mut handler).unwrap();
        let log = outcome.render_log();
        assert!(log.contains("hook=mail plugin=guard"));
        assert!(log.contains("reply=\"550 5.7.1 noinjection\""));
        assert!(!log.contains('\r'));
        assert!(log.lines().all(|line| line.len() <= 512));
    }
}
