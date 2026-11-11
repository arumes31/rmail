//! Bounded recipient alias/redirect resolution.
//!
//! Resolves one envelope recipient through operator data: local mailboxes,
//! aliases with multiple targets, per-domain catch-alls and whole-domain
//! forwarding. Local deliveries and external forwards are returned separately.
//! Cycles, excessive depth and oversized target lists fail closed.
//!
//! This module only resolves addresses. It does not deliver, rewrite headers,
//! authenticate or query a database.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_ADDRESS_BYTES: usize = 320;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolverLimits {
    pub max_entries: usize,
    pub max_targets: usize,
    pub max_depth: u8,
}

impl Default for ResolverLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_targets: 64,
            max_depth: 8,
        }
    }
}

impl ResolverLimits {
    pub fn validate(self) -> Result<(), AliasError> {
        if !(1..=100_000).contains(&self.max_entries)
            || !(1..=256).contains(&self.max_targets)
            || !(1..=32).contains(&self.max_depth)
        {
            return Err(AliasError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// Recipients that exist as local mailboxes (sorted, unique).
    pub local: Vec<String>,
    /// Addresses to relay outbound (sorted, unique).
    pub forward: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    Mailbox,
    Alias(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct AliasResolver {
    limits: ResolverLimits,
    entries: BTreeMap<String, Entry>,
    catch_all: BTreeMap<String, Vec<String>>,
    domain_forward: BTreeMap<String, Vec<String>>,
}

impl AliasResolver {
    pub fn new(limits: ResolverLimits) -> Result<Self, AliasError> {
        limits.validate()?;
        Ok(Self {
            limits,
            entries: BTreeMap::new(),
            catch_all: BTreeMap::new(),
            domain_forward: BTreeMap::new(),
        })
    }

    pub fn add_mailbox(&mut self, address: &str) -> Result<(), AliasError> {
        let address = normalize(address)?;
        self.check_capacity()?;
        self.entries.insert(address, Entry::Mailbox);
        Ok(())
    }

    pub fn add_alias(&mut self, address: &str, targets: &[String]) -> Result<(), AliasError> {
        let address = normalize(address)?;
        let targets = self.normalize_targets(targets)?;
        self.check_capacity()?;
        self.entries.insert(address, Entry::Alias(targets));
        Ok(())
    }

    pub fn add_catch_all(&mut self, domain: &str, targets: &[String]) -> Result<(), AliasError> {
        let domain = normalize_domain(domain)?;
        let targets = self.normalize_targets(targets)?;
        if self.catch_all.len() + self.domain_forward.len() >= self.limits.max_entries {
            return Err(AliasError::TooManyEntries);
        }
        self.catch_all.insert(domain, targets);
        Ok(())
    }

    pub fn forward_domain(&mut self, domain: &str, targets: &[String]) -> Result<(), AliasError> {
        let domain = normalize_domain(domain)?;
        let targets = self.normalize_targets(targets)?;
        if self.catch_all.len() + self.domain_forward.len() >= self.limits.max_entries {
            return Err(AliasError::TooManyEntries);
        }
        self.domain_forward.insert(domain, targets);
        Ok(())
    }

    /// Resolve one recipient. `Ok(None)` means no mailbox, alias, catch-all or
    /// domain forward exists (the caller decides whether to reject).
    pub fn resolve(&self, address: &str) -> Result<Option<Resolution>, AliasError> {
        let address = normalize(address)?;
        let mut local = BTreeSet::new();
        let mut forward = BTreeSet::new();
        let mut visited = Vec::new();
        let mut expanded = BTreeSet::new();
        let resolved = self.resolve_into(
            &address,
            &mut local,
            &mut forward,
            &mut visited,
            &mut expanded,
            0,
        )?;
        if !resolved {
            return Ok(None);
        }
        Ok(Some(Resolution {
            local: local.into_iter().collect(),
            forward: forward.into_iter().collect(),
        }))
    }

    fn resolve_into(
        &self,
        address: &str,
        local: &mut BTreeSet<String>,
        forward: &mut BTreeSet<String>,
        visited: &mut Vec<String>,
        expanded: &mut BTreeSet<String>,
        depth: u8,
    ) -> Result<bool, AliasError> {
        if visited.iter().any(|known| known == address) || depth > self.limits.max_depth {
            return Err(AliasError::Loop);
        }
        visited.push(address.to_owned());
        let result = match self.entries.get(address) {
            Some(Entry::Mailbox) => {
                local.insert(address.to_owned());
                Ok(true)
            }
            Some(Entry::Alias(targets)) => {
                self.resolve_targets(targets, local, forward, visited, expanded, depth)
            }
            None => {
                let domain = address
                    .split_once('@')
                    .map(|(_, domain)| domain)
                    .unwrap_or_default();
                if let Some(targets) = self.catch_all.get(domain) {
                    self.resolve_targets(targets, local, forward, visited, expanded, depth)
                } else if let Some(targets) = self.domain_forward.get(domain) {
                    for target in targets {
                        forward.insert(target.clone());
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        };
        visited.pop();
        if result.is_ok() {
            expanded.insert(address.to_owned());
        }
        result
    }

    fn resolve_targets(
        &self,
        targets: &[String],
        local: &mut BTreeSet<String>,
        forward: &mut BTreeSet<String>,
        visited: &mut Vec<String>,
        expanded: &mut BTreeSet<String>,
        depth: u8,
    ) -> Result<bool, AliasError> {
        for target in targets {
            // Re-expanding a shared sub-alias adds nothing to the result sets;
            // skipping it keeps diamond-shaped alias graphs linear, not exponential.
            if expanded.contains(target) {
                continue;
            }
            if self.entries.contains_key(target) {
                self.resolve_into(
                    target,
                    local,
                    forward,
                    visited,
                    expanded,
                    depth.saturating_add(1),
                )?;
            } else {
                forward.insert(target.clone());
            }
        }
        Ok(true)
    }

    fn normalize_targets(&self, targets: &[String]) -> Result<Vec<String>, AliasError> {
        if targets.is_empty() || targets.len() > self.limits.max_targets {
            return Err(AliasError::TooManyTargets);
        }
        let mut normalized = Vec::with_capacity(targets.len());
        for target in targets {
            let target = normalize(target)?;
            if !normalized.iter().any(|known| known == &target) {
                normalized.push(target);
            }
        }
        Ok(normalized)
    }

    fn check_capacity(&self) -> Result<(), AliasError> {
        if self.entries.len() >= self.limits.max_entries {
            return Err(AliasError::TooManyEntries);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasError {
    InvalidLimits,
    InvalidAddress,
    TooManyEntries,
    TooManyTargets,
    Loop,
}

impl fmt::Display for AliasError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid alias resolver limits",
            Self::InvalidAddress => "invalid alias address",
            Self::TooManyEntries => "too many alias entries",
            Self::TooManyTargets => "too many alias targets",
            Self::Loop => "alias loop or depth exceeded",
        })
    }
}

impl std::error::Error for AliasError {}

fn normalize(address: &str) -> Result<String, AliasError> {
    let address = address.trim();
    if address.is_empty()
        || address.len() > MAX_ADDRESS_BYTES
        || address.contains(['<', '>', ' ', '\t', '/', '\\'])
        || address.chars().any(char::is_control)
    {
        return Err(AliasError::InvalidAddress);
    }
    let (user, domain) = address.split_once('@').ok_or(AliasError::InvalidAddress)?;
    if user.is_empty() || !valid_domain(domain) {
        return Err(AliasError::InvalidAddress);
    }
    Ok(format!(
        "{}@{}",
        user.to_ascii_lowercase(),
        domain.to_ascii_lowercase()
    ))
}

fn normalize_domain(domain: &str) -> Result<String, AliasError> {
    let domain = domain.trim().trim_end_matches('.');
    if !valid_domain(domain) {
        return Err(AliasError::InvalidAddress);
    }
    Ok(domain.to_ascii_lowercase())
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets(list: &[&str]) -> Vec<String> {
        list.iter().map(|value| (*value).to_owned()).collect()
    }

    fn resolver() -> AliasResolver {
        AliasResolver::new(ResolverLimits::default()).unwrap()
    }

    #[test]
    fn mailboxes_resolve_locally_and_unknown_addresses_are_none() {
        let mut resolver = resolver();
        resolver.add_mailbox("alice@example.test").unwrap();
        let resolution = resolver.resolve("ALICE@Example.TEST").unwrap().unwrap();
        assert_eq!(resolution.local, vec!["alice@example.test"]);
        assert!(resolution.forward.is_empty());
        assert!(resolver.resolve("nobody@example.test").unwrap().is_none());
    }

    #[test]
    fn aliases_split_local_and_forward_targets_and_dedupe() {
        let mut resolver = resolver();
        resolver.add_mailbox("alice@example.test").unwrap();
        resolver.add_mailbox("bob@example.test").unwrap();
        resolver
            .add_alias(
                "sales@example.test",
                &targets(&[
                    "alice@example.test",
                    "external@elsewhere.test",
                    "bob@example.test",
                    "external@elsewhere.test",
                ]),
            )
            .unwrap();
        let resolution = resolver.resolve("sales@example.test").unwrap().unwrap();
        assert_eq!(
            resolution.local,
            vec!["alice@example.test", "bob@example.test"]
        );
        assert_eq!(resolution.forward, vec!["external@elsewhere.test"]);
    }

    #[test]
    fn diamond_alias_graphs_expand_each_alias_once() {
        // 6 levels x 32 aliases, each pointing to every alias of the next level:
        // without memoisation this is 32^6 paths.
        let mut resolver = resolver();
        resolver.add_mailbox("leaf@example.test").unwrap();
        let level = |depth: usize| -> Vec<String> {
            (0..32)
                .map(|index| format!("l{depth}-{index}@example.test"))
                .collect()
        };
        for alias in level(5) {
            resolver
                .add_alias(&alias, &targets(&["leaf@example.test"]))
                .unwrap();
        }
        for depth in (0..5).rev() {
            for alias in level(depth) {
                resolver.add_alias(&alias, &level(depth + 1)).unwrap();
            }
        }
        resolver.add_alias("top@example.test", &level(0)).unwrap();
        assert_eq!(
            resolver.resolve("top@example.test").unwrap().unwrap().local,
            vec!["leaf@example.test"]
        );
    }

    #[test]
    fn alias_chains_resolve_and_loops_fail_closed() {
        let mut resolver = resolver();
        resolver.add_mailbox("final@example.test").unwrap();
        resolver
            .add_alias("one@example.test", &targets(&["two@example.test"]))
            .unwrap();
        resolver
            .add_alias("two@example.test", &targets(&["final@example.test"]))
            .unwrap();
        assert_eq!(
            resolver.resolve("one@example.test").unwrap().unwrap().local,
            vec!["final@example.test"]
        );

        resolver
            .add_alias("loop-a@example.test", &targets(&["loop-b@example.test"]))
            .unwrap();
        resolver
            .add_alias("loop-b@example.test", &targets(&["loop-a@example.test"]))
            .unwrap();
        assert_eq!(
            resolver.resolve("loop-a@example.test"),
            Err(AliasError::Loop)
        );
    }

    #[test]
    fn catch_all_and_domain_forward_have_exact_match_precedence() {
        let mut resolver = resolver();
        resolver.add_mailbox("ceo@example.test").unwrap();
        resolver.add_mailbox("support@example.test").unwrap();
        resolver
            .add_catch_all("example.test", &targets(&["support@example.test"]))
            .unwrap();
        resolver
            .forward_domain(
                "legacy.test",
                &targets(&["archive@example.test", "ext@elsewhere.test"]),
            )
            .unwrap();

        assert_eq!(
            resolver
                .resolve("someone@example.test")
                .unwrap()
                .unwrap()
                .local,
            vec!["support@example.test"]
        );
        assert_eq!(
            resolver.resolve("ceo@example.test").unwrap().unwrap().local,
            vec!["ceo@example.test"]
        );
        let forwarded = resolver.resolve("anyone@legacy.test").unwrap().unwrap();
        assert!(forwarded.local.is_empty());
        assert_eq!(
            forwarded.forward,
            vec!["archive@example.test", "ext@elsewhere.test"]
        );
    }

    #[test]
    fn invalid_inputs_and_bounds_are_rejected() {
        let mut resolver = resolver();
        for bad in [
            "",
            "no-at",
            "a b@example.test",
            "a@bad..test",
            "a@-bad.test",
        ] {
            assert_eq!(
                resolver.add_mailbox(bad),
                Err(AliasError::InvalidAddress),
                "{bad:?}"
            );
        }
        assert_eq!(
            resolver.add_alias("a@example.test", &[]),
            Err(AliasError::TooManyTargets)
        );
        let many: Vec<String> = (0..ResolverLimits::default().max_targets + 1)
            .map(|index| format!("u{index}@example.test"))
            .collect();
        assert_eq!(
            resolver.add_alias("a@example.test", &many),
            Err(AliasError::TooManyTargets)
        );
        for limits in [
            ResolverLimits {
                max_entries: 0,
                ..ResolverLimits::default()
            },
            ResolverLimits {
                max_targets: 0,
                ..ResolverLimits::default()
            },
            ResolverLimits {
                max_depth: 0,
                ..ResolverLimits::default()
            },
        ] {
            assert_eq!(limits.validate(), Err(AliasError::InvalidLimits));
        }
        assert_eq!(
            resolver.add_catch_all("bad/domain", &targets(&["a@example.test"])),
            Err(AliasError::InvalidAddress)
        );
    }

    #[test]
    fn depth_limit_stops_long_chains() {
        let mut resolver = AliasResolver::new(ResolverLimits {
            max_depth: 2,
            ..ResolverLimits::default()
        })
        .unwrap();
        resolver.add_mailbox("z@example.test").unwrap();
        for (from, to) in [
            ("a@example.test", "b@example.test"),
            ("b@example.test", "c@example.test"),
            ("c@example.test", "z@example.test"),
        ] {
            resolver.add_alias(from, &targets(&[to])).unwrap();
        }
        assert_eq!(resolver.resolve("a@example.test"), Err(AliasError::Loop));
    }
}
