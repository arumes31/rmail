//! Pure ASN, GeoIP and p0f policy decisions.
//!
//! Observations are supplied by the caller (DNS/ASN service, GeoIP database or
//! a local p0f socket); this module performs no I/O. Lists are bounded and
//! normalized before use. A missing observation is always `Unknown`, never an
//! implicit pass.

pub const MAX_LIST_ENTRIES: usize = 128;
pub const MAX_TOKEN_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Pass,
    /// The observation is allowed but should be stamped/flagged.
    Flag,
    Reject,
    /// No observation or no matching allow/deny policy.
    Unknown,
}

impl Decision {
    /// Combine independent checks conservatively: Reject > Unknown > Flag > Pass.
    pub fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Reject, _) | (_, Self::Reject) => Self::Reject,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Flag, _) | (_, Self::Flag) => Self::Flag,
            _ => Self::Pass,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsnObservation {
    pub number: u32,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsnPolicy {
    pub deny: Vec<u32>,
    pub allow: Vec<u32>,
}

impl AsnPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.deny.len() > MAX_LIST_ENTRIES
            || self.allow.len() > MAX_LIST_ENTRIES
            || self.deny.contains(&0)
            || self.allow.contains(&0)
        {
            return Err(PolicyError::InvalidPolicy);
        }
        Ok(())
    }

    /// Deny wins over allow; otherwise an unlisted ASN is Unknown.
    pub fn evaluate(&self, observation: Option<&AsnObservation>) -> Result<Decision, PolicyError> {
        self.validate()?;
        let Some(observation) = observation else {
            return Ok(Decision::Unknown);
        };
        if observation.number == 0 {
            return Ok(Decision::Unknown);
        }
        if self.deny.contains(&observation.number) {
            Ok(Decision::Reject)
        } else if self.allow.contains(&observation.number) {
            Ok(Decision::Pass)
        } else {
            Ok(Decision::Unknown)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoObservation {
    /// ISO 3166-1 alpha-2, case-insensitive on input.
    pub country: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeoPolicy {
    pub deny: Vec<String>,
    pub allow: Vec<String>,
}

impl GeoPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        validate_countries(&self.deny)?;
        validate_countries(&self.allow)?;
        Ok(())
    }

    /// Deny wins over allow; an unlisted country is Unknown.
    pub fn evaluate(&self, observation: Option<&GeoObservation>) -> Result<Decision, PolicyError> {
        self.validate()?;
        let Some(observation) = observation else {
            return Ok(Decision::Unknown);
        };
        let country = normalize_country(&observation.country)?;
        if self
            .deny
            .iter()
            .any(|deny| deny.eq_ignore_ascii_case(&country))
        {
            Ok(Decision::Reject)
        } else if self
            .allow
            .iter()
            .any(|allow| allow.eq_ignore_ascii_case(&country))
        {
            Ok(Decision::Pass)
        } else {
            Ok(Decision::Unknown)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P0fObservation {
    pub os: Option<String>,
    pub distance: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct P0fPolicy {
    /// Reject these observed OS names (case-insensitive).
    pub deny_os: Vec<String>,
    /// A distance above this bound is flagged, not rejected.
    pub max_distance: Option<u16>,
    /// Treat a missing OS as Unknown instead of Pass.
    pub require_os: bool,
}

impl P0fPolicy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.deny_os.len() > MAX_LIST_ENTRIES
            || self.deny_os.iter().any(|token| !valid_token(token))
        {
            return Err(PolicyError::InvalidPolicy);
        }
        Ok(())
    }

    pub fn evaluate(&self, observation: Option<&P0fObservation>) -> Result<Decision, PolicyError> {
        self.validate()?;
        let Some(observation) = observation else {
            return Ok(Decision::Unknown);
        };
        if let Some(os) = &observation.os
            && self
                .deny_os
                .iter()
                .any(|deny| deny.eq_ignore_ascii_case(os))
        {
            return Ok(Decision::Reject);
        }
        if self.require_os && observation.os.is_none() {
            return Ok(Decision::Unknown);
        }
        if let Some(max) = self.max_distance {
            match observation.distance {
                Some(distance) if distance > max => return Ok(Decision::Flag),
                None => return Ok(Decision::Unknown),
                Some(_) => {}
            }
        }
        Ok(Decision::Pass)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidPolicy,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid reputation policy")
    }
}

impl std::error::Error for PolicyError {}

fn validate_countries(countries: &[String]) -> Result<(), PolicyError> {
    if countries.len() > MAX_LIST_ENTRIES {
        return Err(PolicyError::InvalidPolicy);
    }
    for country in countries {
        normalize_country(country)?;
    }
    Ok(())
}

fn normalize_country(country: &str) -> Result<String, PolicyError> {
    let country = country.trim();
    if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(PolicyError::InvalidPolicy);
    }
    Ok(country.to_ascii_uppercase())
}

fn valid_token(token: &str) -> bool {
    let token = token.trim();
    !token.is_empty() && token.len() <= MAX_TOKEN_BYTES && !token.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asn(number: u32) -> AsnObservation {
        AsnObservation { number, name: None }
    }

    #[test]
    fn asn_deny_wins_and_unlisted_is_unknown() {
        let policy = AsnPolicy {
            deny: vec![64512],
            allow: vec![64512, 64513],
        };
        assert_eq!(policy.evaluate(Some(&asn(64512))), Ok(Decision::Reject));
        assert_eq!(policy.evaluate(Some(&asn(64513))), Ok(Decision::Pass));
        assert_eq!(policy.evaluate(Some(&asn(64514))), Ok(Decision::Unknown));
        assert_eq!(policy.evaluate(None), Ok(Decision::Unknown));
        assert_eq!(
            AsnPolicy {
                deny: vec![0],
                ..AsnPolicy::default()
            }
            .validate(),
            Err(PolicyError::InvalidPolicy)
        );
    }

    #[test]
    fn geo_is_case_insensitive_and_deny_wins() {
        let policy = GeoPolicy {
            deny: vec!["KP".into()],
            allow: vec!["de".into(), "AT".into()],
        };
        assert_eq!(
            policy.evaluate(Some(&GeoObservation {
                country: "kp".into()
            })),
            Ok(Decision::Reject)
        );
        assert_eq!(
            policy.evaluate(Some(&GeoObservation {
                country: "DE".into()
            })),
            Ok(Decision::Pass)
        );
        assert_eq!(
            policy.evaluate(Some(&GeoObservation {
                country: "FR".into()
            })),
            Ok(Decision::Unknown)
        );
        assert_eq!(
            policy.evaluate(Some(&GeoObservation {
                country: "FRA".into()
            })),
            Err(PolicyError::InvalidPolicy)
        );
        assert_eq!(
            GeoPolicy {
                deny: vec!["1X".into()],
                ..GeoPolicy::default()
            }
            .validate(),
            Err(PolicyError::InvalidPolicy)
        );
    }

    #[test]
    fn p0f_rejects_os_flags_distance_and_requires_observations() {
        let policy = P0fPolicy {
            deny_os: vec!["Windows XP".into()],
            max_distance: Some(10),
            require_os: true,
        };
        let observation = |os: Option<&str>, distance: Option<u16>| P0fObservation {
            os: os.map(str::to_owned),
            distance,
        };
        assert_eq!(
            policy.evaluate(Some(&observation(Some("windows xp"), Some(5)))),
            Ok(Decision::Reject)
        );
        assert_eq!(
            policy.evaluate(Some(&observation(Some("Linux"), Some(11)))),
            Ok(Decision::Flag)
        );
        assert_eq!(
            policy.evaluate(Some(&observation(Some("Linux"), Some(10)))),
            Ok(Decision::Pass)
        );
        assert_eq!(
            policy.evaluate(Some(&observation(None, Some(5)))),
            Ok(Decision::Unknown)
        );
        assert_eq!(
            policy.evaluate(Some(&observation(Some("Linux"), None))),
            Ok(Decision::Unknown)
        );
        assert_eq!(policy.evaluate(None), Ok(Decision::Unknown));
        assert_eq!(
            P0fPolicy {
                deny_os: vec!["bad\nos".into()],
                ..P0fPolicy::default()
            }
            .validate(),
            Err(PolicyError::InvalidPolicy)
        );
    }

    #[test]
    fn decision_combines_conservatively() {
        assert_eq!(Decision::Pass.combine(Decision::Pass), Decision::Pass);
        assert_eq!(Decision::Pass.combine(Decision::Flag), Decision::Flag);
        assert_eq!(Decision::Flag.combine(Decision::Unknown), Decision::Unknown);
        assert_eq!(
            Decision::Unknown.combine(Decision::Reject),
            Decision::Reject
        );
        assert_eq!(Decision::Reject.combine(Decision::Pass), Decision::Reject);
    }

    #[test]
    fn list_bounds_are_enforced() {
        let too_many: Vec<u32> = (1..=129).collect();
        assert_eq!(
            AsnPolicy {
                deny: too_many,
                allow: Vec::new()
            }
            .validate(),
            Err(PolicyError::InvalidPolicy)
        );
        assert_eq!(
            GeoPolicy {
                deny: (0..129).map(|_| "DE".into()).collect(),
                allow: Vec::new()
            }
            .validate(),
            Err(PolicyError::InvalidPolicy)
        );
    }
}
