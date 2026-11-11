//! Bounded, read-only Haraka `status_http` snapshot.
//!
//! Combines the validated override import with the fixed statistics counters
//! into a small JSON document. It exposes **file names only**, never config
//! contents (which may hold credentials), and performs no I/O. A live Haraka
//! runtime or HTTP route would serve these bytes; this module only produces
//! them.

use serde_json::{Value, json};

use crate::haraka_import::{HarakaImport, HarakaLane, HarakaLaneName};
use crate::stats::{Counter, StatsSnapshot};

pub const MAX_STATUS_BYTES: usize = 64 * 1024;
pub const MAX_NAMES_PER_LANE: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusLimits {
    /// Maximum plugin/config names listed per lane.
    pub max_names_per_lane: usize,
    /// Maximum serialized JSON size.
    pub max_output_bytes: usize,
}

impl Default for StatusLimits {
    fn default() -> Self {
        Self {
            max_names_per_lane: MAX_NAMES_PER_LANE,
            max_output_bytes: MAX_STATUS_BYTES,
        }
    }
}

impl StatusLimits {
    pub fn validate(self) -> Result<(), StatusError> {
        if !(1..=1024).contains(&self.max_names_per_lane)
            || !(1024..=4 * MAX_STATUS_BYTES).contains(&self.max_output_bytes)
        {
            return Err(StatusError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusError {
    InvalidLimits,
    TooLarge,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid status limits",
            Self::TooLarge => "status document exceeds its limit",
        })
    }
}

impl std::error::Error for StatusError {}

/// Render the JSON status document. Config values are never included.
pub fn snapshot(
    import: &HarakaImport,
    stats: &StatsSnapshot,
    limits: StatusLimits,
) -> Result<Vec<u8>, StatusError> {
    limits.validate()?;
    let mut root = serde_json::Map::new();
    root.insert(
        "generated_by".into(),
        Value::String("rmail-status_http".into()),
    );
    root.insert(
        "version".into(),
        Value::String(env!("CARGO_PKG_VERSION").into()),
    );
    root.insert("smtp".into(), lane_json(&import.smtp, limits));
    root.insert("submission".into(), lane_json(&import.submission, limits));
    root.insert(
        "absent".into(),
        Value::Array(
            import
                .absent
                .iter()
                .map(|lane| Value::String(lane.as_str().into()))
                .collect(),
        ),
    );
    root.insert(
        "import".into(),
        json!({
            "files_read": import.files_read,
            "bytes_read": import.bytes_read,
        }),
    );
    let mut counters = serde_json::Map::new();
    for counter in Counter::ALL {
        counters.insert(counter.as_str().into(), Value::from(stats.get(counter)));
    }
    root.insert("stats".into(), Value::Object(counters));
    let bytes = serde_json::to_vec(&Value::Object(root)).map_err(|_| StatusError::TooLarge)?;
    if bytes.len() > limits.max_output_bytes {
        return Err(StatusError::TooLarge);
    }
    Ok(bytes)
}

/// Render the status for one lane; useful for a per-lane endpoint.
pub fn lane_status(
    lane: HarakaLaneName,
    import: &HarakaImport,
    limits: StatusLimits,
) -> Result<Vec<u8>, StatusError> {
    limits.validate()?;
    let value = json!({
        "lane": lane.as_str(),
        "state": lane_json(import.lane(lane), limits),
    });
    let bytes = serde_json::to_vec(&value).map_err(|_| StatusError::TooLarge)?;
    if bytes.len() > limits.max_output_bytes {
        return Err(StatusError::TooLarge);
    }
    Ok(bytes)
}

fn lane_json(lane: &HarakaLane, limits: StatusLimits) -> Value {
    let plugins: Vec<Value> = lane
        .plugins
        .iter()
        .take(limits.max_names_per_lane)
        .map(|plugin| Value::String(plugin.clone()))
        .collect();
    let configs: Vec<Value> = lane
        .configs
        .keys()
        .take(limits.max_names_per_lane)
        .map(|name| Value::String(name.clone()))
        .collect();
    json!({
        "plugins": plugins,
        "configs": configs,
        "truncated": lane.plugins.len() > limits.max_names_per_lane
            || lane.configs.len() > limits.max_names_per_lane,
        "symlinks_skipped": lane.symlinks_skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::haraka_import::HarakaLane;
    use crate::stats::StatsRegistry;

    fn import() -> HarakaImport {
        let mut smtp = HarakaLane {
            plugins: vec!["custom/one".into(), "custom/two".into()],
            ..HarakaLane::default()
        };
        smtp.configs
            .insert("karma.ini".into(), "secret=value".into());
        smtp.symlinks_skipped = 2;
        let mut submission = HarakaLane {
            plugins: vec!["auth/legacy".into()],
            ..HarakaLane::default()
        };
        submission
            .configs
            .insert("strict_from.ini".into(), "mode=strict".into());
        HarakaImport {
            smtp,
            submission,
            absent: Vec::new(),
            files_read: 3,
            bytes_read: 42,
        }
    }

    fn stats() -> StatsSnapshot {
        let registry = StatsRegistry::new();
        registry.increment(Counter::SmtpConnections, 7);
        registry.increment(Counter::Delivered, 3);
        registry.snapshot()
    }

    #[test]
    fn snapshot_lists_names_and_counters_but_never_config_contents() {
        let bytes = snapshot(&import(), &stats(), StatusLimits::default()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["generated_by"], "rmail-status_http");
        assert_eq!(value["smtp"]["plugins"][0], "custom/one");
        assert_eq!(value["smtp"]["plugins"][1], "custom/two");
        assert_eq!(value["smtp"]["configs"][0], "karma.ini");
        assert_eq!(value["smtp"]["symlinks_skipped"], 2);
        assert_eq!(value["submission"]["plugins"][0], "auth/legacy");
        assert_eq!(value["import"]["files_read"], 3);
        assert_eq!(value["import"]["bytes_read"], 42);
        assert_eq!(value["stats"]["smtp_connections"], 7);
        assert_eq!(value["stats"]["delivered"], 3);
        assert_eq!(value["stats"]["bounced"], 0);
        assert!(!text.contains("secret=value"), "{text}");
        assert!(!text.contains("mode=strict"), "{text}");
    }

    #[test]
    fn truncation_is_explicit_and_bounded() {
        let limits = StatusLimits {
            max_names_per_lane: 1,
            ..StatusLimits::default()
        };
        let bytes = snapshot(&import(), &stats(), limits).unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["smtp"]["plugins"].as_array().unwrap().len(), 1);
        assert_eq!(value["smtp"]["truncated"], true);
        assert_eq!(value["submission"]["truncated"], false);
    }

    #[test]
    fn absent_lanes_and_per_lane_status_are_reported() {
        let mut import = import();
        import.absent = vec![HarakaLaneName::Submission];
        import.submission = HarakaLane::default();
        let value: Value =
            serde_json::from_slice(&snapshot(&import, &stats(), StatusLimits::default()).unwrap())
                .unwrap();
        assert_eq!(value["absent"][0], "submission");

        let lane: Value = serde_json::from_slice(
            &lane_status(HarakaLaneName::Smtp, &import, StatusLimits::default()).unwrap(),
        )
        .unwrap();
        assert_eq!(lane["lane"], "smtp");
        assert_eq!(lane["state"]["plugins"][1], "custom/two");
    }

    #[test]
    fn invalid_limits_and_oversize_documents_fail_closed() {
        assert_eq!(
            StatusLimits {
                max_names_per_lane: 0,
                ..StatusLimits::default()
            }
            .validate(),
            Err(StatusError::InvalidLimits)
        );
        assert_eq!(
            StatusLimits {
                max_output_bytes: 1,
                ..StatusLimits::default()
            }
            .validate(),
            Err(StatusError::InvalidLimits)
        );
        let limits = StatusLimits {
            max_output_bytes: 1024,
            ..StatusLimits::default()
        };
        let mut huge = import();
        for index in 0..200 {
            huge.smtp
                .plugins
                .push(format!("custom/plugin-{index}-with-a-long-name"));
        }
        assert_eq!(
            snapshot(&huge, &stats(), limits),
            Err(StatusError::TooLarge)
        );
        assert_eq!(
            snapshot(
                &import(),
                &stats(),
                StatusLimits {
                    max_names_per_lane: 0,
                    ..StatusLimits::default()
                }
            ),
            Err(StatusError::InvalidLimits)
        );
    }
}
