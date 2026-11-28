//! Shared event / alert types (JSON contract with Python guard).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static EVENT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAlert {
    pub schema: String,
    pub kind: String,
    pub rule_id: String,
    pub severity: String,
    pub message: String,
    pub host_id: String,
    pub ts: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_quality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    /// Linux `/proc/<pid>/stat` starttime (clock ticks since boot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extras: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_v2: Option<String>,
}

impl AgentAlert {
    pub fn new(rule_id: &str, severity: &str, message: impl Into<String>, host_id: &str) -> Self {
        let event_id = next_event_id();
        let (source, source_quality) = source_provenance(rule_id);
        Self {
            schema: "sysspectogram.agent.v1".into(),
            kind: "agent".into(),
            rule_id: rule_id.into(),
            severity: severity.into(),
            message: message.into(),
            host_id: host_id.into(),
            ts: now_unix(),
            event_id: Some(event_id),
            source: Some(source.into()),
            source_quality: Some(source_quality.into()),
            timestamp_source: Some("agent_emit_time".into()),
            pid: None,
            ppid: None,
            boot_id: None,
            process_start_time_ticks: None,
            comm: None,
            path: None,
            extras: None,
            hmac: None,
            hmac_v2: None,
        }
    }
}

fn next_event_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let sequence = EVENT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{sequence}", std::process::id())
}

fn source_provenance(rule_id: &str) -> (&'static str, &'static str) {
    if rule_id.starts_with("agent_ebpf_") {
        ("ebpf", "direct")
    } else if rule_id == "agent_network_snapshot" {
        ("procfs_tcp", "sampled")
    } else if rule_id.starts_with("agent_fim_") {
        ("fim", "sampled")
    } else if rule_id.starts_with("agent_kirk_") || rule_id == "agent_unexpected_root" {
        ("procfs", "inferred")
    } else {
        ("agent", "unknown")
    }
}

pub fn now_unix() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug, Clone)]
pub struct RawEvent {
    pub kind: EventKind,
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Exec,
    OpenSensitive,
    ConnectBurst,
}

#[cfg(test)]
mod contract_tests {
    use super::{next_event_id, source_provenance, AgentAlert};

    #[test]
    fn new_alerts_get_unique_ids_and_source_provenance() {
        let first = AgentAlert::new("agent_ebpf_connect", "medium", "connect", "host");
        let second = AgentAlert::new("agent_ebpf_connect", "medium", "connect", "host");
        assert!(first.event_id.is_some());
        assert_ne!(first.event_id, second.event_id);
        assert_eq!(first.source.as_deref(), Some("ebpf"));
        assert_eq!(first.source_quality.as_deref(), Some("direct"));
        assert_eq!(first.timestamp_source.as_deref(), Some("agent_emit_time"));
    }

    #[test]
    fn event_ids_are_unique_and_fits_wire_limit() {
        let first = next_event_id();
        let second = next_event_id();
        assert_ne!(first, second);
        assert!(first.len() <= 128);
    }

    #[test]
    fn source_provenance_classifies_snapshot_and_unknown_alerts() {
        assert_eq!(
            source_provenance("agent_network_snapshot"),
            ("procfs_tcp", "sampled")
        );
        assert_eq!(source_provenance("agent_custom_rule"), ("agent", "unknown"));
    }

    #[test]
    fn agent_alert_matches_shared_golden_wire_record() {
        let input = include_str!("../../tests/fixtures/agent_v1_alert.json");
        let alert: AgentAlert = serde_json::from_str(input).expect("golden alert parses");
        assert_eq!(alert.schema, "sysspectogram.agent.v1");
        assert_eq!(alert.rule_id, "agent_module_load");
        assert_eq!(alert.pid, Some(4242));
        assert_eq!(alert.boot_id.as_deref(), Some("boot-fixture-001"));
        assert_eq!(alert.process_start_time_ticks, Some(987654));
        assert_eq!(alert.path.as_deref(), Some("/usr/local/bin/fixture-worker"));
        assert_eq!(alert.hmac.as_deref(), Some("0123456789abcdef"));
        assert!(alert.event_id.is_none());

        let output = serde_json::to_value(alert).expect("alert serializes");
        let original: serde_json::Value = serde_json::from_str(input).unwrap();
        assert_eq!(output, original);
    }

    #[test]
    fn agent_alert_accepts_legacy_record_without_optional_fields() {
        let input = include_str!("../../tests/fixtures/agent_v1_alert_legacy.json");
        let alert: AgentAlert = serde_json::from_str(input).expect("legacy alert parses");
        assert_eq!(alert.rule_id, "agent_legacy");
        assert!(alert.pid.is_none());
        assert!(alert.extras.is_none());
        assert!(alert.hmac.is_none());
    }
}
