//! HMAC-SHA256 for critical agent alerts (shared secret with guard).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

pub fn load_secret(path: &Path) -> Option<String> {
    if let Ok(v) = std::env::var("SYSSPECTOGRAM_AGENT_HMAC") {
        let t = v.trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }
    let text = fs::read_to_string(path).ok()?;
    let t = text.trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

pub fn canonical(
    rule_id: &str,
    severity: &str,
    ts: f64,
    pid: Option<u32>,
    path: &str,
    message: &str,
) -> String {
    let pid_s = pid.map(|p| p.to_string()).unwrap_or_default();
    let path = path.chars().take(256).collect::<String>();
    let message = message.chars().take(256).collect::<String>();
    format!("v1|{rule_id}|{severity}|{ts:.3}|{pid_s}|{path}|{message}")
}

pub struct AlertProvenance<'a> {
    pub event_id: &'a str,
    pub source: &'a str,
    pub source_quality: &'a str,
    pub timestamp_source: &'a str,
}

pub fn canonical_with_provenance(
    rule_id: &str,
    severity: &str,
    ts: f64,
    pid: Option<u32>,
    path: &str,
    message: &str,
    provenance: &AlertProvenance<'_>,
) -> String {
    let pid_s = pid.map(|p| p.to_string()).unwrap_or_default();
    let path = path.chars().take(256).collect::<String>();
    let message = message.chars().take(256).collect::<String>();
    let event_id = provenance.event_id.chars().take(128).collect::<String>();
    let source = provenance.source.chars().take(64).collect::<String>();
    let source_quality = provenance
        .source_quality
        .chars()
        .take(64)
        .collect::<String>();
    let timestamp_source = provenance
        .timestamp_source
        .chars()
        .take(64)
        .collect::<String>();
    format!("v2|{rule_id}|{severity}|{ts:.3}|{pid_s}|{path}|{message}|{event_id}|{source}|{source_quality}|{timestamp_source}")
}

pub fn sign_alert(alert: &mut crate::types::AgentAlert, secret: &str) {
    let legacy = canonical(
        &alert.rule_id,
        &alert.severity,
        alert.ts,
        alert.pid,
        alert.path.as_deref().unwrap_or(""),
        &alert.message,
    );
    alert.hmac = Some(sign_hex(secret, &legacy));
    alert.hmac_v2 = match (
        alert.event_id.as_deref(),
        alert.source.as_deref(),
        alert.source_quality.as_deref(),
        alert.timestamp_source.as_deref(),
    ) {
        (Some(event_id), Some(source), Some(source_quality), Some(timestamp_source)) => {
            let provenance = canonical_with_provenance(
                &alert.rule_id,
                &alert.severity,
                alert.ts,
                alert.pid,
                alert.path.as_deref().unwrap_or(""),
                &alert.message,
                &AlertProvenance {
                    event_id,
                    source,
                    source_quality,
                    timestamp_source,
                },
            );
            Some(sign_hex(secret, &provenance))
        }
        _ => None,
    };
}

pub fn sign_hex(secret: &str, canonical: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(canonical.as_bytes());
    let bytes = mac.finalize().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time check of a hex HMAC-SHA256 over `canonical`.
///
/// Wrong length, non-hex digits, and a bad tag all return false.
pub fn verify_hex(secret: &str, canonical: &str, hex_mac: &str) -> bool {
    let Some(tag) = decode_hex(hex_mac) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(canonical.as_bytes());
    mac.verify_slice(&tag).is_ok()
}

fn decode_hex(hex_mac: &str) -> Option<[u8; 32]> {
    if hex_mac.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex_mac.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_hex_accepts_sign_hex_and_rejects_a_flipped_tag() {
        let secret = "test-secret";
        let canon = "v1|stop|1700000000|42";
        let good = sign_hex(secret, canon);
        assert!(verify_hex(secret, canon, &good));
        let mut flipped = good.clone().into_bytes();
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        let flipped = String::from_utf8(flipped).unwrap();
        assert!(!verify_hex(secret, canon, &flipped));
        assert!(!verify_hex(secret, canon, "abcd"));
        assert!(!verify_hex("other", canon, &good));
    }

    #[test]
    fn v2_canonical_payload_binds_provenance_fields() {
        let canonical = canonical_with_provenance(
            "agent_kirk_module_hide",
            "critical",
            1.23456,
            Some(42),
            "/evil.ko",
            "hidden",
            &AlertProvenance {
                event_id: "42-123456-1",
                source: "procfs",
                source_quality: "inferred",
                timestamp_source: "agent_emit_time",
            },
        );
        assert_eq!(
            canonical,
            "v2|agent_kirk_module_hide|critical|1.235|42|/evil.ko|hidden|42-123456-1|procfs|inferred|agent_emit_time"
        );
        let tag = sign_hex("secret", &canonical);
        assert!(verify_hex("secret", &canonical, &tag));
    }

    #[test]
    fn new_alert_signatures_preserve_legacy_and_bind_provenance() {
        let mut alert =
            crate::types::AgentAlert::new("agent_ebpf_connect", "critical", "connect", "test-host");
        sign_alert(&mut alert, "test-secret");
        let legacy = canonical(
            &alert.rule_id,
            &alert.severity,
            alert.ts,
            alert.pid,
            alert.path.as_deref().unwrap_or(""),
            &alert.message,
        );
        let provenance = canonical_with_provenance(
            &alert.rule_id,
            &alert.severity,
            alert.ts,
            alert.pid,
            alert.path.as_deref().unwrap_or(""),
            &alert.message,
            &AlertProvenance {
                event_id: alert.event_id.as_deref().unwrap(),
                source: alert.source.as_deref().unwrap(),
                source_quality: alert.source_quality.as_deref().unwrap(),
                timestamp_source: alert.timestamp_source.as_deref().unwrap(),
            },
        );
        assert!(verify_hex(
            "test-secret",
            &legacy,
            alert.hmac.as_deref().unwrap()
        ));
        assert!(verify_hex(
            "test-secret",
            &provenance,
            alert.hmac_v2.as_deref().unwrap()
        ));
    }
}
