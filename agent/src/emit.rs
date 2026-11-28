use crate::auth;
use crate::metrics::MetricsSample;
use crate::types::AgentAlert;
use std::fs;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Agent is the client: send_to(path) where guard has bound a Unix datagram socket.
pub struct Emitter {
    sock: UnixDatagram,
    sock_path: PathBuf,
    jsonl: Option<PathBuf>,
    hmac_secret: Option<String>,
}

impl Emitter {
    pub fn new(
        socket: &Path,
        jsonl: Option<&Path>,
        hmac_secret: Option<String>,
    ) -> io::Result<Self> {
        let sock = UnixDatagram::unbound()?;
        sock.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT))?;
        Ok(Self {
            sock,
            sock_path: socket.to_path_buf(),
            jsonl: jsonl.map(|p| p.to_path_buf()),
            hmac_secret,
        })
    }

    pub fn emit_alert(&self, alert: &AgentAlert) -> io::Result<()> {
        let mut alert = alert.clone();
        if let Some(secret) = &self.hmac_secret {
            auth::sign_alert(&mut alert, secret);
        }
        self.emit_line(
            &serde_json::to_string(&alert).map_err(io::Error::other)?,
            true,
        )
    }

    /// Guest pid snapshot for the guard (VMI cross-check). Not logged to jsonl.
    pub fn emit_pids(&self, host_id: &str, pids: &[u32]) -> io::Result<()> {
        let payload = serde_json::json!({
            "schema": "sysspectogram.pids.v1",
            "kind": "pids",
            "host_id": host_id,
            "ts": crate::types::now_unix(),
            "pids": pids,
        });
        self.emit_line(&payload.to_string(), false)
    }

    pub fn emit_metrics(&self, sample: &MetricsSample) -> io::Result<()> {
        self.emit_line(
            &serde_json::to_string(sample).map_err(io::Error::other)?,
            false,
        )
    }

    fn emit_line(&self, line: &str, mirror_jsonl: bool) -> io::Result<()> {
        let bytes = format!("{line}\n");
        let socket_result = self
            .sock
            .send_to(bytes.as_bytes(), &self.sock_path)
            .map(|_| ());
        if mirror_jsonl {
            if let Some(path) = &self.jsonl {
                use std::io::Write;
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let mut f = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)?;
                f.write_all(bytes.as_bytes())?;
            }
            println!("{line}");
        }
        socket_result
    }
}

/// Append one alert line. Does not touch the datagram socket or any lock the main loop holds.
pub fn append_jsonl(path: &Path, alert: &AgentAlert) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    use std::io::Write;
    let line = serde_json::to_string(alert).map_err(io::Error::other)?;
    writeln!(f, "{line}")?;
    Ok(())
}

/// Best-effort datagram write. Failure is ignored.
pub fn best_effort_socket(socket: &Path, line: &str) {
    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    if sock.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT)).is_err() {
        return;
    }
    let bytes = format!("{line}\n");
    let _ = sock.send_to(bytes.as_bytes(), socket);
}

#[cfg(test)]
mod tests {
    use super::{Emitter, SOCKET_WRITE_TIMEOUT};
    use crate::metrics::MetricsSample;
    use std::path::PathBuf;

    #[test]
    fn metrics_socket_failure_is_returned_to_caller() {
        let missing_socket = PathBuf::from(format!(
            "/tmp/sysspectogram-test-missing-{}-{}.sock",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let emitter = Emitter::new(&missing_socket, None, None).unwrap();
        let sample = MetricsSample {
            schema: "sysspectogram.metrics.v1".into(),
            kind: "metrics".into(),
            host_id: "test-host".into(),
            agent_instance_id: "test-instance".into(),
            ts: 1.0,
            cpu_percent: 0.0,
            mem_percent: 0.0,
            net_packets_sent_per_s: 0.0,
            net_packets_recv_per_s: 0.0,
            net_bytes_sent_per_s: 0.0,
            net_bytes_recv_per_s: 0.0,
            feature_order: Vec::new(),
            host_features: Default::default(),
            unavailable_features: Vec::new(),
            skipped_features: Vec::new(),
        };

        assert!(emitter.emit_metrics(&sample).is_err());
    }

    #[test]
    fn emitter_socket_has_bounded_write_time() {
        let missing_socket = PathBuf::from(format!(
            "/tmp/sysspectogram-test-timeout-{}-{}.sock",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let emitter = Emitter::new(&missing_socket, None, None).unwrap();
        assert_eq!(
            emitter.sock.write_timeout().unwrap(),
            Some(SOCKET_WRITE_TIMEOUT)
        );
    }
}
