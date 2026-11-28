//! Optional userspace network snapshot sensor built on Linux procfs.
//!
//! This is metadata-only and does not inspect packet contents. It is a
//! best-effort fallback: hidepid/permissions can prevent process attribution.

use crate::types::AgentAlert;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

const MAX_PROC_ENTRIES: usize = 4096;
const MAX_FDS_PER_PROCESS: usize = 256;
const MAX_TRACKED_CONNECTIONS: usize = 16_384;
const MAX_CONNECTIONS_PER_ALERT: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SocketRow {
    inode: u64,
    remote_ip: IpAddr,
    remote_port: u16,
    state: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConnectionKey {
    pid: u32,
    start_ticks: u64,
    inode: u64,
}

#[derive(Debug)]
struct ProcessInfo {
    pid: u32,
    start_ticks: u64,
    comm: String,
    exe: Option<String>,
}

#[derive(Debug)]
struct AttributedConnection {
    key: ConnectionKey,
    row: SocketRow,
    process: ProcessInfo,
}

pub struct NetworkSensor {
    proc_root: PathBuf,
    boot_id: Option<String>,
    initialized: bool,
    seen: HashSet<ConnectionKey>,
}

impl NetworkSensor {
    pub fn new() -> Self {
        Self::with_proc_root(PathBuf::from("/proc"))
    }

    fn with_proc_root(proc_root: PathBuf) -> Self {
        let boot_id = fs::read_to_string(proc_root.join("sys/kernel/random/boot_id"))
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|value| !value.is_empty() && value.len() <= 128);
        Self {
            proc_root,
            boot_id,
            initialized: false,
            seen: HashSet::new(),
        }
    }

    /// Sample established and in-progress TCP sockets. The first
    /// successful sample establishes a baseline and never emits a startup burst.
    pub fn sample(&mut self, host_id: &str) -> io::Result<Option<AgentAlert>> {
        let sockets = read_socket_rows(&self.proc_root)?;
        let by_inode: HashMap<u64, SocketRow> =
            sockets.into_iter().map(|row| (row.inode, row)).collect();
        let (attributed, dropped) = self.attribute_sockets(&by_inode);
        let mut current = Vec::new();
        let mut current_seen = HashSet::new();
        for row in &attributed {
            if current_seen.insert(row.key.clone()) {
                current.push(row.key.clone());
            }
        }
        if !self.initialized {
            self.initialized = true;
            self.replace_seen(current);
            return Ok(None);
        }

        let mut new_rows = Vec::new();
        let mut new_seen = HashSet::new();
        for row in attributed {
            if !self.seen.contains(&row.key) && new_seen.insert(row.key.clone()) {
                new_rows.push(row);
            }
        }
        self.replace_seen(current);
        if new_rows.is_empty() {
            return Ok(None);
        }

        let connection_rows_omitted = new_rows.len().saturating_sub(MAX_CONNECTIONS_PER_ALERT);
        let mut connections = Vec::new();
        for row in new_rows.iter().take(MAX_CONNECTIONS_PER_ALERT) {
            let mut item = Map::new();
            item.insert("pid".into(), json!(row.process.pid));
            item.insert(
                "process_start_time_ticks".into(),
                json!(row.process.start_ticks),
            );
            if let Some(boot_id) = &self.boot_id {
                item.insert("boot_id".into(), json!(boot_id));
            }
            item.insert("comm".into(), json!(row.process.comm));
            if let Some(exe) = &row.process.exe {
                item.insert("exe".into(), json!(exe));
            }
            item.insert("remote_ip".into(), json!(row.row.remote_ip.to_string()));
            item.insert("remote_port".into(), json!(row.row.remote_port));
            item.insert(
                "state".into(),
                json!(if row.row.state == 0x02 {
                    "syn_sent"
                } else {
                    "established"
                }),
            );
            item.insert(
                "direction".into(),
                json!(if row.row.state == 0x02 {
                    "outbound"
                } else {
                    "unknown"
                }),
            );
            connections.push(Value::Object(item));
        }

        let mut alert = AgentAlert::new(
            "agent_network_snapshot",
            "low",
            format!(
                "{} new TCP connection(s) observed; direction is known only for SYN_SENT",
                new_rows.len()
            ),
            host_id,
        );
        alert.extras = Some(json!({
            "connections": connections,
            "observed": new_rows.len(),
            "dropped": connection_rows_omitted,
            "scan_dropped": dropped,
            "connection_rows_omitted": connection_rows_omitted,
            "process_attribution": "procfs_inode",
        }));
        Ok(Some(alert))
    }

    fn attribute_sockets(
        &self,
        by_inode: &HashMap<u64, SocketRow>,
    ) -> (Vec<AttributedConnection>, usize) {
        let mut pids = match fs::read_dir(&self.proc_root) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().to_string_lossy().parse::<u32>().ok())
                .collect::<Vec<_>>(),
            Err(_) => return (Vec::new(), by_inode.len()),
        };
        pids.sort_unstable();
        let mut dropped = pids.len().saturating_sub(MAX_PROC_ENTRIES);
        pids.truncate(MAX_PROC_ENTRIES);
        let mut out = Vec::new();
        'processes: for pid in pids {
            let process_dir = self.proc_root.join(pid.to_string());
            let Some(process) = read_process_info(&process_dir, pid) else {
                continue;
            };
            let Ok(entries) = fs::read_dir(process_dir.join("fd")) else {
                continue;
            };
            for (scanned, entry) in entries.filter_map(Result::ok).enumerate() {
                if scanned >= MAX_FDS_PER_PROCESS {
                    dropped = dropped.saturating_add(1);
                    break;
                }
                let Ok(link) = fs::read_link(entry.path()) else {
                    continue;
                };
                let text = link.to_string_lossy();
                let Some(inode) = text
                    .strip_prefix("socket:[")
                    .and_then(|value| value.strip_suffix(']'))
                    .and_then(|value| value.parse::<u64>().ok())
                else {
                    continue;
                };
                let Some(row) = by_inode.get(&inode) else {
                    continue;
                };
                if out.len() >= MAX_TRACKED_CONNECTIONS {
                    dropped = dropped.saturating_add(1);
                    break 'processes;
                }
                let key = ConnectionKey {
                    pid,
                    start_ticks: process.start_ticks,
                    inode,
                };
                out.push(AttributedConnection {
                    key,
                    row: row.clone(),
                    process: ProcessInfo {
                        pid,
                        start_ticks: process.start_ticks,
                        comm: process.comm.clone(),
                        exe: process.exe.clone(),
                    },
                });
            }
        }
        (out, dropped)
    }

    fn replace_seen(&mut self, current: Vec<ConnectionKey>) {
        self.seen.clear();
        for key in current {
            if self.seen.len() >= MAX_TRACKED_CONNECTIONS {
                break;
            }
            self.seen.insert(key);
        }
    }
}

fn read_socket_rows(proc_root: &Path) -> io::Result<Vec<SocketRow>> {
    let mut rows = Vec::new();
    let mut read_any = false;
    for (name, ipv6) in [("net/tcp", false), ("net/tcp6", true)] {
        match fs::read_to_string(proc_root.join(name)) {
            Ok(text) => {
                read_any = true;
                rows.extend(parse_tcp_table(&text, ipv6));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if !read_any {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no procfs TCP tables",
        ));
    }
    Ok(rows)
}

fn parse_tcp_table(text: &str, ipv6: bool) -> Vec<SocketRow> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 {
            continue;
        }
        let Ok(state) = u8::from_str_radix(fields[3], 16) else {
            continue;
        };
        if state != 0x01 && state != 0x02 {
            continue;
        }
        let Some((ip_hex, port_hex)) = fields[2].split_once(':') else {
            continue;
        };
        let Some(remote_ip) = decode_ip(ip_hex, ipv6) else {
            continue;
        };
        if remote_ip.is_loopback() || remote_ip.is_unspecified() || remote_ip.is_multicast() {
            continue;
        }
        let Ok(remote_port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        if rows.len() < MAX_TRACKED_CONNECTIONS {
            rows.push(SocketRow {
                inode,
                remote_ip,
                remote_port,
                state,
            });
        }
    }
    rows
}

fn decode_ip(hex: &str, ipv6: bool) -> Option<IpAddr> {
    if ipv6 {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        let (words, _) = hex.as_bytes().as_chunks::<8>();
        for (index, part) in words.iter().enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(part).ok()?, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        if hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(hex, 16).ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(word.to_le_bytes())))
    }
}

fn read_process_info(process_dir: &Path, pid: u32) -> Option<ProcessInfo> {
    let raw_stat = fs::read_to_string(process_dir.join("stat")).ok()?;
    let close = raw_stat.rfind(')')?;
    let tail = raw_stat
        .get(close + 1..)?
        .split_whitespace()
        .collect::<Vec<_>>();
    let start_ticks = tail.get(19)?.parse::<u64>().ok()?;
    let comm = fs::read_to_string(process_dir.join("comm"))
        .ok()
        .map(|value| value.trim().chars().take(128).collect::<String>())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("pid-{pid}"));
    let exe = fs::read_link(process_dir.join("exe"))
        .ok()
        .map(|value| value.to_string_lossy().chars().take(1024).collect());
    Some(ProcessInfo {
        pid,
        start_ticks,
        comm,
        exe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_tcp_rows_and_filters_local_and_listen_states() {
        let table = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n\
             0: 0100007F:1F90 08080808:01BB 01 0:0 00:0 0 1000 0 42\n\
             1: 00000000:1F90 00000000:0000 0A 0:0 00:0 0 1000 0 43\n\
             2: 0100007F:1F90 0100007F:0050 01 0:0 00:0 0 1000 0 44\n\
             3: 0100007F:1F90 08080808:01BB 02 0:0 00:0 0 1000 0 45";
        let rows = parse_tcp_table(table, false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].remote_ip, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(rows[0].remote_port, 443);
        assert_eq!(rows[0].inode, 42);
        assert_eq!(rows[1].state, 0x02);
    }

    #[test]
    fn decodes_ipv6_little_endian_words() {
        let ip = decode_ip("00000000000000000000000001000000", true).unwrap();
        assert_eq!(ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
        let external = decode_ip("B80D0120000000000000000001000000", true).unwrap();
        assert_eq!(external, "2001:db8::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn malformed_proc_rows_are_ignored() {
        assert!(parse_tcp_table("bad row\n0: bad", false).is_empty());
        assert!(decode_ip("not-an-ip", false).is_none());
    }

    #[test]
    fn procfs_snapshot_attributes_only_new_sockets_and_keeps_process_identity() {
        let root = std::env::temp_dir().join(format!(
            "sysspectogram-network-fixture-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("net")).unwrap();
        fs::create_dir_all(root.join("sys/kernel/random")).unwrap();
        fs::write(
            root.join("sys/kernel/random/boot_id"),
            "boot-network-fixture\n",
        )
        .unwrap();
        let process = root.join("4242");
        fs::create_dir_all(process.join("fd")).unwrap();
        fs::write(process.join("comm"), "fixture-worker\n").unwrap();
        fs::write(
            process.join("stat"),
            format!("4242 (fixture worker) S {} 1000", vec!["0"; 18].join(" ")),
        )
        .unwrap();
        std::os::unix::fs::symlink("/usr/bin/fixture-worker", process.join("exe")).unwrap();
        std::os::unix::fs::symlink("socket:[42]", process.join("fd/3")).unwrap();
        let row =
            |inode: u64| format!("0: 0100007F:1F90 08080808:01BB 01 0:0 00:0 0 1000 0 {inode}");
        fs::write(root.join("net/tcp"), format!("header\n{}\n", row(42))).unwrap();

        let mut sensor = NetworkSensor::with_proc_root(root.clone());
        assert!(sensor.sample("host-a").unwrap().is_none());
        assert!(sensor.sample("host-a").unwrap().is_none());
        std::os::unix::fs::symlink("socket:[43]", process.join("fd/4")).unwrap();
        std::os::unix::fs::symlink("socket:[43]", process.join("fd/5")).unwrap();
        fs::write(
            root.join("net/tcp"),
            format!("header\n{}\n{}\n", row(42), row(43)),
        )
        .unwrap();
        let alert = sensor.sample("host-a").unwrap().unwrap();
        assert_eq!(alert.rule_id, "agent_network_snapshot");
        let connection = &alert.extras.as_ref().unwrap()["connections"][0];
        assert_eq!(connection["pid"], 4242);
        assert_eq!(connection["process_start_time_ticks"], 1000);
        assert_eq!(connection["boot_id"], "boot-network-fixture");
        assert_eq!(connection["remote_ip"], "8.8.8.8");
        assert_eq!(connection["remote_port"], 443);
        assert_eq!(connection["comm"], "fixture-worker");
        assert_eq!(alert.extras.as_ref().unwrap()["observed"], 1);
        assert_eq!(connection["direction"], "unknown");
        assert!(alert
            .message
            .contains("direction is known only for SYN_SENT"));
        let _ = fs::remove_dir_all(root);
    }
}
