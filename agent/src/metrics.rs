//! Lightweight host metrics from /proc (Phase 2 hot path).

use crate::types::now_unix;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSample {
    pub schema: String,
    pub kind: String,
    pub host_id: String,
    pub agent_instance_id: String,
    pub ts: f64,
    pub cpu_percent: f64,
    pub mem_percent: f64,
    pub net_packets_sent_per_s: f64,
    pub net_packets_recv_per_s: f64,
    pub net_bytes_sent_per_s: f64,
    pub net_bytes_recv_per_s: f64,
    #[serde(default)]
    pub feature_order: Vec<String>,
    #[serde(default)]
    pub host_features: BTreeMap<String, Option<f64>>,
    #[serde(default)]
    pub unavailable_features: Vec<String>,
    #[serde(default)]
    pub skipped_features: Vec<String>,
}

const FEATURE_ORDER: [&str; 36] = [
    "cpu_percent",
    "cpu_core_0",
    "cpu_core_1",
    "cpu_core_2",
    "cpu_core_3",
    "cpu_core_4",
    "cpu_core_5",
    "cpu_core_6",
    "cpu_core_7",
    "cpu_core_8",
    "cpu_core_9",
    "cpu_core_10",
    "cpu_core_11",
    "cpu_core_12",
    "cpu_core_13",
    "cpu_core_14",
    "cpu_core_15",
    "ctx_switches_per_s",
    "interrupts_per_s",
    "soft_interrupts_per_s",
    "syscalls_per_s",
    "mem_percent",
    "swap_percent",
    "pgfault_per_s",
    "pgmajfault_per_s",
    "net_bytes_sent_per_s",
    "net_bytes_recv_per_s",
    "net_packets_sent_per_s",
    "net_packets_recv_per_s",
    "sock_established",
    "sock_listen",
    "disk_read_bytes_per_s",
    "disk_write_bytes_per_s",
    "disk_read_count_per_s",
    "disk_write_count_per_s",
    "gpu_util_percent",
];

const OPTIONAL_FEATURE_ORDER: [&str; 1] = ["gpu_mem_percent"];

#[derive(Debug, Clone, Default)]
struct ProcStatSnapshot {
    cpu: Option<(u64, u64)>,
    cores: BTreeMap<usize, (u64, u64)>,
    counters: HashMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiskCounters {
    reads: u64,
    writes: u64,
    read_bytes: u64,
    write_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetCounters {
    rx_bytes: u64,
    rx_packets: u64,
    tx_bytes: u64,
    tx_packets: u64,
}

const DEFAULT_HISTORY_CAPACITY: usize = 60;
const MAX_HISTORY_CAPACITY: usize = 300;

#[derive(Debug, Clone)]
struct MetricsHistory {
    capacity: usize,
    samples: VecDeque<MetricsSample>,
}

impl MetricsHistory {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, MAX_HISTORY_CAPACITY),
            samples: VecDeque::with_capacity(capacity.clamp(1, MAX_HISTORY_CAPACITY)),
        }
    }

    fn push(&mut self, sample: MetricsSample) {
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }
}

pub struct MetricsSampler {
    host_id: String,
    agent_instance_id: String,
    history: MetricsHistory,
    prev_cpu: Option<(u64, u64, Instant)>,
    prev_net: Option<(HashMap<String, NetCounters>, Instant)>,
    prev_extended: Option<(ProcStatSnapshot, HashMap<String, u64>, Instant)>,
    sample_count: u64,
    cached_tcp: Option<(u64, u64)>,
    prev_disk: Option<(HashMap<String, DiskCounters>, Instant)>,
}

impl MetricsSampler {
    pub fn new(host_id: String) -> Self {
        Self::with_history_capacity(host_id, DEFAULT_HISTORY_CAPACITY)
    }

    pub fn with_history_capacity(host_id: String, history_capacity: usize) -> Self {
        let started_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        Self {
            host_id,
            agent_instance_id: format!("{}-{started_ns}", std::process::id()),
            history: MetricsHistory::new(history_capacity),
            prev_cpu: None,
            prev_net: None,
            prev_extended: None,
            sample_count: 0,
            cached_tcp: None,
            prev_disk: None,
        }
    }

    pub fn sample(&mut self) -> io::Result<MetricsSample> {
        // Read and validate every source before advancing any baseline. A partial
        // procfs failure must not make the next rate look like a one-tick delta.
        let cpu_text = fs::read_to_string("/proc/stat")?;
        let mem_text = fs::read_to_string("/proc/meminfo")?;
        let net_text = fs::read_to_string("/proc/net/dev")?;
        let disk = read_disk_counters();
        let stat = parse_extended_stat(&cpu_text).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid extended /proc/stat")
        })?;
        let vmstat = fs::read_to_string("/proc/vmstat")
            .ok()
            .and_then(|text| parse_vmstat(&text));
        let refresh_tcp = self.sample_count.is_multiple_of(5);
        let tcp = if refresh_tcp {
            self.cached_tcp = read_tcp_states();
            self.cached_tcp
        } else {
            self.cached_tcp
        };
        let (idle, total) = parse_cpu_counters(&cpu_text).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid /proc/stat cpu row")
        })?;
        let mem = parse_mem_percent(&mem_text)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid /proc/meminfo"))?;
        let net = parse_net_interfaces(&net_text)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid /proc/net/dev"))?;
        let now = Instant::now();
        let cpu = self
            .prev_cpu
            .map_or(0.0, |(prev_idle, prev_total, prev_at)| {
                cpu_percent(
                    idle,
                    total,
                    prev_idle,
                    prev_total,
                    now.duration_since(prev_at).as_secs_f64(),
                )
            });
        let (ps, pr, bs, br) =
            self.prev_net
                .as_ref()
                .map_or((0.0, 0.0, 0.0, 0.0), |(previous, prev_at)| {
                    net_rates(&net, previous, now.duration_since(*prev_at).as_secs_f64())
                });
        let disk_rates = disk.as_ref().and_then(|current| {
            self.prev_disk.as_ref().map(|(previous, prev_at)| {
                disk_rates(
                    current,
                    previous,
                    now.duration_since(*prev_at).as_secs_f64(),
                )
            })
        });
        let mut features: BTreeMap<String, Option<f64>> = FEATURE_ORDER
            .iter()
            .chain(OPTIONAL_FEATURE_ORDER.iter())
            .map(|name| ((*name).to_string(), None))
            .collect();
        features.insert("cpu_percent".into(), Some(cpu));
        features.insert("mem_percent".into(), Some(mem));
        features.insert("net_packets_sent_per_s".into(), Some(ps));
        features.insert("net_packets_recv_per_s".into(), Some(pr));
        features.insert("net_bytes_sent_per_s".into(), Some(bs));
        features.insert("net_bytes_recv_per_s".into(), Some(br));
        if !stat.cores.is_empty() {
            for index in 0..16 {
                let value = stat.cores.get(&index).and_then(|(idle_now, total_now)| {
                    self.prev_extended
                        .as_ref()
                        .and_then(|(previous, _, previous_at)| {
                            previous
                                .cores
                                .get(&index)
                                .map(|(idle_before, total_before)| {
                                    cpu_percent(
                                        *idle_now,
                                        *total_now,
                                        *idle_before,
                                        *total_before,
                                        now.duration_since(*previous_at).as_secs_f64(),
                                    )
                                })
                        })
                });
                let padded = (!stat.cores.contains_key(&index)).then_some(0.0);
                features.insert(format!("cpu_core_{index}"), value.or(padded));
            }
        }
        if let Some((previous, previous_vm, previous_at)) = self.prev_extended.as_ref() {
            let elapsed = now.duration_since(*previous_at).as_secs_f64();
            for (feature, rate) in proc_counter_rates(&stat, previous, elapsed) {
                features.insert(feature, rate);
            }
            if let Some((current_faults, current_major)) = vmstat {
                if let (Some(before_faults), Some(before_major)) =
                    (previous_vm.get("pgfault"), previous_vm.get("pgmajfault"))
                {
                    features.insert(
                        "pgfault_per_s".into(),
                        counter_rate(current_faults, *before_faults, elapsed),
                    );
                    features.insert(
                        "pgmajfault_per_s".into(),
                        counter_rate(current_major, *before_major, elapsed),
                    );
                }
            }
        }
        if let Some(swap) = parse_swap_percent(&mem_text) {
            features.insert("swap_percent".into(), Some(swap));
        }
        if let Some((established, listen)) = tcp {
            features.insert("sock_established".into(), Some(established as f64));
            features.insert("sock_listen".into(), Some(listen as f64));
        }
        if let Some((read_bytes, write_bytes, read_count, write_count)) = disk_rates {
            features.insert("disk_read_bytes_per_s".into(), read_bytes);
            features.insert("disk_write_bytes_per_s".into(), write_bytes);
            features.insert("disk_read_count_per_s".into(), read_count);
            features.insert("disk_write_count_per_s".into(), write_count);
        }
        let skipped_features = skipped_tcp_features(refresh_tcp, tcp.is_some());
        let unavailable_features = FEATURE_ORDER
            .iter()
            .chain(OPTIONAL_FEATURE_ORDER.iter())
            .filter_map(|name| {
                features
                    .get(*name)
                    .is_some_and(Option::is_none)
                    .then_some((*name).to_string())
            })
            .collect();
        self.prev_cpu = Some((idle, total, now));
        self.prev_net = Some((net, now));
        if let Some(disk) = disk {
            self.prev_disk = Some((disk, now));
        }
        self.prev_extended = Some((
            stat,
            vmstat
                .map(|(faults, major)| {
                    HashMap::from([("pgfault".into(), faults), ("pgmajfault".into(), major)])
                })
                .unwrap_or_default(),
            now,
        ));
        self.sample_count = self.sample_count.saturating_add(1);
        let sample = MetricsSample {
            schema: "sysspectogram.metrics.v1".into(),
            kind: "metrics".into(),
            host_id: self.host_id.clone(),
            agent_instance_id: self.agent_instance_id.clone(),
            ts: now_unix(),
            cpu_percent: cpu,
            mem_percent: mem,
            net_packets_sent_per_s: ps,
            net_packets_recv_per_s: pr,
            net_bytes_sent_per_s: bs,
            net_bytes_recv_per_s: br,
            feature_order: FEATURE_ORDER
                .iter()
                .chain(OPTIONAL_FEATURE_ORDER.iter())
                .map(|name| (*name).into())
                .collect(),
            host_features: features,
            unavailable_features,
            skipped_features,
        };
        self.history.push(sample.clone());
        Ok(sample)
    }
}

fn cpu_percent(
    idle: u64,
    total: u64,
    prev_idle: u64,
    prev_total: u64,
    elapsed_seconds: f64,
) -> f64 {
    match (
        counter_rate(idle, prev_idle, elapsed_seconds),
        counter_rate(total, prev_total, elapsed_seconds),
    ) {
        (Some(idle_rate), Some(total_rate)) if total_rate > 0.0 => {
            ((total_rate - idle_rate) / total_rate * 100.0).clamp(0.0, 100.0)
        }
        _ => 0.0,
    }
}

fn counter_rate(current: u64, previous: u64, elapsed_seconds: f64) -> Option<f64> {
    if !elapsed_seconds.is_finite() || elapsed_seconds <= 0.0 || current < previous {
        return None;
    }
    Some((current - previous) as f64 / elapsed_seconds)
}

fn parse_cpu_counters(text: &str) -> Option<(u64, u64)> {
    let mut fields = text.lines().next()?.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let parts: Vec<u64> = fields.map(str::parse).collect::<Result<_, _>>().ok()?;
    if parts.len() < 4 {
        return None;
    }
    let idle = parts[3].saturating_add(parts.get(4).copied().unwrap_or(0));
    // guest and guest_nice are already included in user and nice.
    let total = parts
        .iter()
        .take(8)
        .copied()
        .fold(0u64, u64::saturating_add);
    Some((idle, total))
}

fn parse_extended_stat(text: &str) -> Option<ProcStatSnapshot> {
    let mut snapshot = ProcStatSnapshot::default();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let name = fields.next()?;
        match name {
            "cpu" => snapshot.cpu = parse_cpu_fields(fields.clone()),
            "ctxt" | "intr" | "softirq" => {
                let value = fields.next()?.parse::<u64>().ok()?;
                snapshot.counters.insert(name.to_string(), value);
            }
            _ if name.starts_with("cpu") && name[3..].parse::<usize>().is_ok() => {
                let index = name[3..].parse::<usize>().ok()?;
                let counters = parse_cpu_fields(fields)?;
                if snapshot.cores.insert(index, counters).is_some() {
                    return None;
                }
            }
            _ => {}
        }
    }
    snapshot.cpu?;
    Some(snapshot)
}

fn proc_counter_rates(
    current: &ProcStatSnapshot,
    previous: &ProcStatSnapshot,
    elapsed_seconds: f64,
) -> BTreeMap<String, Option<f64>> {
    [
        ("ctxt", "ctx_switches_per_s"),
        ("intr", "interrupts_per_s"),
        ("softirq", "soft_interrupts_per_s"),
    ]
    .into_iter()
    .map(|(counter, feature)| {
        let rate = current
            .counters
            .get(counter)
            .zip(previous.counters.get(counter))
            .and_then(|(now, before)| counter_rate(*now, *before, elapsed_seconds));
        (feature.to_string(), rate)
    })
    .collect()
}

fn parse_cpu_fields(fields: std::str::SplitWhitespace<'_>) -> Option<(u64, u64)> {
    let values: Vec<u64> = fields.map(str::parse).collect::<Result<_, _>>().ok()?;
    if values.len() < 4 {
        return None;
    }
    let idle = values[3].saturating_add(values.get(4).copied().unwrap_or(0));
    let total = values
        .iter()
        .take(8)
        .copied()
        .fold(0u64, u64::saturating_add);
    Some((idle, total))
}

fn parse_swap_percent(text: &str) -> Option<f64> {
    let (mut total, mut free) = (None, None);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("SwapTotal:") {
            total = parse_kb(rest);
        } else if let Some(rest) = line.strip_prefix("SwapFree:") {
            free = parse_kb(rest);
        }
    }
    let total = total?;
    let free = free?;
    Some(if total == 0 {
        0.0
    } else {
        (total.saturating_sub(free) as f64 / total as f64) * 100.0
    })
}

fn parse_vmstat(text: &str) -> Option<(u64, u64)> {
    let (mut faults, mut major) = (None, None);
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        match fields.next()? {
            "pgfault" => faults = Some(fields.next()?.parse::<u64>().ok()?),
            "pgmajfault" => major = Some(fields.next()?.parse::<u64>().ok()?),
            _ => {}
        }
    }
    Some((faults?, major?))
}

fn skipped_tcp_features(refresh_tcp: bool, tcp_available: bool) -> Vec<String> {
    if !refresh_tcp && tcp_available {
        vec!["sock_established".into(), "sock_listen".into()]
    } else {
        Vec::new()
    }
}

fn parse_tcp_states(text: &str) -> Option<(u64, u64)> {
    let mut established = 0u64;
    let mut listen = 0u64;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        match fields[3] {
            "01" => established = established.saturating_add(1),
            "0A" => listen = listen.saturating_add(1),
            _ => {}
        }
    }
    Some((established, listen))
}

fn parse_diskstats(
    text: &str,
    root_devices: &std::collections::HashSet<String>,
) -> Option<HashMap<String, DiskCounters>> {
    let mut disks = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            return None;
        }
        let (name, reads, sectors_read, writes, sectors_written) = match fields.len() {
            15 => (
                fields[3],
                fields[2].parse::<u64>().ok()?,
                fields[5].parse::<u64>().ok()?,
                fields[7].parse::<u64>().ok()?,
                fields[9].parse::<u64>().ok()?,
            ),
            14 | 18.. => (
                fields[2],
                fields[3].parse::<u64>().ok()?,
                fields[5].parse::<u64>().ok()?,
                fields[7].parse::<u64>().ok()?,
                fields[9].parse::<u64>().ok()?,
            ),
            7 => (
                fields[2],
                fields[3].parse::<u64>().ok()?,
                fields[4].parse::<u64>().ok()?,
                fields[5].parse::<u64>().ok()?,
                fields[6].parse::<u64>().ok()?,
            ),
            _ => return None,
        };
        if !root_devices.contains(name) {
            continue;
        }
        let counters = DiskCounters {
            reads,
            writes,
            read_bytes: sectors_read.saturating_mul(512),
            write_bytes: sectors_written.saturating_mul(512),
        };
        if disks.insert(name.to_string(), counters).is_some() {
            return None;
        }
    }
    Some(disks)
}

fn root_block_devices() -> Option<std::collections::HashSet<String>> {
    fs::read_dir("/sys/block").ok().map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect()
    })
}

fn read_disk_counters() -> Option<HashMap<String, DiskCounters>> {
    let devices = root_block_devices()?;
    let text = fs::read_to_string("/proc/diskstats").ok()?;
    parse_diskstats(&text, &devices)
}

fn disk_rates(
    current: &HashMap<String, DiskCounters>,
    previous: &HashMap<String, DiskCounters>,
    elapsed_seconds: f64,
) -> (Option<f64>, Option<f64>, Option<f64>, Option<f64>) {
    let mut totals = (0.0, 0.0, 0.0, 0.0);
    let mut observed = (false, false, false, false);
    for (name, now) in current {
        let Some(before) = previous.get(name) else {
            continue;
        };
        if let Some(rate) = counter_rate(now.read_bytes, before.read_bytes, elapsed_seconds) {
            totals.0 += rate;
            observed.0 = true;
        }
        if let Some(rate) = counter_rate(now.write_bytes, before.write_bytes, elapsed_seconds) {
            totals.1 += rate;
            observed.1 = true;
        }
        if let Some(rate) = counter_rate(now.reads, before.reads, elapsed_seconds) {
            totals.2 += rate;
            observed.2 = true;
        }
        if let Some(rate) = counter_rate(now.writes, before.writes, elapsed_seconds) {
            totals.3 += rate;
            observed.3 = true;
        }
    }
    (
        observed.0.then_some(totals.0),
        observed.1.then_some(totals.1),
        observed.2.then_some(totals.2),
        observed.3.then_some(totals.3),
    )
}

fn read_tcp_states() -> Option<(u64, u64)> {
    let mut total = (0u64, 0u64);
    let mut found = false;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let counts = parse_tcp_states(&text)?;
        total.0 = total.0.saturating_add(counts.0);
        total.1 = total.1.saturating_add(counts.1);
        found = true;
    }
    found.then_some(total)
}

fn parse_mem_percent(text: &str) -> Option<f64> {
    let mut total = None;
    let mut avail = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = parse_kb(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = parse_kb(rest);
        }
    }
    let total = total.filter(|value| *value > 0)?;
    let avail = avail?;
    Some((total.saturating_sub(avail) as f64 / total as f64) * 100.0)
}

fn parse_kb(s: &str) -> Option<u64> {
    s.split_whitespace().next()?.parse().ok()
}

fn parse_net_interfaces(text: &str) -> Option<HashMap<String, NetCounters>> {
    let mut interfaces = HashMap::new();
    for line in text.lines().skip(2) {
        let line = line.trim();
        let Some((iface, rest)) = line.rsplit_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface.is_empty() {
            return None;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        if cols.len() < 10 {
            return None;
        }
        let counters = NetCounters {
            rx_bytes: cols[0],
            rx_packets: cols[1],
            tx_bytes: cols[8],
            tx_packets: cols[9],
        };
        if interfaces.insert(iface.to_string(), counters).is_some() {
            return None;
        }
    }
    (!interfaces.is_empty()).then_some(interfaces)
}

fn net_rates(
    current: &HashMap<String, NetCounters>,
    previous: &HashMap<String, NetCounters>,
    elapsed_seconds: f64,
) -> (f64, f64, f64, f64) {
    let mut totals = (0.0, 0.0, 0.0, 0.0);
    for (iface, now) in current {
        let Some(before) = previous.get(iface) else {
            continue;
        };
        totals.0 += counter_rate(now.tx_packets, before.tx_packets, elapsed_seconds).unwrap_or(0.0);
        totals.1 += counter_rate(now.rx_packets, before.rx_packets, elapsed_seconds).unwrap_or(0.0);
        totals.2 += counter_rate(now.tx_bytes, before.tx_bytes, elapsed_seconds).unwrap_or(0.0);
        totals.3 += counter_rate(now.rx_bytes, before.rx_bytes, elapsed_seconds).unwrap_or(0.0);
    }
    totals
}

/// Process ids currently visible in /proc (guest view for the VMI cross-check).
pub fn list_pids() -> io::Result<Vec<u32>> {
    let mut out = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(pid) = name.parse::<u32>() {
                out.push(pid);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        counter_rate, cpu_percent, net_rates, parse_cpu_counters, parse_mem_percent,
        parse_net_interfaces, NetCounters,
    };
    use serde::Deserialize;
    use std::collections::{BTreeMap, HashMap};

    #[derive(Deserialize)]
    struct Fixture {
        current: u64,
        previous: u64,
        elapsed_seconds: f64,
        expected: Option<f64>,
    }

    #[test]
    fn counter_rates_match_shared_fixture() {
        let fixtures: Vec<Fixture> =
            serde_json::from_str(include_str!("../../tests/fixtures/telemetry_rates.json"))
                .expect("shared telemetry fixture is valid JSON");

        for fixture in fixtures {
            assert_eq!(
                counter_rate(fixture.current, fixture.previous, fixture.elapsed_seconds),
                fixture.expected
            );
        }
    }

    #[test]
    fn malformed_cpu_line_is_unavailable_instead_of_a_zero_sample() {
        assert_eq!(parse_cpu_counters("cpu 1 2 nope 4"), None);
        assert_eq!(parse_cpu_counters("intr 1 2 3 4"), None);
    }

    #[test]
    fn extended_procfs_counters_and_swap_are_parsed_as_named_features() {
        let stat = "cpu 1 2 3 4 5 6 7 8 9 10\ncpu0 1 2 3 4 5 6 7 8 9 10\nctxt 42\nintr 100 1 2\nsoftirq 50 1 2\n";
        let values = super::parse_extended_stat(stat).unwrap();
        assert_eq!(values.counters.get("ctxt"), Some(&42));
        assert_eq!(values.counters.get("intr"), Some(&100));
        assert_eq!(values.counters.get("softirq"), Some(&50));
        assert_eq!(values.cores.get(&0), Some(&(9, 36)));

        let mem = "MemTotal: 1000 kB\nMemAvailable: 600 kB\nSwapTotal: 200 kB\nSwapFree: 50 kB\n";
        assert_eq!(super::parse_swap_percent(mem), Some(75.0));
        assert_eq!(
            super::parse_swap_percent("SwapTotal: 0 kB\nSwapFree: 0 kB\n"),
            Some(0.0)
        );
    }

    #[test]
    fn procfs_per_core_counters_are_associated_by_cpu_number() {
        let stat = "cpu 1 2 3 4\ncpu1 10 0 0 10\ncpu0 1 0 0 9\n";
        let parsed = super::parse_extended_stat(stat).unwrap();
        assert_eq!(parsed.cores.get(&0), Some(&(9, 10)));
        assert_eq!(parsed.cores.get(&1), Some(&(10, 20)));
    }

    #[test]
    fn proc_stat_counters_map_to_python_rate_feature_names() {
        let previous =
            super::parse_extended_stat("cpu 1 0 1 10\nctxt 100\nintr 200\nsoftirq 300\n").unwrap();
        let current =
            super::parse_extended_stat("cpu 1 0 1 10\nctxt 140\nintr 260\nsoftirq 330\n").unwrap();
        let rates = super::proc_counter_rates(&current, &previous, 2.0);
        assert_eq!(rates.get("ctx_switches_per_s"), Some(&Some(20.0)));
        assert_eq!(rates.get("interrupts_per_s"), Some(&Some(30.0)));
        assert_eq!(rates.get("soft_interrupts_per_s"), Some(&Some(15.0)));
    }

    #[test]
    fn vmstat_and_socket_parsers_preserve_unavailable_sources() {
        assert_eq!(
            super::parse_vmstat("pgfault 100\npgmajfault 5\n"),
            Some((100, 5))
        );
        assert_eq!(super::parse_vmstat("pgfault nope\n"), None);
        assert_eq!(
            super::parse_tcp_states("header\na b c 01\na b c 0A\na b c 02\n"),
            Some((1, 1))
        );
    }

    #[test]
    fn diskstats_parser_matches_psutil_root_device_filter_and_sector_units() {
        let text = "8 0 sda 10 0 20 1 30 0 40 1 0 0 0 0 0 0 0 0\n8 1 sda1 3 9 4 12\n259 0 nvme0n1 5 0 6 1 7 0 8 1 0 0 0 0 0 0 0 0\n";
        let roots = std::collections::HashSet::from(["sda".to_string(), "nvme0n1".to_string()]);
        let disks = super::parse_diskstats(text, &roots).unwrap();
        assert_eq!(disks.len(), 2);
        assert_eq!(disks["sda"].read_bytes, 20 * 512);
        assert_eq!(disks["sda"].write_bytes, 40 * 512);
        assert_eq!(disks["sda"].reads, 10);
        assert_eq!(disks["sda"].writes, 30);
        assert!(!disks.contains_key("sda1"));
    }

    #[test]
    fn disk_rates_ignore_new_devices_and_untrustworthy_counter_resets() {
        let previous = HashMap::from([(
            "sda".into(),
            super::DiskCounters {
                reads: 10,
                writes: 20,
                read_bytes: 1000,
                write_bytes: 2000,
            },
        )]);
        let current = HashMap::from([
            (
                "sda".into(),
                super::DiskCounters {
                    reads: 14,
                    writes: 22,
                    read_bytes: 1800,
                    write_bytes: 2600,
                },
            ),
            (
                "new".into(),
                super::DiskCounters {
                    reads: 9000,
                    writes: 8000,
                    read_bytes: 7000,
                    write_bytes: 6000,
                },
            ),
        ]);
        assert_eq!(
            super::disk_rates(&current, &previous, 2.0),
            (Some(400.0), Some(300.0), Some(2.0), Some(1.0))
        );
        let reset = HashMap::from([(
            "sda".into(),
            super::DiskCounters {
                reads: 1,
                writes: 1,
                read_bytes: 1,
                write_bytes: 1,
            },
        )]);
        assert_eq!(
            super::disk_rates(&reset, &previous, 2.0),
            (None, None, None, None)
        );
    }

    #[test]
    fn incomplete_memory_data_is_unavailable_instead_of_zero() {
        assert_eq!(parse_mem_percent("MemTotal: 100 kB\n"), None);
        assert_eq!(parse_mem_percent("MemAvailable: 50 kB\n"), None);
    }

    #[test]
    fn cpu_guest_counters_are_not_double_counted_in_total() {
        assert_eq!(
            parse_cpu_counters("cpu 10 2 3 40 5 6 7 8 100 200"),
            Some((45, 81))
        );
    }

    #[test]
    fn cpu_rates_use_actual_elapsed_time_and_reject_counter_resets() {
        assert_eq!(cpu_percent(100, 200, 50, 100, 2.0), 50.0);
        assert_eq!(cpu_percent(20, 40, 50, 100, 3.0), 0.0);
    }

    #[test]
    fn network_interfaces_include_loopback_like_psutil_host_counters() {
        let input = "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n lo: 100 2 0 0 0 0 0 0 200 3 0 0 0 0 0 0\n eth0: 300 4 0 0 0 0 0 0 400 5 0 0 0 0 0 0\n eth0:1: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n";
        let interfaces = parse_net_interfaces(input).unwrap();
        assert_eq!(interfaces.len(), 3);
        assert!(interfaces.contains_key("lo"));
        assert!(interfaces.contains_key("eth0"));
        assert!(interfaces.contains_key("eth0:1"));
    }

    #[test]
    fn network_rates_ignore_new_or_reappearing_interfaces_until_next_sample() {
        let previous = HashMap::from([(
            "eth0".into(),
            NetCounters {
                rx_bytes: 100,
                rx_packets: 10,
                tx_bytes: 200,
                tx_packets: 20,
            },
        )]);
        let current = HashMap::from([
            (
                "eth0".into(),
                NetCounters {
                    rx_bytes: 160,
                    rx_packets: 16,
                    tx_bytes: 280,
                    tx_packets: 28,
                },
            ),
            (
                "veth-new".into(),
                NetCounters {
                    rx_bytes: 9_000_000,
                    rx_packets: 90_000,
                    tx_bytes: 8_000_000,
                    tx_packets: 80_000,
                },
            ),
        ]);

        assert_eq!(net_rates(&current, &previous, 2.0), (4.0, 3.0, 40.0, 30.0));
        let disappeared = HashMap::new();
        assert_eq!(net_rates(&current, &disappeared, 2.0), (0.0, 0.0, 0.0, 0.0));
        let reappeared = parse_net_interfaces(
            "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n eth0: 160 16 0 0 0 0 0 0 280 28 0 0 0 0 0 0\n",
        )
        .unwrap();
        assert_eq!(
            net_rates(&reappeared, &disappeared, 2.0),
            (0.0, 0.0, 0.0, 0.0)
        );
    }

    fn sample(ts: f64) -> super::MetricsSample {
        super::MetricsSample {
            schema: "sysspectogram.metrics.v1".into(),
            kind: "metrics".into(),
            host_id: "test".into(),
            agent_instance_id: "instance".into(),
            ts,
            cpu_percent: 0.0,
            mem_percent: 0.0,
            net_packets_sent_per_s: 0.0,
            net_packets_recv_per_s: 0.0,
            net_bytes_sent_per_s: 0.0,
            net_bytes_recv_per_s: 0.0,
            feature_order: Vec::new(),
            host_features: BTreeMap::new(),
            unavailable_features: Vec::new(),
            skipped_features: Vec::new(),
        }
    }

    #[test]
    fn metrics_history_is_bounded_and_evicts_oldest_samples() {
        let mut history = super::MetricsHistory::new(60);
        for ts in 0..61 {
            history.push(sample(ts as f64));
        }
        assert_eq!(history.samples.len(), 60);
        assert_eq!(history.samples.front().map(|entry| entry.ts), Some(1.0));
        assert_eq!(history.samples.back().map(|entry| entry.ts), Some(60.0));
    }

    #[test]
    fn metrics_history_capacity_is_clamped_to_safe_bounds() {
        assert_eq!(super::MetricsHistory::new(0).capacity, 1);
        assert_eq!(super::MetricsHistory::new(usize::MAX).capacity, 300);
    }

    #[test]
    fn live_sample_serializes_order_and_explicit_unavailability() {
        let mut sampler = super::MetricsSampler::new("test-host".into());
        let sample = sampler
            .sample()
            .expect("Linux procfs sample should be available");
        assert_eq!(sample.feature_order.len(), 37);
        assert_eq!(
            sample.feature_order.first().map(String::as_str),
            Some("cpu_percent")
        );
        assert_eq!(
            sample.feature_order.get(1).map(String::as_str),
            Some("cpu_core_0")
        );
        assert!(sample
            .unavailable_features
            .iter()
            .all(|name| { sample.host_features.get(name).is_some_and(Option::is_none) }));
        assert!(sample.skipped_features.is_empty());
        let wire = serde_json::to_value(sample).expect("metrics sample serializes to JSON");
        assert!(wire["host_features"]["gpu_mem_percent"].is_null());
        assert_eq!(wire["feature_order"][36], "gpu_mem_percent");
    }

    #[test]
    fn unavailable_tcp_source_is_not_marked_as_skipped() {
        assert!(super::skipped_tcp_features(false, false).is_empty());
        assert_eq!(
            super::skipped_tcp_features(false, true),
            vec!["sock_established", "sock_listen"]
        );
    }
}
