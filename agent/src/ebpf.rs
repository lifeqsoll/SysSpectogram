//! Aya eBPF loader: sys_enter_execve + sys_enter_openat → AgentAlert.

#[cfg(feature = "ebpf")]
mod imp {
    use std::mem;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, TryRecvError};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use aya::maps::perf::PerfEventArray;
    use aya::programs::TracePoint;
    use aya::util::online_cpus;
    use aya::Ebpf;
    use bytes::BytesMut;
    use sysspectogram_common::{
        ProbeEvent, KIND_CONNECT, KIND_EXECVE, KIND_KILL, KIND_MODULE, KIND_OPENAT, KIND_SETUID,
    };

    use crate::types::AgentAlert;

    pub struct EbpfStatus {
        pub available: bool,
        pub detail: String,
    }

    fn kernel_at_least(major: u32, minor: u32) -> bool {
        let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
            return false;
        };
        let mut parts = raw.trim().split(|c: char| !c.is_ascii_digit());
        let maj: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let min: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        (maj, min) >= (major, minor)
    }

    fn has_cap_bpfish() -> bool {
        // Root always ok; otherwise look for CapEff bit for CAP_BPF (39) / CAP_PERFMON (38).
        if unsafe { libc::geteuid() } == 0 {
            return true;
        }
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        for line in status.lines() {
            if let Some(hex) = line.strip_prefix("CapEff:\t") {
                if let Ok(v) = u64::from_str_radix(hex.trim(), 16) {
                    const CAP_PERFMON: u64 = 1 << 38;
                    const CAP_BPF: u64 = 1 << 39;
                    return (v & (CAP_BPF | CAP_PERFMON)) != 0;
                }
            }
        }
        false
    }

    pub fn probe_toolchain() -> EbpfStatus {
        let clang = std::process::Command::new("clang")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
        let obj = std::path::Path::new(env!("OUT_DIR")).join("sysspectogram-ebpf");
        let kern_ok = kernel_at_least(5, 8);
        let caps_ok = has_cap_bpfish();
        let lockdown = std::fs::read_to_string("/sys/kernel/security/lockdown")
            .unwrap_or_default()
            .to_lowercase();
        let lockdown_block =
            lockdown.contains("[integrity]") || lockdown.contains("[confidentiality]");
        if clang && btf && obj.exists() && kern_ok && caps_ok && !lockdown_block {
            EbpfStatus {
                available: true,
                detail: format!("ready ({})", obj.display()),
            }
        } else {
            EbpfStatus {
                available: false,
                detail: format!(
                    "unavailable clang={} btf={} obj={} kernel>=5.8={} caps={} lockdown_block={} — mode=proc; see docs/EBPF_SETUP.md",
                    clang,
                    btf,
                    obj.exists(),
                    kern_ok,
                    caps_ok,
                    lockdown_block
                ),
            }
        }
    }

    pub struct EbpfHandle {
        rx: Receiver<AgentAlert>,
        connect_rx: Receiver<AgentAlert>,
        stop: Arc<AtomicBool>,
        _join: JoinHandle<()>,
    }

    struct EventSenders {
        primary: mpsc::SyncSender<AgentAlert>,
        connect: mpsc::SyncSender<AgentAlert>,
    }

    impl EbpfHandle {
        pub fn try_recv(&self) -> Option<AgentAlert> {
            match self.rx.try_recv() {
                Ok(a) => Some(a),
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => {
                    self.connect_rx.try_recv().ok()
                }
            }
        }
    }

    impl Drop for EbpfHandle {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn open_optional_buffers<T, E, F>(cpus: &[u32], mut open: F) -> Option<Vec<T>>
    where
        E: std::fmt::Display,
        F: FnMut(u32) -> Result<T, E>,
    {
        let mut buffers = Vec::with_capacity(cpus.len());
        for cpu in cpus {
            match open(*cpu) {
                Ok(buffer) => buffers.push(buffer),
                Err(error) => {
                    eprintln!(
                        "[sysspectogram-agent] optional connect perf buffer unavailable on cpu{cpu}: {error}; other eBPF probes remain active"
                    );
                    return None;
                }
            }
        }
        Some(buffers)
    }

    pub fn start_runtime(
        host_id: &str,
        guard_pidfile: &std::path::Path,
        agent_pidfile: &std::path::Path,
        watchdog_pidfile: &std::path::Path,
    ) -> Result<EbpfHandle, String> {
        // Aya finds tracefs via readdir; on Arch /sys/kernel/tracing is root-only (0700).
        // CAP_BPF alone is not enough — need real root (or readable tracefs).
        let tracing = std::path::Path::new("/sys/kernel/tracing");
        if tracing.exists() {
            if let Err(e) = tracing.read_dir() {
                return Err(format!(
                    "tracefs not readable ({e}). Run with sudo -E, not only setcap. \
                     /sys/kernel/tracing is typically mode 0700 root."
                ));
            }
        } else if !std::path::Path::new("/sys/kernel/debug/tracing").exists() {
            return Err(
                "tracefs not found — mount tracefs (usually at /sys/kernel/tracing)".into(),
            );
        }

        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
        }

        let bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sysspectogram-ebpf"));
        let mut bpf = Ebpf::load(bytes).map_err(|e| format!("Ebpf::load: {e}"))?;

        {
            let prog: &mut TracePoint = bpf
                .program_mut("sysspectogram_execve")
                .ok_or("missing sysspectogram_execve")?
                .try_into()
                .map_err(|e| format!("{e}"))?;
            prog.load().map_err(|e| format!("execve load: {e}"))?;
            prog.attach("syscalls", "sys_enter_execve")
                .map_err(|e| format!("execve attach (need root/CAP_BPF?): {e}"))?;
        }
        {
            let prog: &mut TracePoint = bpf
                .program_mut("sysspectogram_openat")
                .ok_or("missing sysspectogram_openat")?
                .try_into()
                .map_err(|e| format!("{e}"))?;
            prog.load().map_err(|e| format!("openat load: {e}"))?;
            prog.attach("syscalls", "sys_enter_openat")
                .map_err(|e| format!("openat attach: {e}"))?;
        }
        {
            let prog: &mut TracePoint = bpf
                .program_mut("sysspectogram_connect")
                .ok_or("missing sysspectogram_connect")?
                .try_into()
                .map_err(|e| format!("{e}"))?;
            match prog.load() {
                Ok(()) => match prog.attach("syscalls", "sys_enter_connect") {
                    Ok(_) => eprintln!("[sysspectogram-agent] eBPF network connect probe active"),
                    Err(e) => eprintln!("[sysspectogram-agent] eBPF network connect probe unavailable: {e}; procfs fallback remains active"),
                },
                Err(e) => eprintln!("[sysspectogram-agent] eBPF network connect probe load failed: {e}; procfs fallback remains active"),
            }
        }
        for (name, cat, event) in [
            (
                "sysspectogram_finit_module",
                "syscalls",
                "sys_enter_finit_module",
            ),
            (
                "sysspectogram_init_module",
                "syscalls",
                "sys_enter_init_module",
            ),
            (
                "sysspectogram_delete_module",
                "syscalls",
                "sys_enter_delete_module",
            ),
            ("sysspectogram_kill", "syscalls", "sys_enter_kill"),
            ("sysspectogram_setuid", "syscalls", "sys_enter_setuid"),
            ("sysspectogram_setreuid", "syscalls", "sys_enter_setreuid"),
            ("sysspectogram_setresuid", "syscalls", "sys_enter_setresuid"),
        ] {
            let prog: &mut TracePoint = bpf
                .program_mut(name)
                .ok_or(format!("missing {name}"))?
                .try_into()
                .map_err(|e| format!("{e}"))?;
            prog.load().map_err(|e| format!("{name} load: {e}"))?;
            // kill / setuid attach is best-effort (some kernels rename events)
            if let Err(e) = prog.attach(cat, event) {
                if name.contains("kill")
                    || name.contains("setuid")
                    || name.contains("setreuid")
                    || name.contains("setresuid")
                {
                    eprintln!("[sysspectogram-agent] {name} probe skip: {e}");
                } else {
                    return Err(format!("{name} attach: {e}"));
                }
            }
        }

        let mut perf_map: PerfEventArray<_> = bpf
            .take_map("EVENTS")
            .ok_or("missing map EVENTS")?
            .try_into()
            .map_err(|e| format!("EVENTS map: {e}"))?;

        let mut connect_perf_map: Option<PerfEventArray<_>> =
            bpf.take_map("CONNECT_EVENTS").and_then(|map| match map.try_into() {
                Ok(map) => Some(map),
                Err(error) => {
                    eprintln!(
                        "[sysspectogram-agent] optional CONNECT_EVENTS map unavailable: {error}; other eBPF probes remain active"
                    );
                    None
                }
            });
        if connect_perf_map.is_none() {
            eprintln!(
                "[sysspectogram-agent] optional CONNECT_EVENTS map missing; other eBPF probes remain active"
            );
        }

        let (tx, rx) = mpsc::sync_channel(256);
        let (connect_tx, connect_rx) = mpsc::sync_channel(32);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = stop.clone();
        let host = host_id.to_string();
        let guard_pf = guard_pidfile.to_path_buf();
        let agent_pf = agent_pidfile.to_path_buf();
        let watch_pf = watchdog_pidfile.to_path_buf();
        let cpus = online_cpus().map_err(|e| format!("online_cpus: {e:?}"))?;

        let mut buffers = Vec::new();
        let mut connect_buffers = Vec::new();
        for cpu in &cpus {
            buffers.push(
                perf_map
                    .open(*cpu, None)
                    .map_err(|e| format!("perf open cpu{cpu}: {e}"))?,
            );
        }
        if let Some(connect_map) = connect_perf_map.as_mut() {
            connect_buffers =
                open_optional_buffers(&cpus, |cpu| connect_map.open(cpu, None)).unwrap_or_default();
        }

        let senders = EventSenders {
            primary: tx,
            connect: connect_tx,
        };
        let join = thread::spawn(move || {
            let _keep_maps = (bpf, perf_map, connect_perf_map);
            let mut pages: Vec<BytesMut> = buffers
                .iter()
                .map(|_| BytesMut::with_capacity(4096))
                .collect();
            let mut connect_pages: Vec<BytesMut> = connect_buffers
                .iter()
                .map(|_| BytesMut::with_capacity(4096))
                .collect();
            let mut trusted = crate::trust::collect_trusted_tree(
                agent_pf.as_path(),
                watch_pf.as_path(),
                guard_pf.as_path(),
            );
            let mut last_trust_refresh = std::time::Instant::now();
            while !stop_t.load(Ordering::Relaxed) {
                if last_trust_refresh.elapsed() >= Duration::from_secs(2) {
                    trusted = crate::trust::collect_trusted_tree(
                        agent_pf.as_path(),
                        watch_pf.as_path(),
                        guard_pf.as_path(),
                    );
                    last_trust_refresh = std::time::Instant::now();
                }
                for (i, buf) in buffers.iter_mut().enumerate() {
                    let page = &mut pages[i];
                    page.clear();
                    page.resize(4096, 0);
                    if let Ok(ev) = buf.read_events(std::slice::from_mut(page)) {
                        // Desktop (Chromium/Cursor) floods openat — log sparsely.
                        if ev.lost > 0 {
                            static LOST_LOG: std::sync::atomic::AtomicU64 =
                                std::sync::atomic::AtomicU64::new(0);
                            let n = LOST_LOG.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if n < 5 || n.is_multiple_of(64) {
                                eprintln!(
                                    "[sysspectogram-agent] eBPF lost {} events on cpu buffer (log #{})",
                                    ev.lost, n
                                );
                            }
                        }
                        parse_and_send(
                            page, ev.read, &host, &senders, &trusted, &guard_pf, &watch_pf,
                        );
                    }
                }
                for (i, buf) in connect_buffers.iter_mut().enumerate() {
                    let page = &mut connect_pages[i];
                    page.clear();
                    page.resize(4096, 0);
                    if let Ok(ev) = buf.read_events(std::slice::from_mut(page)) {
                        parse_and_send(
                            page, ev.read, &host, &senders, &trusted, &guard_pf, &watch_pf,
                        );
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
        });

        Ok(EbpfHandle {
            rx,
            connect_rx,
            stop,
            _join: join,
        })
    }

    fn parse_and_send(
        page: &BytesMut,
        n_events: usize,
        host: &str,
        senders: &EventSenders,
        trusted: &std::collections::HashSet<u32>,
        guard_pf: &std::path::Path,
        watch_pf: &std::path::Path,
    ) {
        let sz = mem::size_of::<ProbeEvent>();
        let data = page.as_ref();
        for i in 0..n_events {
            let off = i * sz;
            if off + sz > data.len() {
                break;
            }
            let ev = unsafe { std::ptr::read_unaligned(data[off..].as_ptr() as *const ProbeEvent) };
            if let Some(alert) = event_to_alert(&ev, host, trusted, guard_pf, watch_pf) {
                enqueue_alert(
                    alert,
                    ev.kind == KIND_CONNECT,
                    &senders.primary,
                    &senders.connect,
                );
            }
        }
    }

    fn enqueue_alert(
        alert: AgentAlert,
        is_connect: bool,
        tx: &mpsc::SyncSender<AgentAlert>,
        connect_tx: &mpsc::SyncSender<AgentAlert>,
    ) {
        if is_connect {
            let _ = connect_tx.try_send(alert);
        } else {
            let _ = tx.try_send(alert);
        }
    }

    fn event_to_alert(
        ev: &ProbeEvent,
        host: &str,
        trusted: &std::collections::HashSet<u32>,
        guard_pf: &std::path::Path,
        watch_pf: &std::path::Path,
    ) -> Option<AgentAlert> {
        if ev.kind == KIND_CONNECT {
            let (remote_ip, remote_port) = decode_connect_sockaddr(ev)?;
            let parsed_ip: std::net::IpAddr = remote_ip.parse().ok()?;
            if parsed_ip.is_loopback() || parsed_ip.is_unspecified() || parsed_ip.is_multicast() {
                return None;
            }
            let mut alert = AgentAlert::new(
                "agent_ebpf_connect",
                "low",
                format!(
                    "outbound connect pid={} uid={} remote={remote_ip}:{remote_port}",
                    ev.pid, ev.uid
                ),
                host,
            );
            alert.pid = Some(ev.pid);
            alert.comm = Some(comm_from_event(ev));
            alert.extras = Some(serde_json::json!({
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "source": "ebpf_sys_enter_connect",
            }));
            return Some(alert);
        }
        if ev.kind == KIND_SETUID {
            // Skip if caller already root (noise from daemons)
            if ev.uid == 0 {
                return None;
            }
            let label_end = ev.path[4..]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(ev.path.len().saturating_sub(4));
            let label = String::from_utf8_lossy(&ev.path[4..4 + label_end]).into_owned();
            let exe_path = std::fs::read_link(format!("/proc/{}/exe", ev.pid))
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
            let exe_fallback = crate::trust::read_comm(ev.pid).unwrap_or_else(|| "?".into());
            let sev = setuid_severity(exe_path.as_deref().unwrap_or(exe_fallback.as_str()));
            let mut a = AgentAlert::new(
                "agent_ebpf_setuid_root",
                sev,
                format!(
                    "setuid→0 via {} from uid={} pid={} exe={} (eBPF assist; ProcWatcher still authoritative)",
                    if label.is_empty() { "setuid" } else { &label },
                    ev.uid,
                    ev.pid,
                    exe_path.as_deref().unwrap_or(&exe_fallback),
                ),
                host,
            );
            a.pid = Some(ev.pid);
            a.comm = Some(comm_from_event(ev));
            a.ppid = Some(ev.ppid);
            return Some(a);
        }
        if ev.kind == KIND_KILL {
            return kill_event_to_alert(ev, host, trusted, guard_pf, watch_pf);
        }
        let end = ev
            .path
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(ev.path.len());
        let path = String::from_utf8_lossy(&ev.path[..end]).into_owned();
        match ev.kind {
            KIND_OPENAT if !path_interesting_openat(&path) => return None,
            KIND_EXECVE if !path_interesting_execve(&path) => return None,
            KIND_MODULE => {}
            KIND_SETUID => {}
            _ if ev.kind != KIND_OPENAT
                && ev.kind != KIND_EXECVE
                && ev.kind != KIND_MODULE
                && ev.kind != KIND_SETUID =>
            {
                return None;
            }
            _ => {}
        }
        let (rule, sev, label) = match ev.kind {
            KIND_EXECVE => ("agent_ebpf_execve", "medium", "execve"),
            KIND_OPENAT => ("agent_ebpf_openat", "medium", "openat"),
            KIND_MODULE => ("agent_kirk_module_load", "high", "module"),
            KIND_SETUID => ("agent_ebpf_setuid_root", "high", "setuid"),
            _ => ("agent_ebpf", "low", "syscall"),
        };
        let mut a = AgentAlert::new(
            rule,
            sev,
            format!("{label} pid={} uid={} path={}", ev.pid, ev.uid, path),
            host,
        );
        a.pid = Some(ev.pid);
        a.path = Some(path);
        Some(a)
    }

    fn decode_connect_sockaddr(ev: &ProbeEvent) -> Option<(String, u16)> {
        let family = u16::from_ne_bytes(ev.path[0..2].try_into().ok()?);
        let port = u16::from_be_bytes(ev.path[2..4].try_into().ok()?);
        if port == 0 {
            return None;
        }
        let ip: std::net::IpAddr = match family as i32 {
            libc::AF_INET => {
                std::net::Ipv4Addr::new(ev.path[4], ev.path[5], ev.path[6], ev.path[7]).into()
            }
            libc::AF_INET6 => {
                let octets: [u8; 16] = ev.path[8..24].try_into().ok()?;
                std::net::Ipv6Addr::from(octets).into()
            }
            _ => return None,
        };
        Some((ip.to_string(), port))
    }

    fn kill_event_to_alert(
        ev: &ProbeEvent,
        host: &str,
        trusted: &std::collections::HashSet<u32>,
        guard_pf: &std::path::Path,
        watch_pf: &std::path::Path,
    ) -> Option<AgentAlert> {
        let tpid = u32::from_ne_bytes(ev.path[0..4].try_into().ok()?);
        let sig = u32::from_ne_bytes(ev.path[4..8].try_into().ok()?);
        // Pids are read at event time. The trusted set is already the expanded tree.
        let targets = crate::trust::KillTargets {
            self_pid: std::process::id(),
            watchdog_pid: crate::trust::read_trusted_root(
                watch_pf,
                crate::trust::PidfileRole::SelfBinary,
            )
            .map(|r| r.pid),
            guard_pid: crate::trust::read_trusted_root(guard_pf, crate::trust::PidfileRole::Guard)
                .map(|r| r.pid),
        };
        let mut a = crate::trust::classify_kill(ev.pid, tpid, sig, &targets, trusted, host)?;
        let sig_name = crate::trust::signal_name(sig);
        let sender_comm = {
            let from_ev = comm_from_event(ev);
            if from_ev != "?" {
                from_ev
            } else {
                crate::trust::read_comm(ev.pid).unwrap_or_else(|| "?".into())
            }
        };
        let sender_ppid = if ev.ppid > 0 {
            ev.ppid
        } else {
            crate::trust::read_ppid(ev.pid).unwrap_or(0)
        };
        let parent_comm = if sender_ppid > 1 {
            crate::trust::read_comm(sender_ppid).unwrap_or_else(|| "?".into())
        } else {
            "?".into()
        };
        a.ppid = Some(sender_ppid);
        a.comm = Some(sender_comm.clone());
        a.message = format!(
            "kill/signal toward agent pid={tpid} {sig_name}({sig}) from uid={}              sender_pid={} sender_comm={sender_comm} parent_pid={sender_ppid}              parent_comm={parent_comm}",
            ev.uid, ev.pid
        );
        if let Some(serde_json::Value::Object(map)) = a.extras.as_mut() {
            map.insert("parent_pid".into(), serde_json::json!(sender_ppid));
            map.insert("parent_comm".into(), serde_json::json!(parent_comm));
        }
        Some(a)
    }

    fn comm_from_event(ev: &ProbeEvent) -> String {
        let end = ev
            .comm
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(ev.comm.len());
        let s = String::from_utf8_lossy(&ev.comm[..end]).trim().to_string();
        if s.is_empty() {
            "?".into()
        } else {
            s
        }
    }

    fn setuid_severity(exe: &str) -> &'static str {
        const KNOWN: &[&str] = &[
            "/usr/bin/sudo",
            "/usr/bin/su",
            "/usr/bin/pkexec",
            "/usr/lib/polkit-1/polkit-agent-helper-1",
            "/usr/sbin/sshd",
            "/usr/sbin/cron",
            "/usr/bin/crond",
        ];
        let stripped = exe.strip_suffix(" (deleted)").unwrap_or(exe);
        if KNOWN.contains(&stripped) || stripped.starts_with("/usr/lib/systemd/") {
            "low"
        } else {
            "high"
        }
    }

    /// Drop routine opens (Cursor AppImage under /tmp/.mount_*, libc in shm, …).
    /// Keep credential / persistence paths and *suspicious* writable dirs only.
    fn path_interesting_openat(path: &str) -> bool {
        if path.is_empty()
            || path.starts_with("/proc/")
            || path.starts_with("/sys/")
            || path.starts_with("/tmp/.mount_")
            || path.contains("/.mount_")
            || path.starts_with("/tmp/.X11-unix")
            || path.starts_with("/tmp/.ICE-unix")
            || path.starts_with("/run/user/")
        {
            return false;
        }
        const SENSITIVE: &[&str] = &[
            "/.ssh/",
            "/etc/shadow",
            "/etc/passwd",
            "/etc/sudoers",
            "/etc/crontab",
            "/etc/ssh/",
            "/var/spool/cron",
            "/etc/systemd/",
            "/usr/lib/systemd/",
            "/root/.ssh",
            "/root/.bashrc",
            "/root/.profile",
        ];
        if SENSITIVE.iter().any(|h| path.contains(h)) {
            return true;
        }
        // Droppers often stage under writable dirs — but only odd payloads, not every .so
        let in_writable = path.starts_with("/tmp/")
            || path.starts_with("/dev/shm/")
            || path.starts_with("/var/tmp/");
        if !in_writable {
            return false;
        }
        let base = path.rsplit('/').next().unwrap_or("");
        if base.is_empty() || base == "." || base == ".." {
            return false;
        }
        // ignore shared libs / appimage guts in tmp
        if base.ends_with(".so")
            || base.contains(".so.")
            || base.ends_with(".so.6")
            || path.contains("/lib/")
            || path.contains("/lib64/")
        {
            return false;
        }
        base.starts_with('.')
            || base.ends_with(".sh")
            || base.ends_with(".py")
            || base.ends_with(".elf")
            || !base.contains('.')
    }

    /// Most execve is noise (nvidia-smi, shells, IDE). Alert only odd locations.
    fn path_interesting_execve(path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        // Allow common system / toolchain prefixes
        const ALLOW: &[&str] = &[
            "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/",
        ];
        if ALLOW.iter().any(|p| path.starts_with(p)) {
            return false;
        }
        // venv / go install / flatpak / appimage — normal desktop noise
        if path.contains("/.venv/")
            || path.contains("/venv/")
            || path.contains("/go/bin/")
            || path.contains("/.local/bin/")
            || path.contains("/.cargo/bin/")
            || path.contains("/.mount_")
            || path.starts_with("/tmp/.mount_")
        {
            return false;
        }
        path.starts_with("/tmp/")
            || path.starts_with("/dev/shm/")
            || path.starts_with("/var/tmp/")
            || path.contains("/.ssh/")
            || path.contains("/Downloads/") && (path.ends_with(".sh") || path.ends_with(".elf"))
            || {
                let base = path.rsplit('/').next().unwrap_or("");
                base.starts_with('.') && base.len() > 1
            }
    }
    #[cfg(test)]
    mod ebpf_classify_tests {
        use super::*;
        use sysspectogram_common::ProbeEvent;

        #[test]
        fn connect_queue_pressure_cannot_fill_critical_queue() {
            let (critical_tx, critical_rx) = mpsc::sync_channel(1);
            let (connect_tx, connect_rx) = mpsc::sync_channel(1);
            let critical = AgentAlert::new("agent_module_load", "critical", "module", "host");
            let connect = AgentAlert::new("agent_ebpf_connect", "low", "connect", "host");
            enqueue_alert(connect, true, &critical_tx, &connect_tx);
            enqueue_alert(
                AgentAlert::new("agent_ebpf_connect", "low", "connect flood", "host"),
                true,
                &critical_tx,
                &connect_tx,
            );
            enqueue_alert(critical, false, &critical_tx, &connect_tx);

            assert_eq!(critical_rx.try_recv().unwrap().rule_id, "agent_module_load");
            assert_eq!(connect_rx.try_recv().unwrap().rule_id, "agent_ebpf_connect");
            assert!(connect_rx.try_recv().is_err());
        }

        #[test]
        fn optional_connect_buffer_failure_keeps_existing_buffers_independent() {
            let cpus = [0, 1, 2];
            let mut attempts = Vec::new();
            let buffers = open_optional_buffers(&cpus, |cpu| {
                attempts.push(cpu);
                if cpu == 1 {
                    Err("resource limit")
                } else {
                    Ok(cpu)
                }
            });

            assert!(buffers.is_none());
            assert_eq!(attempts, [0, 1]);
        }

        #[test]
        fn setuid_from_sudo_is_low() {
            assert_eq!(setuid_severity("/usr/bin/sudo"), "low");
            assert_eq!(setuid_severity("/usr/bin/su"), "low");
        }

        #[test]
        fn setuid_from_unknown_is_high() {
            assert_eq!(setuid_severity("/tmp/evil"), "high");
        }

        #[test]
        fn openat_x11_socket_filtered() {
            assert!(!path_interesting_openat("/tmp/.X11-unix/X0"));
            assert!(!path_interesting_openat("/run/user/1000/bus"));
        }

        #[test]
        fn connect_sockaddr_decodes_ipv4_and_ipv6() {
            let mut ev = ProbeEvent::zeroed();
            ev.kind = sysspectogram_common::KIND_CONNECT;
            ev.path[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            ev.path[2..4].copy_from_slice(&443u16.to_be_bytes());
            ev.path[4..8].copy_from_slice(&[203, 0, 113, 7]);
            assert_eq!(
                decode_connect_sockaddr(&ev),
                Some(("203.0.113.7".into(), 443))
            );

            ev.path = [0; sysspectogram_common::PATH_LEN];
            ev.path[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            ev.path[2..4].copy_from_slice(&8443u16.to_be_bytes());
            ev.path[8..24]
                .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            assert_eq!(
                decode_connect_sockaddr(&ev),
                Some(("2001:db8::1".into(), 8443))
            );
        }

        #[test]
        fn connect_sockaddr_rejects_unknown_family_and_zero_port() {
            let mut ev = ProbeEvent::zeroed();
            ev.kind = sysspectogram_common::KIND_CONNECT;
            ev.path[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            ev.path[4..8].copy_from_slice(&[203, 0, 113, 7]);
            assert_eq!(decode_connect_sockaddr(&ev), None);
            ev.path[0..2].copy_from_slice(&999u16.to_ne_bytes());
            ev.path[2..4].copy_from_slice(&443u16.to_be_bytes());
            assert_eq!(decode_connect_sockaddr(&ev), None);
        }

        #[test]
        fn connect_probe_emits_normalized_network_metadata() {
            let mut ev = ProbeEvent::zeroed();
            ev.kind = sysspectogram_common::KIND_CONNECT;
            ev.pid = 4242;
            ev.uid = 1000;
            ev.path[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            ev.path[2..4].copy_from_slice(&443u16.to_be_bytes());
            ev.path[4..8].copy_from_slice(&[203, 0, 113, 7]);
            let alert = event_to_alert(
                &ev,
                "host",
                &std::collections::HashSet::new(),
                std::path::Path::new("/no/guard"),
                std::path::Path::new("/no/watch"),
            )
            .expect("connect alert");
            assert_eq!(alert.rule_id, "agent_ebpf_connect");
            assert_eq!(alert.pid, Some(4242));
            assert_eq!(alert.extras.as_ref().unwrap()["remote_ip"], "203.0.113.7");
            assert_eq!(alert.extras.as_ref().unwrap()["remote_port"], 443);
        }

        #[test]
        fn kill_alert_uses_event_comm() {
            let mut ev = ProbeEvent::zeroed();
            ev.kind = KIND_KILL;
            ev.pid = 4242;
            ev.uid = 0;
            ev.ppid = 7;
            let c = b"bash\0";
            ev.comm[..c.len()].copy_from_slice(c);
            ev.path[0..4].copy_from_slice(&std::process::id().to_ne_bytes());
            ev.path[4..8].copy_from_slice(&9u32.to_ne_bytes());
            let trusted = std::collections::HashSet::new();
            let a = kill_event_to_alert(
                &ev,
                "host",
                &trusted,
                std::path::Path::new("/no/guard"),
                std::path::Path::new("/no/watch"),
            )
            .expect("alert");
            assert_eq!(a.comm.as_deref(), Some("bash"));
            assert_eq!(a.ppid, Some(7));
            assert!(a.message.contains("sender_comm=bash"));
        }
    }
}

#[cfg(feature = "ebpf")]
pub use imp::{probe_toolchain, start_runtime, EbpfHandle};

#[cfg(not(feature = "ebpf"))]
pub struct EbpfStatus {
    pub available: bool,
    pub detail: String,
}

#[cfg(not(feature = "ebpf"))]
pub fn probe_toolchain() -> EbpfStatus {
    EbpfStatus {
        available: false,
        detail: "built without `ebpf` feature".into(),
    }
}
