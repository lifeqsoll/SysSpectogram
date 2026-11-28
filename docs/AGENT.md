# SysSpectogram agent (integrity + metrics sensor)

Rust side-car: process / integrity signals + lightweight `/proc` metrics for the live web bus.
Complements host-metric CNN (Python for full feature vectors).

Optional **eBPF** mode: `execve` / `openat` / module via clang BPF + Aya. See [EBPF_SETUP.md](EBPF_SETUP.md).

## What it covers

| Layer | Agent |
| --- | --- |
| Live web charts | Rust metrics (`kind=metrics`) |
| Quiet file touch | `/proc` fd sample + inotify + optional eBPF `openat` |
| New processes | new PID ≈ exec + optional eBPF `execve` |
| Kernel modules | `/proc/modules` delta + optional eBPF module probes |
| Unexpected root | same `/proc` walk → `agent_unexpected_root` ([ROOT_WATCH.md](ROOT_WATCH.md)) |
| Outgoing TCP | optional `/proc/net/tcp*` + process fd inode mapping → `agent_network_snapshot` |
| Connect attempts | optional eBPF `sys_enter_connect` → `agent_ebpf_connect` (`mode: ebpf`) |
| FIM | sha256 poll (`--fim`); baseline at `state/fim-baseline.json` (default on `lite`) |
| Auth | HMAC + PEERCRED + PID allowlist + exe seal ([AGENT_PROTECT.md](AGENT_PROTECT.md)) |

**Not** a full rootkit killer. Userspace `/proc` can still be lied to by advanced LKM; eBPF helps but is not a silver bullet.

## Operator quickstart

How the agent talks to Python `guard`:

```mermaid
flowchart LR
  Agent[sysspectogram-agent] -->|"Unix socket JSON"| Guard[guard]
  Guard --> TG[Telegram / web]
  Guard --> Sinks[alert sinks]
```

Typical paths:

1. **Preferred:** `guard` with `agent.auto_start: true` (spawns agent + optional `--phoenix`).
2. **systemd:** [packaging/distro/sysspectogram-agent.service](../packaging/sysspectogram-agent.service).
3. **Standalone:**

```bash
sudo install -m 0755 -o root -g root \
  agent/target/release/sysspectogram-agent /usr/local/sbin/sysspectogram-agent
sudo /usr/local/sbin/sysspectogram-agent \
  --mode userspace \
  --phoenix \
  --fim \
  --fim-baseline state/fim-baseline.json \
  --socket /run/sysspectogram/agent.sock \
  --hmac-secret /var/lib/sysspectogram/state/agent_hmac.secret \
  --pidfile /run/sysspectogram/agent.pid
```

Key flags (see `--help` for full list): `--mode`, `--phoenix`, `--fim`, `--fim-baseline`, `--socket`, `--hmac-secret`, `--pidfile`, `--jsonl`.

**Privileges:** eBPF attach usually needs root (or carefully reviewed caps). Userspace mode needs less. Install the binary root-owned under `/usr/local/sbin` — [AGENT_PROTECT.md](AGENT_PROTECT.md).

Optional kernel PID registry: [packaging/kmod/sysspectogram_wd/README.md](../packaging/kmod/sysspectogram_wd/README.md) (`watchdog.kernel_protect`, default off).

## eBPF

Build: `clang`, `llvm`, kernel BTF (`/sys/kernel/btf/vmlinux`).  
Attach: **real root** (on Arch, `/sys/kernel/tracing` is `0700` — `setcap` alone → `tracefs not found`).

```bash
cd agent && cargo build --release
sudo -E ./target/release/sysspectogram-agent \
  --mode ebpf \
  --socket "$XDG_RUNTIME_DIR/sysspectogram-agent.sock" \
  --hmac-secret state/agent_hmac.secret
```

Without root/clang, `--mode ebpf` falls back to userspace (`mode=proc (ebpf unavailable: …)`). Details: [EBPF_SETUP.md](EBPF_SETUP.md).

**Release musl agent (1.5.0+)** ships with the **eBPF feature linked**; runtime still falls back to userspace when the host cannot attach. Optional host-side ONNX scoring is a separate `--features onnx` build (not in the default musl asset).

## Build

```bash
cd agent
cargo build --release
# binary: agent/target/release/sysspectogram-agent
# skip BPF: SYSSPECTOGRAM_SKIP_EBPF=1 cargo build --release --no-default-features
# optional tract ONNX extras: cargo build --release --features onnx
```

## Run

```bash
# configs/default.yaml → agent.enabled: true, agent.root_watch: true
.venv/bin/python -m sysspectogram guard --model artifacts/real_v3 --telegram --dry-run
# auto_start spawns the agent; or:
./agent/target/release/sysspectogram-agent \
  --socket /tmp/sysspectogram-agent.sock \
  --metrics-ms 1000 \
  --hmac-secret state/agent_hmac.secret \
  --root-watch --root-learn-sec 300
```

Telegram AGENT / ROOT alerts include **Kill** / feedback buttons (after console `/unlock`).

The optional network sensor compares bounded procfs TCP snapshots, initially
establishes a baseline, and reports only newly observed `ESTABLISHED` or
`SYN_SENT` sockets outside loopback/unspecified/multicast addresses. It emits at
most 20 connection metadata rows per alert. Process attribution uses socket
inode links under `/proc/<pid>/fd`; hidepid and permission limits can leave
connections unattributed. The procfs sensor does not see UDP, packets, DNS names, closed
connections between snapshots, or failed connection attempts that never remain
in `SYN_SENT`. It runs without eBPF and is disabled by default. When the agent
runs with `mode: ebpf`, an optional `sys_enter_connect` tracepoint reports
IPv4/IPv6 destination metadata when `connect(2)` is called, including attempts
that later fail. It does not inspect payloads or confirm connection success;
attach is best-effort and the procfs sensor remains available independently.
Existing Python `watch-perimeter` remains active independently.

## Alert JSON (`schema: sysspectogram.agent.v1`)

Rules include: `agent_open_sensitive`, `agent_exec_burst`, `agent_connect_burst`,
`agent_network_snapshot` (optional, userspace procfs only),
`agent_ebpf_connect` (optional, eBPF connect-call metadata),
`agent_module_load`, `agent_fim_*`, `agent_ebpf_*`, `agent_unexpected_root`,
`agent_kirk_*` (module hide, symbol drift, clean_shutdown, agent/guard down, …).

Critical kirk + `agent_unexpected_root` require HMAC when `require_hmac: true`.

New `agent.v1` alerts include `event_id`, `source`, `source_quality`
(`direct`, `sampled`, `inferred`, `derived`, or `unknown`) and
`timestamp_source: agent_emit_time`. The source-quality label describes how
the observation was produced; it is diagnostic metadata, not an authorization
or trust decision. `ts` is the userspace alert emission time, not a claimed
kernel occurrence time. Older alerts without these fields are still accepted.
New alerts include the legacy v1 `hmac` and an `hmac_v2` signature that binds
all four provenance values. New guards require `hmac_v2`
when provenance is present; older guards can continue verifying the v1
signature. Legacy alerts without provenance continue to use the v1 form.

## Metrics JSON (`schema: sysspectogram.metrics.v1`)

```json
{"schema":"sysspectogram.metrics.v1","kind":"metrics","cpu_percent":12.0,"mem_percent":40.0}
```

Newer agents add `feature_order`, `host_features`, `unavailable_features`,
and `skipped_features` to the same message. The order follows the Python metrics
columns without `timestamp`; values are finite numbers or `null`. The null list
must match unavailable values, while skipped names mark a deliberately stale
sample such as TCP state between its five-sample refreshes. The bridge accepts
older messages without these fields. Shadow mode can compare these values, but
the Python collector remains the only CSV and ML source until parity is measured.

## Config

```yaml
agent:
  enabled: true
  auto_start: true
  mode: userspace   # or ebpf (attach needs root)
  metrics: true
  metrics_shadow: false # compare time-adjacent CPU/memory/network for diagnostics
  metrics_history: 60   # in-memory Rust sample history, clamped to 1..300
  network_sensor:
    enabled: false      # best-effort procfs socket attribution; no eBPF connect hook
    interval_sec: 15    # bounded scan interval, clamped to 10..300
  socket: null      # null → $XDG_RUNTIME_DIR/sysspectogram-agent.sock (0600)
  require_hmac: true
  require_same_uid: true
  hmac_secret: state/agent_hmac.secret
  root_watch: true
  root_learn_sec: 300
  cooldown_sec: 60
```

The live web snapshot reports metrics-stream health (`disabled`, `awaiting`,
`healthy`, or `stale`), last sample age, received/invalid/rate-limited counts,
sample interval, callback time, and bounded shadow matching/loss counters. When
the Prometheus exporter is enabled, the same values are exported as
`sysspectogram_agent_metrics_*` and `sysspectogram_agent_shadow_*` gauges.

Rust agent alerts from root process monitoring include optional `boot_id` and
`process_start_time_ticks` fields when `/proc` provides them. The tick value is
Linux `/proc/<pid>/stat` field 22 (clock ticks since boot); older alert records
remain valid without either field. These values stay in the local alert event
metadata and are not added to Telegram text.

## systemd

Unit: [packaging/sysspectogram-agent.service](../packaging/sysspectogram-agent.service).
Install helper: [scripts/install.sh](../scripts/install.sh). Prefer
`/usr/local/sbin/sysspectogram-agent` root-owned — [AGENT_PROTECT.md](AGENT_PROTECT.md).

## Docs

[ROOT_WATCH.md](ROOT_WATCH.md) · [AGENT_PROTECT.md](AGENT_PROTECT.md) · [KIRK.md](KIRK.md) · [ROADMAP_QUALITY.md](ROADMAP_QUALITY.md)
