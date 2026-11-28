# Rust telemetry modernization audit

## Phase 0 baseline

Audit checkout: `1ecbfad61bd325fdc0bfacaf78cbc8e1b506b4f5` on branch `main`.
Implementation workspace: branch `rust/telemetry-modernization` based on that commit.

Environment: Linux x86_64, kernel `7.2.9-arch1-1`, Python 3.14.7,
psutil 7.2.2, rustc 1.98.1, Cargo 1.98.1. The repository virtual environment
provides pytest 9.2.0. System Python does not have pytest installed.

### Existing architecture

| Component | Current responsibility and boundary | State |
| --- | --- | --- |
| `sysspectogram/collect/metrics.py` and `collect/daemon.py` | Python/psutil gathers the full CSV feature schema. Sampling uses wall time for rate denominators, optionally samples TCP sockets every N rows, and reads NVIDIA metrics through a bounded `nvidia-smi` subprocess call. The daemon owns CSV output and an optional bounded deque. | Complete for CSV/ML path |
| `agent/src/metrics.rs`, `main.rs`, `emit.rs` | Rust 2021 host agent samples CPU, memory, network, swap/page-fault counters, sockets and filtered disk counters. It emits base fields plus an additive ordered feature extension in `metrics.v1`, including unavailable/skipped status. Rates use `Instant`; interfaces and devices are differenced before aggregation. A bounded `VecDeque` retains 1–300 samples (default 60). | Partial parity; shadow only |
| `sysspectogram/agent_bridge.py`, `guard.py` | Python listener checks configured peer UID/PID/executable trust before dispatching typed agent metrics. Metrics are rate limited. Guard callback feeds the live web bus. Python collector continues to drive CSV/ML rows. | Working separate path |
| `guard-core/src/metrics.rs`, bridge and guard | Rust one-shot CPU/memory call, shadow comparison and opt-in replacement of those two fields. CPU measurement includes a 100 ms sleep. This is independent of the agent sampler. | Existing opt-in path |
| `agent/src/onnx.rs` and Python ML modules | Optional Rust `tract-onnx` agent scorer has a SHA256 sidecar and shadow flag. Python owns the host feature pipeline and ONNX Runtime path. | Existing split runtime |
| `sysspectogram/incident/` and `guard-core/src/rules.rs` | Python normalizes/stores/correlates incidents. Rust guard-core has rule windows and risk evaluation. | Existing; audit before extension |
| `sysspectogram/perimeter/` and agent eBPF | Python provides perimeter, DNS and socket watchers. Optional Aya agent probes process/security events and falls back to proc mode. | Existing complementary sources |
| `helper/`, Control Center, Fleet | A privileged allowlisted helper owns protected operations. Tauri cores handle UI/CLI and file/database reads. Fleet uses its existing SSH/device-token layer. | Existing integration surfaces |

### Inventory by implementation status

**A. Existing and operational.** Python CLI owns collect/monitor/guard orchestration,
the stable CSV feature set, ML training and host inference. Rust agent owns integrity
signals, optional eBPF probes, a smaller live metrics stream and optional alert
scoring. Guard-core owns Rust rule/risk/socket operations. Python owns incident
normalization/storage, perimeter watchers, Telegram, and response policy. Tauri
Control Center and Fleet are separate unprivileged clients of their existing APIs.

**B. Partial.** Rust emits most host feature names but leaves `syscalls_per_s`,
GPU metrics, CPU semantic parity and frozen-model parity unresolved. Rust agent
live samples do not enter the Python ML window. The one-shot guard-core CPU and
memory sensor duplicates sampling but is opt-in. Rust alerts now carry optional
event IDs and source-quality metadata, adapted to the normalized incident
record; legacy `agent.v1` messages remain accepted. eBPF process probes and
Python perimeter watchers observe different event sources, with userspace
fallback for the agent.

**C. Worth adding after phase gates.** A measured parity/shadow path is justified
for fields that can be compared with the existing agent sample stream. A larger
cross-language event model, broader network probes, Rust host inference, and
forensic retention need separate evidence and compatibility tests before adoption.

**D. Remains Python-owned.** Model training/dataset creation, current CSV and
feature transformation, response authorization, Telegram orchestration and
Control Center/Fleet orchestration remain Python/Tauri responsibilities unless
later profiling identifies a concrete, compatible hot path.

### Data and privilege boundaries

| Entry / data flow | Input and output | Privilege / trust | Test or documentation |
| --- | --- | --- | --- |
| `collect` / `monitor` | procfs and psutil → ordered CSV/model feature rows | User privileges, source install | `tests/test_collect_labeled.py`, CLI parity, configuration docs |
| `guard` host loop | Python metric rows → ML, timeseries and live UI | Normal guard process; optional model artifacts | guard, ML, timeseries and CLI tests |
| Agent listener | Unix datagram JSON → typed alerts/metrics | Socket mode, peer UID/PID, executable seal and alert HMAC policy | `tests/test_agent_bridge.py`, `tests/test_agent_auth.py`, `docs/AGENT.md` |
| Rust agent | procfs/eBPF → `agent.v1` and `metrics.v1` datagrams | Userspace for proc mode, elevated capabilities/root for many eBPF hosts | agent unit/integration tests, `docs/EBPF_SETUP.md` |
| Guard-core | Unix socket JSON → rules, metrics, risk, images | Local process and existing socket checks | guard-core tests and bridge tests |
| Perimeter | socket tables, auth logs, DNS and process mapping → alerts | Normal user for available sources; source limitations vary | perimeter replay/watcher tests and docs |
| Incidents | JSONL alerts → normalized correlated `incident.v1` JSONL | Local filesystem state | `tests/test_incident_correlator.py` and incident tests |
| Helper | validated JSON operations → allowlisted protected operations | Root helper; peer credentials and operation-specific checks | `helper` tests, `docs/THREAT_MODEL.md` |
| Control Center / Fleet | Tauri commands, read-only DB/JSONL, allowlisted CLI/helper and SSH | UI is unprivileged; helper mediates privileged calls | frontend tests, `docs/CONTROL_CENTER.md`, `docs/FLEET.md` |

### Python feature schema comparison

The Python CSV header is defined in `MetricsCollector._build_columns()` in
`sysspectogram/collect/metrics.py`. Order is part of the model input contract.

| Feature | Python source / unit | Current Rust source | Compatibility status |
| --- | --- | --- | --- |
| `timestamp` | `time.time()`, Unix seconds | `now_unix()`, Unix seconds | Similar wall timestamp; not a rate clock |
| `cpu_percent` | `psutil.cpu_percent`, percent | `/proc/stat` aggregate delta, percent | Different sampling and guest/iowait semantics require parity test |
| `cpu_core_0..15` | psutil per-core percentages, padded/truncated | `/proc/stat` numbered CPU counters | Available after a valid baseline; CPU semantics still require parity evaluation |
| `ctx_switches_per_s` | psutil cumulative counter delta / elapsed seconds | `/proc/stat` `ctxt` delta | Available after a valid baseline |
| `interrupts_per_s`, `soft_interrupts_per_s` | psutil counters / elapsed seconds | `/proc/stat` `intr` and `softirq` deltas | Available after a valid baseline |
| `syscalls_per_s` | psutil `syscalls` if supported, otherwise zero | No portable counter exposed by this procfs sampler | Explicitly unavailable (`null`) |
| `mem_percent` | psutil virtual memory percent | MemTotal minus MemAvailable from procfs, percent | Similar in normal case, fallback and page-size semantics require tests |
| `swap_percent` | psutil swap percent | `SwapTotal` and `SwapFree` from `/proc/meminfo` | Available when both fields exist |
| `pgfault_per_s`, `pgmajfault_per_s` | `/proc/vmstat` counters / elapsed seconds | `/proc/vmstat` deltas | Available after both counters have valid baselines |
| `net_bytes_*_per_s`, `net_packets_*_per_s` | psutil host aggregate counters, includes loopback where reported | `/proc/net/dev`, includes loopback; per-interface deltas are summed | Semantics still need live parity evaluation |
| `sock_established`, `sock_listen` | `/proc/net/tcp` and `tcp6`, refreshed every configured N samples | Same procfs tables, refreshed every fifth Rust sample | Available on refresh ticks; other ticks are marked skipped |
| `disk_read/write_bytes_per_s`, `disk_read/write_count_per_s` | psutil aggregate disk counters / elapsed seconds | `/proc/diskstats`; sums only `/sys/block` root devices, 512-byte sectors, per-device deltas | Sampled after a valid baseline; validate against the installed psutil/kernel pair |
| `gpu_util_percent`, `gpu_mem_percent` | optional NVIDIA CLI; first GPU only, soft-fail zero | Not collected by Rust | Explicitly unavailable (`null`) |

`sysspectogram.ml.infer` and `infer_onnx` read model `meta.json` column order.
The collector schema therefore cannot silently change during this work.

### Compatibility matrix

| Surface | Evidence at baseline | Status |
| --- | --- | --- |
| Python CLI | `tests/test_cli_parity.py`, CLI parser | Targeted tests passed |
| CSV / model feature order | `MetricsCollector.columns`, model metadata readers | Existing contract documented; full Rust parity absent |
| Agent protocol | `sysspectogram.metrics.v1`, `sysspectogram.agent.v1` | Targeted bridge tests passed |
| Guard-core protocol | Unix socket bridge and `tests/test_guard_core_bridge.py` | Targeted tests passed |
| ONNX | Python and optional Rust scorer paths | Python parity tests passed; Rust host-vs-agent parity not established |
| Telegram / Control Center / Fleet | Existing Python integrations and Tauri modules | No changes or dedicated baseline integration run |
| Helper / privilege boundary | Unix peer credentials and operation allowlist | No changes or privileged actions exercised |
| systemd / packaging | CI, release workflow and service units | No install or release build run |
| Existing configurations | `scripts/check_bundled_configs.py` | Passed |

### Baseline commands

| Command | Result |
| --- | --- |
| `/usr/bin/python -m pytest -q ...` | Not run successfully: system interpreter has no pytest |
| `.venv/bin/python -m pytest -q tests/test_agent_bridge.py tests/test_agent_auth.py tests/test_guard_core_bridge.py tests/test_collect_labeled.py tests/test_cli_parity.py tests/test_onnx_parity.py` | 14 passed, 2 skipped |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo test --manifest-path agent/Cargo.toml --locked --no-default-features` | 46 passed; 1 ignored; integration tests 1 passed, 2 ignored |
| `cargo test --manifest-path guard-core/Cargo.toml --locked` | 18 passed |
| `python scripts/check_bundled_configs.py` | Passed |

These original baseline commands were correctness checks. Later performance
measurements and their limits are recorded in the Phase 1 report below.

## Phase 1 progress

The extended sampler keeps `agent.metrics_shadow` as the only comparison mode.
Promotion stays disabled: `syscalls_per_s` and NVIDIA fields are unavailable,
CPU/guest/iowait semantics have not been proven equal, and no frozen host model
artifacts are present. Rust sample history remains capped at 300 (default 60);
TCP state is refreshed every fifth sample, with skipped ticks made explicit.

Implemented a shared counter-rate fixture consumed by Python and Rust. The
helper returns no rate for missing baselines, counter resets, invalid elapsed
time, or non-finite intervals. The legacy Python CSV adapter continues to
represent unavailable rates as `0.0` to preserve its existing numeric schema.
Python rate intervals now use `time.monotonic()` while row timestamps remain
wall-clock Unix seconds. Rust CPU/network rate code rejects reset deltas and
uses saturating arithmetic for procfs totals and memory subtraction. CPU,
memory and network files are read and parsed before any sampler baseline
advances; CPU rates use monotonic elapsed time. Network baselines are keyed by
interface, so a new or reappearing interface cannot produce a first-sample
counter spike. Rust
procfs CPU and memory rows that are missing or malformed now return an explicit
`InvalidData` error instead of a synthetic zero measurement. Python rate helpers
reject non-finite elapsed intervals and values.
Rust CPU totals exclude Linux `guest` and `guest_nice` fields because those are
already included in user/nice counters. A fixture test pins this arithmetic.
Rust network sampling includes all valid interfaces, including loopback, to
match psutil's host aggregate scope. It computes counter deltas per interface
before summing rates. Malformed `/proc/net/dev` rows are reported as unavailable
instead of silently skipped.

The existing Rust guard-core RuleEngine previously retained source-IP map
entries after their time windows expired and accepted unbounded unique sources.
Auth-failure and inbound source-port windows now prune expired entries and cap
each source map at 4,096 keys. Inputs beyond capacity are ignored for those
per-source windows until expired entries are reclaimed. Port-level flood
tracking remains keyed by the finite port range. Test coverage verifies both
source maps stay within the cap under 5,000 distinct synthetic addresses.

The Python agent bridge also validates finite metric values, CPU/memory
percentage bounds and non-negative packet/byte rates before invoking callbacks.
Existing peer-credential and alert-HMAC checks remain ahead of dispatch.
Older valid `metrics.v1` payloads retain defaults for optional packet/byte-rate
fields and may omit the sampler instance id.
Incident normalization rejects non-finite timestamps and score fields so invalid
JSON numeric extensions cannot contaminate incident ordering or risk summaries.

This is an initial correctness slice. It does not provide Python/Rust feature
parity. The Rust agent also sends an additive feature extension in `metrics.v1`:
`feature_order` follows the Python collector schema excluding `timestamp`,
`host_features` carries finite numbers or `null`, `unavailable_features`
identifies null entries, and `skipped_features` marks intentionally unsampled
values such as TCP state on four out of every five ticks. The bridge validates
the extension bounds, names, finite values, ordering and null/availability
consistency. Older readers can ignore the added fields and newer readers still
accept older agents. Shadow pairs compare ordered, available features also
present in the Python row and report missing, null or skipped features
separately. Disk counters now follow psutil's base-device filter and sector unit;
the exact local psutil/kernel pair still needs a measured comparison. Rate
fields remain unavailable until a valid baseline pair exists.
The agent is not yet used as an ML source. Its opt-in integration, bounded
diagnostic history, live shadow comparison, and performance measurements are
implemented. The opt-in setting
`agent.metrics_shadow` now connects
the Python host-sample callbacks and trusted agent-metrics callback to a
timestamp matcher. Matched pairs report finite field deltas to console every
ten matches. It compares all finite fields available from both sources,
including packet and byte rates, records timestamp skew, full/partial pair
counts, per-field deltas and comparison counts, and counts missing, null,
unavailable and intentionally skipped features. It also counts invalid, expired
and capacity-evicted samples, and
retains at most 120 pending samples per source plus 120 recent matches. Pending
freshness uses monotonic receive time. When the instance id is present, an
agent instance change clears pending Rust and Python samples so comparisons do
not cross agent restarts. The new instance-id field is optional and old
messages remain accepted; a legacy agent restart cannot be distinguished by
id. Shadow does not
write sensitive event content to disk or change
the Python rows used by the ML window. Current output is diagnostic only.

This matcher compares only fields currently present in both sources. CPU and
memory semantics and network aggregation still need live evaluation, so the
deltas are observations and are not a parity gate. Shadow integration has not
been used to promote Rust metrics into guard or ML.

### Checks after the initial slice

| Command | Result |
| --- | --- |
| `.venv/bin/python -m pytest -q tests/test_telemetry_rates.py tests/test_collect_labeled.py tests/test_agent_bridge.py tests/test_agent_auth.py tests/test_guard_core_bridge.py tests/test_cli_parity.py tests/test_onnx_parity.py` | 21 passed, 1 skipped |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo test --manifest-path agent/Cargo.toml --locked --no-default-features` | 47 passed; 2 ignored; one integration test passed and two ignored |
| `cargo test --manifest-path guard-core/Cargo.toml --locked` | 18 passed |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo clippy --manifest-path agent/Cargo.toml --locked --no-default-features --all-targets -- -D warnings` | Passed after moving test module after runtime items |
| `rustfmt --check agent/src/metrics.rs` | Passed |
| `cargo fmt --manifest-path agent/Cargo.toml --all --check` | Fails on existing formatting diffs across unrelated agent files. They were not reformatted |
| `.venv/bin/python -m pytest -q -m 'not nft_real'` | Initial telemetry changes: 655 passed, 5 skipped, 12 deselected |
| `.venv/bin/python -m pytest -q tests/test_metrics_shadow.py tests/test_telemetry_rates.py tests/test_config_policy.py tests/test_bundled_config.py tests/test_agent_bridge.py tests/test_agent_auth.py tests/test_guard_core_bridge.py` | 30 passed after shadow integration |
| `.venv/bin/python -m pytest -q tests/test_settings_schema.py tests/test_metrics_shadow.py tests/test_telemetry_rates.py tests/test_config_policy.py tests/test_bundled_config.py` | 27 passed after synchronizing config overlay allowlists |
| `cargo test --manifest-path helper/Cargo.toml --locked` | 10 passed |
| `.venv/bin/python -m pytest -q -m 'not nft_real'` after guard shadow integration and overlay allowlist fix | 659 passed, 5 skipped, 12 deselected. One pre-existing multiprocessing deprecation warning |
| `.venv/bin/python -m pytest -q -m 'not nft_real'` after incident normalization validation | 662 passed, 5 skipped, 12 deselected. One pre-existing multiprocessing deprecation warning |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo test --manifest-path agent/Cargo.toml --locked --no-default-features` after procfs parsing tests | 51 passed; 2 ignored; one integration test passed and two ignored |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo build --manifest-path agent/Cargo.toml --locked --release --no-default-features` after loopback/guest-counter updates | Passed |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo test --manifest-path agent/Cargo.toml --locked --no-default-features` after monotonic/atomic/per-interface sampler and transport diagnostics | 54 passed; 2 ignored; one integration test passed |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo clippy --manifest-path agent/Cargo.toml --locked --no-default-features --all-targets -- -D warnings` after sampler and transport updates | Passed |
| Python venv pytest `tests/test_metrics_shadow.py tests/test_agent_bridge.py tests/test_telemetry_rates.py tests/test_guard_core_bridge.py` | 23 passed |
| Python venv pytest `tests/test_agent_bridge.py tests/test_incident_correlator.py` after shared wire fixtures and process identity | 17 passed |
| Rust agent targeted golden contract tests and root-alert identity test | 3 passed |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo test --manifest-path agent/Cargo.toml --locked --no-default-features` after isolated sampler thread | 56 passed; 2 ignored; one integration test passed |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo clippy --manifest-path agent/Cargo.toml --locked --no-default-features --all-targets -- -D warnings` after isolated sampler thread | Passed |
| `SYSSPECTOGRAM_SKIP_EBPF=1 cargo build --manifest-path agent/Cargo.toml --locked --release --no-default-features` after isolated sampler thread | Passed |
| `cargo test --manifest-path guard-core/Cargo.toml --locked` after bounded flood-window helper | 21 passed |
| Full Python regression `.venv/bin/python -m pytest -q -m 'not nft_real'` after history/config/shadow work | 666 passed, 5 skipped, 12 deselected, one pre-existing multiprocessing warning |
| Full Python regression after event identity and cross-language fixtures | 670 passed, 5 skipped, 12 deselected, one pre-existing multiprocessing warning |
| Targeted Python bridge/normalization/shadow tests after identity bounds | 26 passed |
| Latest full Python regression after bounded identity validation | 672 passed, 5 skipped, 12 deselected, one pre-existing multiprocessing warning |
| Full Python regression on the current branch | 679 passed, 13 skipped, one pre-existing multiprocessing warning |
| Full Python regression after bounded incident-store retention | 697 passed, 13 skipped, one pre-existing multiprocessing warning |
| Full Python regression after incident-store record, age, disk limits and streaming lookup | 700 passed, 13 skipped, one pre-existing multiprocessing warning |
| Incident-store retention, disk cap, permissions, corrupt-row, oversized-write and streaming lookup tests | 7 passed; settings/config tests 36 passed; helper tests 10 passed |
| Codex Security diff review of 54 changed-file entries | Completed; 0 reportable findings. Source-only review, without privileged eBPF attach or frozen host-model parity |
| Codex Security diff review of 54 changed-file entries | Completed; 0 reportable findings. Source-only review, without privileged eBPF attach or frozen host-model parity |
| Targeted Python incident, bridge, metrics-shadow and telemetry-rate tests after risk explanations | 35 passed |
| Python CI Ruff selection on changed incident/CLI files and `git diff --check` | Passed |
| Rust agent suite after event identity and cross-language fixtures | 59 passed; 2 ignored; one integration test passed |
| Rust agent suite on the current branch | 63 passed; 2 ignored; one integration test passed |
| `cargo test --manifest-path helper/Cargo.toml --locked` | 10 passed |
| `cargo test --manifest-path guard-core/Cargo.toml --locked` after egress/cooldown caps | 23 passed |
| `cargo clippy --manifest-path guard-core/Cargo.toml --locked --all-targets -- -D warnings` | Passed |
| `python scripts/check_bundled_configs.py` and `git diff --check` | Passed |
| Ruff with repository CI selection `--select E9,F63,F7,F82` on changed Python files | Passed |
| Ruff default selection on touched Python files | Reports existing broad lint findings in `guard.py` and typing-style findings; project CI intentionally selects E9/F63/F7/F82 |
| Helper Clippy with `-D warnings` | Fails on existing warnings in `helper/src/ops.rs` (dead code and style lints). Helper unit tests pass |
| Full Python regression after expanded sampler, v2 alert provenance and timestamp-source adapter | 703 passed, 5 skipped, 12 deselected; one existing multiprocessing `fork()` deprecation warning |
| Full agent suite after feature sampler and dual HMAC signatures | 79 unit tests passed; 1 integration test passed; 2 privilege-dependent tests ignored |
| Agent Clippy `--all-targets -- -D warnings`, Cargo fmt check, changed-file Ruff CI selection, bundled config check and `git diff --check` | Passed |
| Current full Python regression after runtime diagnostics integration | 709 passed, 5 skipped, 12 deselected; one existing multiprocessing `fork()` deprecation warning |
| Runtime diagnostics bridge, LiveBus, auth and Prometheus tests after source-status UI integration | 30 passed |
| Evidence, incident correlation, host filtering and redaction tests | 32 passed |
| Control Center after evidence action-count display | Svelte check passed with 0 warnings; 6 frontend tests passed; Vite production build passed |
| Control Center Tauri backend `cargo check --locked` | Passed |
| `cargo test --manifest-path agent/Cargo.toml --locked` with eBPF | 87 passed; 1 integration test passed; 2 privilege-dependent cases ignored |
| `cargo test --manifest-path agent/Cargo.toml --locked --features onnx` with eBPF | 87 passed; 1 integration test passed; 2 privilege-dependent cases ignored |
| Release builds: userspace/no-default, ONNX/no-default, and eBPF/default | Passed; binary sizes 1,644,976 bytes; 16,685,456 bytes; and 2,162,352 bytes respectively |
| Release build: eBPF + ONNX | Passed; binary size 17,196,912 bytes |
| Replay-cache hardening regression tests (`tests/test_agent_auth.py`) | 6 passed; invalid HMACs do not reserve nonces and authenticated replay state remains capped |
| Codex Security diff review of the 58-row captured working-tree snapshot | Completed; 58/58 inventory rows reviewed, 0 confirmed reportable findings. The immutable scan snapshot predates the replay-cache hardening listed above |
| Final Codex Security diff review after runtime diagnostics integration | Completed; 62/62 inventory rows reviewed, 0 confirmed reportable findings |
| Release agent `--help`, locked Cargo metadata for all Rust manifests, package smoke and version/config synchronization | Passed |

### Initial local resource sample

The repeatable harness is `scripts/benchmark_metrics_sources.py`. On 2026-11-28
the Python collector ran for 10 seconds at 200 ms intervals: 50 samples (5.00/s),
0.09 process CPU-seconds, 22.30 MB peak RSS, and 26.03/30.09/30.37 ms p50/p95/p99
per-call duration. The Rust userspace agent, with its metrics sampler isolated
in a dedicated thread and the same requested interval, emitted 51 samples
(5.04/s), used 2.12 process CPU-seconds, and peaked at 3.95 MB RSS. Rust sample
interarrival was 200.002/200.028/200.088 ms at p50/p95/p99.

This is not an apples-to-apples performance result: Python measures only
`MetricsCollector.sample()` while Rust measures the full agent process, which
also runs process and integrity watchers. The Rust run therefore shows lower
RSS and much higher total process CPU under different workloads. It does not
establish that Rust metrics collection is faster or cheaper, and does not
justify source promotion. No model parity or full feature-vector parity was
measured. Re-run both commands under an otherwise idle host and compare only
after the workloads are made equivalent:

```bash
python scripts/benchmark_metrics_sources.py python --duration-sec 30 --interval-ms 200
python scripts/benchmark_metrics_sources.py rust --duration-sec 30 --interval-ms 200
```

After adding the extended feature sampler, one short 12-second sample was run
at 1-second intervals with Python 3.14.7, psutil 7.2.2, rustc 1.98.1 and Linux
7.2.9 x86_64. Python collector: 12 samples, 26.88/33.54 ms p50/p95 call time,
0.03 process CPU-seconds and 22.29 MB peak RSS. The pre-change userspace agent
from the clean base checkout emitted 11 samples, used 2.75 CPU-seconds, peaked
at 3.96 MB RSS and had 1038.91/1043.15 ms p50/p95 interarrival. The updated
release agent emitted 13 samples, used 2.68 CPU-seconds, peaked at 4.10 MB RSS
and had 1000.00/1002.57 ms p50/p95 interarrival. These brief runs are noisy;
Python measured only the collector while both Rust runs measured the entire
agent. The candidate also contains other agent changes, so the readings do not
isolate sampler cost or support a performance claim.

Current regression after the extended sampler: Python `pytest -q -m 'not nft_real'`
reported 703 passed, 5 skipped and 12 deselected, with the existing
fork deprecation warning. Rust agent no-default-features suite reported 79
unit tests passed plus 1 integration test passed and 2 ignored; the ignored
scenarios need elevated privileges.

### Live shadow observation after counter-name and core-padding fixes

Command: `PYTHONPATH=. .venv/bin/python scripts/benchmark_metrics_sources.py
shadow --duration-sec 20 --interval-ms 1000 --agent-bin
agent/target/release/sysspectogram-agent` (the checkout venv is located in the
clean sibling checkout at `/mnt/disk-e/python-work/python/SysSpectogram/.venv`).
The run produced 20 Python samples, 22 Rust datagrams, and 20 matched,
comparable pairs over 21.63 seconds. Median absolute timestamp skew was
3.99 ms; invalid, expired and incomplete pairs were all zero. The `ctxt`,
`intr` and `softirq` procfs counters now map to their Python feature names;
each was compared on 19 pairs, with one missing baseline sample. The 16-column
CPU feature contract was populated on every pair: cores 0–11 were skipped only
on the first baseline pair, and cores 12–15 were zero-padded to match the
collector's 16-core output on all 20 pairs.

This observation is diagnostic, not a parity pass. The median absolute deltas
were 0.072 percentage points for total CPU and 0.020 for memory; 95th-percentile
absolute deltas were 0.280 and 0.072 respectively. Network byte-rate p95
deltas were about 2.79 KB/s receive and 2.34 KB/s send. The page-fault-rate
median absolute delta was about 839/s; context-switch and interrupt rate p95
deltas were about 146/s and 80/s. Disk-write rate had a 563 KB/s maximum delta
and 563 KB/s p95, while its median was about 1.89 KB/s. The small run was on a
busy host and synchronous samplers do not share an exact counter boundary;
these measurements show unresolved differences and noise, especially for
high-volume counters. They do not establish equivalent semantics or support a
performance claim. GPU and syscalls remained unavailable in all pairs; TCP
state was intentionally skipped on 16 of 20 matched pairs. Rust remains
diagnostic-only, with Python supplying guard and model rows.

The environment was Linux x86_64, kernel `7.2.9-arch1-1`, Python 3.14.7,
psutil 7.2.2, rustc 1.98.1, Cargo 1.98.1, and clang available. The installed
Rust target list did not include `x86_64-unknown-linux-musl`, so the workflow's
musl release target was not built locally. No frozen host inference artifacts
were present in `artifacts/` or `dataset/`.

Additional local verification on 2026-11-28: full Python suite excluding the
privileged `nft_real` marker completed with 705 passed, 5 skipped and 12
deselected; Control Center `npm run check`, `npm test` (6 passed), and
`npm run build` passed; `scripts/check_bundled_configs.py`,
`scripts/check_versions.py`, `scripts/package-smoke.sh`, the repository CI Ruff
selection, Rust formatting, and `git diff --check` passed. The default
eBPF-enabled agent test build compiled the BPF object and passed 87 unit tests;
one integration test passed and two privilege-dependent cases were ignored.
The no-default-features agent suite passed 80 unit tests (serial rerun), one
integration test and two ignored cases. Guard-core passed 23 tests, helper
passed 10, and guard-core Clippy passed. The first all-at-once concurrent Rust
run had one `pidfile_with_foreign_pid_not_trusted` failure; its exact isolated
rerun, serial full suite, and eBPF-enabled full suite all passed, so it was not
reproducible and no product change was made for it. Control Center's Rust/Tauri
bundle, musl release, live privileged eBPF attach, nft namespace integration,
and package installation were not run locally.

## Phase 2 progress: event contract adapters

`agent/common` is the fixed-size C-compatible eBPF `ProbeEvent` layout; it has
no timestamp, host identity or JSON schema. It remains a kernel/userspace ABI
and is not being overloaded as a general incident record. The actual alert
contract is `sysspectogram.agent.v1` in `AgentAlert`. Shared golden current and
legacy fixtures are now parsed by both Rust and Python. Optional fields remain
omittable, and the Python listener continues to check socket credentials and
schema before dispatch.

New Rust alerts get a per-event ID plus `source`, `source_quality` and
`timestamp_source: agent_emit_time` metadata. The timestamp source explicitly
states that `ts` is emission time rather than a kernel occurrence timestamp.
The bridge validates bounded values and keeps legacy alerts valid. For
backwards-compatible critical-alert HMAC, new agents send both the original v1
signature and an `hmac_v2` signature that binds event ID, source quality and
timestamp provenance; the
new guard requires v2 when metadata is present, while older guards can verify
the v1 signature. The guard carries metadata into live alerts, JSONL and
webhooks, and incident normalization retains valid fields. The shared eBPF
`ProbeEvent` remains an unchanged fixed-size C ABI; IDs are assigned at the
userspace alert boundary.

Root-process alerts also carry optional `boot_id` and
`process_start_time_ticks` when ProcWatcher has both pieces from `/proc`.
Incident normalization uses `boot_id:pid:start_ticks` as a `process` entity
when complete identity is available. Other events without process start
identity still have PID-reuse ambiguity. Python-generated perimeter and host
anomaly events may omit IDs; live cross-source correlation and complete golden
fixtures for every producer remain open.

The existing `incidents list` CLI streams JSONL lines and retains at most
100,000 events by default (configurable up to 1,000,000). A timestamp heap
selects the newest events across all sources independent of source-file order;
source rows over 1 MiB are skipped and the summary prints `dropped_events` for
records excluded by the global event cap. This bounds the CLI's in-memory
correlation batch, but the lower-level `correlate()` function remains a batch
API and does not impose its own event limit. Incident-store retention and
incremental live correlation remain separate concerns.

## Phase 3 progress: bounded correlation and identity

Batch correlation sorts late-delivered events by event timestamp before
building timelines. It deduplicates only when a source supplies a bounded
`event_id`, scoped by host, and merges richer duplicate severity, risk,
provenance and entity data instead of keeping the first partial mirror. Records
without IDs keep their existing behavior.
The Rust `guard-core` RuleEngine also prunes its auth-failure and per-source
port windows and caps each source map at 4,096 entries. Inbound-flood windows
store one last-seen timestamp per distinct source and are capped per port, so
repeated hits cannot evict other active sources. Seen-egress history is capped
at 16,384 keys, and cooldown
state at 4,096 keys with oldest-entry eviction under pressure. Incident records
now include a `risk_explanation` list with event count, highest severity,
distinct rules, shared entity types, and whether a source score was present.
This explains supplied evidence without treating the heuristic score as a
calibrated probability. Capacity and explanation tests cover these additions.

This still does not add a live cross-source correlation daemon. New Rust alerts
now generate event IDs, while other producers can still omit them. The direct
`correlate()` batch API has no
own input limit; the CLI bounds its batches before correlation. The incident
JSONL store now prunes by configurable age (default 365 days), record count
(default 10,000) and aggregate size (default 256 MiB). It ignores malformed or
oversized legacy lines and atomically rewrites retained records with owner-only
permissions. Correlation still runs as a batch when the CLI refreshes the store.

## Phase 7 progress: incident diagnostics surface

The incident detail screen in Control Center now displays the additive
`risk_explanation` factors alongside the supplied numeric risk score and
existing grouping reason. The field is optional in the TypeScript contract so
previously saved `incident.v1` records continue to render. Markdown and HTML
incident reports include the same context. The live web dashboard now exposes
Rust metrics-stream state (`disabled`, `awaiting`, `healthy`, `stale`), last
sample age, receive/invalid/rate-limit counts, sample interval and callback
latency, plus shadow match/incomplete/expired/dropped/pending/restart counts.
The same stream metrics are available through the optional Prometheus exporter.
Per-probe eBPF attach/fallback status and individual Python collector source
health are still not surfaced in the UI.

## Phase 6 progress: bounded incident evidence

An opt-in recorder snapshots normalized incident metadata and rule signals plus
only eight allowlisted host metrics from the existing SQLite time-series store.
It includes up to 100 response-action metadata records in the same bounded
window, filtered by host; raw action details and payloads are omitted. It records
up to 300 seconds before and 60 seconds after, with the total window bounded to
one hour and 360 points per metric. Raw alert messages, extras, command lines,
environment variables, traffic payloads and file contents are excluded.
Evidence capture runs when saved incidents are refreshed with
`incidents list` (including Control Center refresh); it is disabled by default.

Bundles are canonical JSON, limited to 1 MiB each and a configurable 1–10,240 MiB
aggregate; retention defaults to 7 days. A process lock serializes writes and
pruning. Files are mode 0600 in a mode 0700 directory, written through a synced
temporary file and atomic replacement. The incident record stores a SHA-256
reference; `incidents verify-evidence ID` checks it. This is an accidental
change check, not tamper-proof storage against local root. Existing timeseries
retention is reused; no second long-running daemon or raw traffic recorder was
added. An incident that is never refreshed through the CLI/UI does not trigger
a bundle. The separate incident
JSONL store is bounded by `incident_store.retention_days`,
`incident_store.max_records`, and `incident_store.max_disk_mb`; pruning happens
when that store is updated.

The Control Center detail view and HTML/Markdown reports display the evidence
summary. The UI shows a digest prefix; CLI verification checks the full digest.
The evidence payload stays local and is not transferred to Control Center.

## Phase 4 progress: network event sources

The existing optional `/proc/net/tcp*` sensor remains the unprivileged
fallback. It takes bounded snapshots, attributes socket inodes to process
`/proc/<pid>/fd` entries on a best-effort basis, and emits only new external
IPv4/IPv6 TCP sockets in `ESTABLISHED` or `SYN_SENT`. Its startup sample is a
baseline. The scan is opt-in because process and FD traversal costs scale with
the process table.

Added an optional Aya tracepoint probe for `sys_enter_connect` in the existing
BPF object. It captures only the fixed-size IPv4/IPv6 destination sockaddr and
process metadata; it does not inspect packet contents. The existing eBPF
runtime attaches this hook best-effort, so a missing/unsupported tracepoint does
not disable other probes. Valid external destinations normalize to
`agent_ebpf_connect`; the Python bridge validates and bounds destination fields,
and incident normalization retains the remote IP for correlation. Local,
unspecified and multicast destinations are filtered.

Limitations: this hook reports a syscall attempt, not its eventual return code,
and is architecture-sensitive to the existing x86 tracepoint context layout.
It sees datagram sockets only when they use `connect(2)`; it does not observe
unconnected `sendto(2)`/`sendmsg(2)` traffic, DNS resolution, packet contents,
connect calls made through uninstrumented paths, or final socket state. The
procfs fallback may miss short-lived sockets and cannot attribute across hidepid/permission
boundaries. Runtime attach has not been exercised here because it requires a
privileged host; kernel capability detection and graceful fallback are
available through the existing `mode: ebpf` startup path. No claim of complete
network visibility is made.

## Phase 5 progress: frozen preprocessing primitives

Added reusable Rust preprocessing for the existing pickle-free
`sysspectogram.scaler.json` v1 robust and MinMax payloads. It consumes an
already ordered row-major window, applies the Python `clip(lower=0) -> log1p ->
scaler.transform -> tanh(x/3)*0.5+0.5` sequence, and rejects invalid dimensions,
non-finite values, unsupported formats, and oversized windows. Rust Isolation
Forest window features now have a compatible helper for mean, population
standard deviation (`ddof=0`), maximum and linearly interpolated p95 in the
Python output order. Synthetic golden values were generated from the Python
implementation and compared within 1e-6.

This is not end-to-end model parity. `artifacts/` and `dataset/` contain only
`.gitkeep`; no frozen `cnn.onnx`, `scaler.json`, `iforest.ssf.npz`, or `meta.json`
was available for shape/operator/score comparison. The existing Rust
`OnnxScorer` scores a three-value agent-event vector, while the Python host
runtime uses ordered metric windows, CNN logits, the exported IF scorer and
weighted fusion. I did not connect the event scorer to host inference or change
runtime selection. Rust ONNX backend operator compatibility, full host IF
scoring, actual model parity, shadow inference and benchmark remain open until
frozen host artifacts can be exercised.

## Security review and final implementation boundary

An earlier Codex Security scan reviewed a 62-row working-tree snapshot against
base `1ecbfad61bd325fdc0bfacaf78cbc8e1b506b4f5`; its sealed report contained
no confirmed reportable findings in that snapshot. It covered provenance/HMAC, eBPF and procfs
event sources, bridge validation and runtime diagnostics, bounded storage,
evidence privacy, helper/guard behavior, configuration, packaging and UI.
The scan did not exercise privileged runtime operations or production
deployment.

Remaining validation gates are privileged eBPF runtime attach and real nft
namespace behavior, musl/package installation, and end-to-end host-model parity
with frozen artifacts. Per-probe eBPF fallback state and health for each Python
collector are not yet part of the runtime diagnostics UI. These were not
represented as completed or production-validated.

## Release review follow-up (2026-11-29)

A fresh GPT-6.2 Sol review of the full working-tree diff found compatibility,
availability, retention, and cross-process ban-state edge cases. The follow-up
fixes keep these behaviors explicit:

- Guard startup probes the installed agent's help text before passing optional
  network flags. Agent datagram sends, including best-effort signal alerts, have
  a 100 ms write timeout so a full receiver queue cannot block shutdown.
- Python and the privileged helper acquire the same root-owned lock under
  `/run/lock/` across nft state reads and mutations. A finite refresh therefore
  cannot race a helper promotion from timed to permanent.
- Incident loading skips legacy JSON rows with nonfinite/nonstandard numbers.
  Retention and capacity use `last_ts`, with `first_ts` fallback for older
  records. Incident timeline rows preserve valid event provenance fields.
- Snapshot cooldown identities include connection process identity; malformed
  non-string `comm` is rejected inside per-record validation. The generic
  version bump script now emits generic Debian notes instead of repeating
  v1.6.0 feature text in future releases.
- Frontend development dependencies were upgraded to patched Svelte/Vite/Vitest
  versions; local `npm audit` found zero vulnerabilities in either frontend.

Final local test/build counts and platform-specific release limitations are
recorded in the release-preparation plan and review ledger.

## Follow-up review remediation

A subsequent read-only review identified additional compatibility, queue
pressure, incident persistence, and timestamp-alignment defects. The follow-up
patch adds regression coverage and addresses those findings:

- Agent startup probes optional metrics-history support before passing the flag;
  malformed datagrams are isolated to their record. Python metrics rows from
  normal, fallback, and model paths enter shadow comparison before Rust values
  are applied.
- Connect probes now use a dedicated eBPF perf map and bounded userspace queue;
  the bridge budgets network and critical events independently. Procfs labels
  `SYN_SENT` as outbound, leaves established direction unknown, and deduplicates
  repeated descriptors. Routine network alerts remain quiet unless risk crosses
  the configured notification threshold.
- Permanent bans use an explicit request field. Missing/null TTL keeps the
  finite default; finite repeats refresh only entries confirmed to have a live
  timeout, while local expiry preserves entries confirmed permanent. Root
  mutations are serialized, and the helper serializes ban operations and checks
  nft timeout metadata before refreshing. An explicit permanent request can
  promote an exact timed member; a target overlapping an existing IPv6 prefix
  is refused instead of deleting the covering interval. Unreadable nft state
  fails closed, and stale cached entries do not suppress real bans after an
  out-of-process flush.
- Incident JSONL read/merge/write uses a stable sibling lock, and oversized
  lines no longer hide later valid records. Evidence filenames are content
  digests and existing bytes are never overwritten. Capture never prunes
  existing bundles; the explicit `incidents prune-evidence` command applies
  retention. Skipped capture preserves the latest reference inside the store
  transaction. Local metrics are attached only to incidents matching the local
  configured host ID; remote incidents do not receive host-local data.
  Unchanged bundles reuse their verified digest; the configured timeseries
  path is used.
- Agent mirror JSONL retains event, host, and process identity. Guard-core
  repeated-hit windows are bounded and event handling no longer sweeps every
  source queue. Process heatmap timestamps are captured with the exact matrix;
  unknown legacy times retain their sample positions and external matrices use
  relative indices. Live process fallback clears stale history timestamps that
  belonged to an empty matrix.

Verification after these changes: full Python suite passed (737 passed, 13
skipped; one pre-existing multiprocessing deprecation warning). The first run
reported one compatibility failure in a test backend that lacked the new
optional `permanent` argument; finite requests now omit that optional keyword,
and the regression passes. Rust suites pass with agent/eBPF 89 tests,
guard-core 24, and helper 11. Focused persistence/evidence/correlation tests
pass (35), and visualization tests pass (12). Live privileged eBPF attachment
and real nft set behavior remain untested in this environment. A schema-sync
test matcher was widened to accept rustfmt's multiline helper tuples.

The subsequent GPT-6.2 Sol medium review found additional Python 3.10 test
collection incompatibility, out-of-order JSONL truncation, stale cached
permanent bans, cross-host evidence attribution, concurrent evidence-reference
replacement, flood-source eviction, duplicate-event metadata loss, and stale
live-fallback chart labels. Each now has focused regression coverage. Both nft
parsers distinguish exact set members from overlapping IPv6 prefixes before
attempting timeout refresh or permanent promotion.
