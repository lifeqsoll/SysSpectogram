# Configuration reference

[English](CONFIG.md) · [Русский](CONFIG_RU.md)

Default file: [`configs/default.yaml`](../configs/default.yaml).  
Override path with the global flag `--config /path/to.yaml`.

CLI flags override selected keys when both are present (for example `--epochs` overrides `train.epochs`).

---

## `collector`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `interval_sec` | float | `1.0` | Sleep target between samples in `collect` / monitor sampling loop |
| `max_cores` | int | `16` | Fixed number of `cpu_core_*` columns (pad/truncate host cores) |
| `socket_sample_every` | int | `5` | Refresh ESTABLISHED/LISTEN counts every N samples (cheaper than every second) |

---

## `window`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `size` | int | `60` | Rows per window (seconds if `interval_sec` is 1) |
| `stride` | int | `5` | Step between windows in `build-dataset` and `analyze` |

CLI `--window` / `--stride` on `build-dataset` override these when set.

---

## `train`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `epochs` | int | `15` | CNN epochs (overridden by `--epochs`) |
| `batch_size` | int | `32` | DataLoader batch size |
| `lr` | float | `0.001` | Adam learning rate |
| `val_ratio` | float | `0.2` | Fraction of windows held out for validation when building the dataset |
| `seed` | int | `42` | RNG seed for split and training |
| `cnn_weight` | float | `0.6` | Weight of CNN anomaly probability in fusion |
| `iforest_weight` | float | `0.4` | Weight of Isolation Forest score in fusion |
| `recall_target` | float | `0.9` | Validation recall target used to pick the decision threshold |

Fusion is renormalized so the two weights sum to 1.

---

## `monitor`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `interval_sec` | float | `5` | Seconds between inferences (CLI `--interval`) |
| `cooldown_sec` | float | `60` | Minimum seconds between alerts (CLI `--cooldown`) |
| `top_processes` | int | `3` | How many processes to list on alert |

---

## `ensemble`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `default_threshold` | float | `0.5` | Fallback only; trained `artifacts/meta.json` threshold is used at inference |

## `forensic`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | bool | `false` | Save a privacy-filtered, bounded local evidence bundle when `incidents list` saves incidents |
| `retention_days` | int | `7` | Retention age applied by the explicit `incidents prune-evidence` command (1–3650 days) |
| `max_disk_mb` | int | `256` | Maximum aggregate JSON bundle storage; oldest files are pruned only by the explicit retention command (1–10240 MB) |

Bundles contain normalized rule signals and allowlisted metrics. Raw alert text,
extras, command lines, traffic payloads, and arbitrary file contents are omitted.
Files use owner-only permissions and include a SHA-256 reference for integrity
checks. A local hash detects accidental changes; it cannot prevent a compromised
root account from changing or deleting local evidence.

## `incident_store`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `retention_days` | int | `365` | Prune older incident records when the store is updated (1–3650 days) |
| `max_records` | int | `10000` | Maximum retained `incident.v1` records (1–100000); oldest first |
| `max_disk_mb` | int | `256` | Maximum incident JSONL store size in MB (1–10240); oldest first |

---

## `host` / `perimeter` / `recon` / `telegram` / `web` / `agent`

See `configs/default.yaml` and the Russian config doc for full tables. Env: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `WEBAPP_URL`.

Notable keys (see `configs/default.yaml` for the full file):

| Section | Key | Default | Meaning |
| --- | --- | --- | --- |
| `load_profile` | `lite` / `full` | `lite` | CPU budget (VPS vs VDS) |
| `runtime` | `prefer` | `onnx` | `onnx` \| `notorch` \| `torch_ml` (no artifacts → metrics-only) |
| `perimeter` | `scan_unique_ports` | `10` | Distinct destination ports per source IP → `port_scan_suspected` |
| `perimeter` | `public_ports` | `null` | Ports treated as expected/public (scan weight / Shield warn) |
| `perimeter` | `scan_unique_ips` | — | **Deprecated** alias of `scan_unique_ports` |
| `response` | `mode` | `observe` | `observe` \| `shield` \| `aggressive` \| `isolate` |
| `response` | `never_ban_cidrs` | `[]` | CIDRs that must never be auto-banned (your admin IP as `/32`) |
| `telegram` | `require_console_unlock` | `true` | Gate TG + web actions until `/unlock` |
| `telegram` | `api_proxy` | `""` | Optional localhost HTTP proxy for Bot API (`TELEGRAM_API_PROXY`); [TELEGRAM.md](TELEGRAM.md) |
| `telegram.notify` | `groups` / `rules` | see yaml | Push filters; live via `/notify` ([TELEGRAM.md](TELEGRAM.md)) |
| `agent` | `mode` | `userspace` | `userspace` or `ebpf` (attach needs root; musl release builds link eBPF) |
| `agent` | `require_hmac` | `true` | Reject unsigned critical agent rules |
| `agent` | `metrics_shadow` | `false` | Compare time-adjacent Rust CPU, memory and network fields with Python rows for diagnostics only |
| `agent` | `metrics_history` | `60` | Keep the latest 1–300 Rust samples in memory; default 60 |
| `agent.network_sensor.enabled` | bool | `false` | Optional process-attributed userspace TCP snapshots from procfs; no additional eBPF hooks |
| `agent.network_sensor.interval_sec` | int | `15` | Bounded process/socket scan interval (10–300 seconds) |
| `agent` | `root_watch` | `true` | Unexpected uid=0 via ProcWatcher ([ROOT_WATCH.md](ROOT_WATCH.md)) |
| `agent` | `root_learn_sec` | `300` | Baseline root PIDs before alert |
| `root_watch` | `enabled` | `false` | Python poller — only if agent disabled |
| `sessions` | `enabled` | `true` | Unexpected SSH → Kick / Ban |
| `kirk` | `trust` | `auto` | Probe IMA+SB/TPM → `best-effort` \| `measured` |
| `kirk` | `auto_isolate` | `false` | CRITICAL kirk → nft `ss_kirk` (set `allow_ssh_cidrs`) |
| `kirk` | `auto_isolate_host_risk` | `false` | Also isolate when host ML score ≥ threshold |
| `kirk` | `host_risk_threshold` | `0.99` | Host-risk isolate threshold |
| `kirk` | `vmi` | `false` | Reserved; live VMI → [VMI.md](VMI.md) |
| `alerts` | `sinks` | file jsonl | Fan-out `file` / `syslog` / `https` |
| `watchdog` | `phoenix` / `kernel_protect` | `true` / `false` | Twin + optional DKMS PID registry |
| `agent.fim` | `enabled` / `baseline_path` | profile | FIM poll + persisted baseline |
| `ensemble` | `host_weight` / `agent_weight` | see yaml | Fuse host ML + agent IF → `risk` |
| `guard_core` | `use_for_rules` / `use_for_risk` | `true` | Live RuleEngine / decide_risk over Unix socket ([ML.md](ML.md)) |
| `ml` | `mode` / `adaptive_thresholds` | `one_class` / `true` | Unsupervised default; per-rule severity EWMA |
| `supply_chain` | `enforce` | `false` | Verify manifest and minisign signature before model deserialization |
| `supply_chain` | `public_key` | `null` | Minisign public key file or key string used when enforcement is enabled |
| `supply_chain` | `manifest_name` | `artifacts.manifest.json` | Model manifest filename |
| `supply_chain` | `signature_name` | `artifacts.manifest.json.minisig` | Minisign sidecar filename |

---

## Environment notes

- Supply-chain enforcement is opt-in for compatibility. `configure` can enable it only when a public key is supplied. See [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md).
- Bundled wheel configs under `sysspectogram/resources/configs/` must stay identical to repo `configs/` (`scripts/check_bundled_configs.py` / CI).
- Changing `max_cores` or feature schema requires rebuilding the dataset and retraining; old artifacts will not match new column layouts.
