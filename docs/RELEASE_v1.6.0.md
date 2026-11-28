# SysSpectogram v1.6.0

**Released: 2026-11-29**

SysSpectogram 1.6.0 modernizes host telemetry and incident investigation while preserving Python as the production CSV and host-ML path. The release adds an opt-in Rust metrics shadow source, joins agent and perimeter events into a provenance-aware incident timeline, adds privacy-filtered evidence bundles, improves permanent-ban handling, and updates the Control Center and Fleet Center.

## Highlights

### Rust telemetry and event correlation

- The Rust agent now emits named host metrics, source-health information, and bounded history suitable for shadow comparison with Python. Rust does not silently replace Python: changing the metrics source remains an explicit configuration choice.
- Agent, Python bridge, and perimeter events carry shared event IDs, timestamps, host/process identity, and provenance. Duplicate IDs enrich existing incident metadata rather than inflating the event count.
- Optional outbound-connect telemetry uses eBPF when supported and a procfs fallback otherwise. Per-class queues and event-rate limits keep optional network events from crowding out critical alerts.
- Agent datagram writes and shutdown event drains are bounded so a stalled receiver or sustained event stream cannot prevent orderly shutdown.

### Incidents and evidence

- Incident history is bounded and retained by the latest event timestamp. Capacity limits keep the most recently active incidents instead of truncating by first-seen time.
- Evidence bundles are opt-in (`forensic.enabled: false` by default), privacy-filtered, bounded, and stored with owner-only access. Incident records retain immutable SHA-256 references; the CLI can verify bundles and prune them explicitly.
- Incident timelines preserve event IDs and provenance, tolerate malformed legacy JSON rows, and expose local `HH:MM:SS` labels on spectrogram time axes.
- The Control Center incident view includes the added timeline metadata.

### Ban handling and security fixes

- Permanent bans use an explicit `permanent` flag; missing or `null` TTL retains the finite default. Telegram's `perm` choice follows the explicit permanent mode.
- A finite automatic refresh will not downgrade an exact live permanent nftables member. Guard and helper serialize state checks and mutations through a shared root-owned lock. Confirmed manual active-SSH overrides still honor `never_ban`.
- Private targets allowed by configuration can be removed through the helper. Permanent iptables entries are preserved during finite refreshes, and overlapping IPv6 prefix operations fail safely.
- Release verification now uses an independently pinned minisign key. The `SHA256SUMS` generator excludes its own output from the files it hashes.

### Rust preprocessing and packaging

- Rust preprocessing includes fixture-checked scaler and Isolation Forest window-statistics operations. These fixtures cover selected transforms only; they do not claim end-to-end CNN or host-model score parity.
- Rust agent, helper, guard-core, Python package, Tauri apps, Debian metadata, and AUR metadata are synchronized to **1.6.0**.
- The release musl agent includes the eBPF feature and falls back to proc mode when probes cannot attach. Failure to create optional connect buffers does not disable the core probes.

## Compatibility and behavior changes

- Older agents remain usable with the additive, versioned metrics stream. Unsupported optional metrics and network-sensor flags are not passed during guard startup.
- Python remains the canonical CSV and host-ML input. No production source switch occurs without explicit opt-in.
- `ttl_sec: null` and a missing TTL remain finite. Clients request permanent bans explicitly.
- Legacy incident records with nonstandard or nonfinite JSON values are skipped rather than blocking subsequent refreshes.
- Evidence references survive incident refreshes that skip capture. Local time-series evidence is attached only when the incident host matches the configured local host ID or hostname; imported remote incidents are not attributed local metrics.

## Assets

CI attaches signed release assets to [the v1.6.0 GitHub release](https://github.com/lifeqsoll/SysSpectogram/releases/tag/v1.6.0):

| Group | Assets |
| --- | --- |
| Python stack | `sysspectogram-1.6.0-*.whl`, source archive, `sbom.spdx.json`, `SHA256SUMS` |
| Rust agent | `sysspectogram-agent-x86_64-linux-musl`, `.sha256`, and signatures |
| Privileged helper and headless install | `sysspectogram-helper-x86_64-linux`, `sysspectogram-helper-packaging.tgz`, `friend-day0.sh`, `install-helper-from-release.sh`, `friend-scripts.sha256`, and signatures |
| Control Center | Linux AppImage and `.deb`, `SHA256SUMS.desktop`, and signatures |
| Fleet Center | Linux AppImage/`.deb`, macOS `.dmg`, Windows installer, `SHA256SUMS.fleet-center`, and signatures |
| Optional profiles | `profile-*.tar.gz` and `SHA256SUMS.profiles` when profile packs are included |

All installable components should come from the same `v1.6.0` tag. Desktop filenames use `1.6.0` without the leading `v`. Minisign trusted comments use `sysspectogram v1.6.0 <filename>`.

## Install or upgrade

For a desktop install, download the Linux AppImage or `.deb` from the [release assets](https://github.com/lifeqsoll/SysSpectogram/releases/tag/v1.6.0). For a headless host, follow [INSTALL](INSTALL.md) or [INSTALL (Russian)](INSTALL_RU.md); use the release's signed `friend-day0.sh` and helper installer.

Verify signatures with the public key pinned in the install guide, independently of the release assets. Do not trust a public key downloaded only from the release being verified.

```bash
minisign -Vm <asset> -P 'RWQpTS7f641bPCuKPgJc2mbA/oBkH2Yen4gN1JTofbwvyfbS6yYmLD8F'
sha256sum -c SHA256SUMS
```

Use `SHA256SUMS.desktop` and `SHA256SUMS.fleet-center` for their corresponding groups, and verify each checksum manifest's `.minisig` signature too. See [INSTALL](INSTALL.md), [INSTALL (RU)](INSTALL_RU.md), and [FRIEND](FRIEND.md) for detailed installation and rollback steps.

## Known limitations

- Rust host preprocessing has fixture-level parity for selected transforms only. No frozen CNN/Isolation Forest host artifacts were available for end-to-end score parity, so Python remains the ML inference path.
- Network telemetry is best-effort. Procfs visibility depends on host configuration; eBPF needs compatible kernel support and privileges; a connect event does not prove that a TCP connection completed.
- Live eBPF attachment, privileged nftables namespace behavior, and installation on every supported distribution depend on the release CI/host environment.
- macOS and Windows Fleet Center builds are produced by their respective CI runners. Unsigned local Linux builds are development artifacts, not substitutes for the signed release assets.

## Documentation

- [README (English)](../README.md) · [README (Russian)](../README_RU.md)
- [Configuration](CONFIG.md) · [Agent](AGENT.md) · [Incidents and evidence](INCIDENTS.md)
- [Rust modernization](RUST_MODERNIZATION.md) · [CHANGELOG](../CHANGELOG.md)
