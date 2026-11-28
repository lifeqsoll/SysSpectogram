"""Bridge: receive NDJSON agent alerts / metrics over a Unix datagram socket."""

from __future__ import annotations

import json
import ipaddress
import math
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from sysspectogram.agent_auth import needs_hmac, verify as verify_hmac


@dataclass
class AgentAlert:
    rule_id: str
    severity: str
    message: str
    host_id: str = ""
    ts: float = field(default_factory=time.time)
    pid: int | None = None
    ppid: int | None = None
    boot_id: str | None = None
    process_start_time_ticks: int | None = None
    comm: str | None = None
    path: str | None = None
    extras: dict = field(default_factory=dict)
    kind: str = "agent"
    ip: str | None = None
    port: int | None = None
    hmac_ok: bool | None = None
    event_id: str | None = None
    source: str | None = None
    source_quality: str | None = None
    timestamp_source: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentAlert:
        comm = data.get("comm")
        if comm is not None and (not isinstance(comm, str) or len(comm) > 128):
            raise ValueError("comm must be a string of at most 128 characters")
        sev = str(data.get("severity") or "medium").lower()
        if sev not in {"info", "low", "medium", "high", "critical"}:
            sev = "medium"
        kind = str(data.get("kind") or "agent").lower()
        if kind not in {"agent", "host"}:
            kind = "agent"
        boot_id = data.get("boot_id")
        if boot_id is not None and (
            not isinstance(boot_id, str) or not boot_id or len(boot_id) > 128
        ):
            raise ValueError("boot_id must be a non-empty string of at most 128 characters")
        start_ticks = data.get("process_start_time_ticks")
        if start_ticks is not None and (
            isinstance(start_ticks, bool)
            or not isinstance(start_ticks, int)
            or start_ticks < 0
            or start_ticks > 18_446_744_073_709_551_615
        ):
            raise ValueError("process_start_time_ticks must be a non-negative integer")
        provenance_keys = {"event_id", "source", "source_quality", "timestamp_source"}
        supplied_provenance = provenance_keys.intersection(data)
        event_id = data.get("event_id")
        source = data.get("source")
        source_quality = data.get("source_quality")
        timestamp_source = data.get("timestamp_source")
        if supplied_provenance:
            if supplied_provenance != provenance_keys:
                raise ValueError(
                    "provenance metadata must include event_id, source, source_quality and timestamp_source"
                )
            if (
                not isinstance(event_id, str)
                or not 1 <= len(event_id) <= 128
                or not event_id.isascii()
                or any(not (char.isalnum() or char in "._:-") for char in event_id)
            ):
                raise ValueError("provenance event_id is invalid")
            if (
                not isinstance(source, str)
                or not 1 <= len(source) <= 64
                or not source.isascii()
                or any(not (char.islower() or char.isdigit() or char in "_-.") for char in source)
            ):
                raise ValueError("provenance source is invalid")
            if not isinstance(source_quality, str) or source_quality not in {
                "direct",
                "sampled",
                "inferred",
                "derived",
                "unknown",
            }:
                raise ValueError("provenance source_quality is invalid")
            if timestamp_source != "agent_emit_time":
                raise ValueError("provenance timestamp_source is invalid")
        extras = dict(data.get("extras") or {}) if isinstance(data.get("extras"), dict) else {}
        rule_id = str(data.get("rule_id") or "agent_unknown")
        connect_ip = None
        connect_port = None
        if rule_id == "agent_ebpf_connect":
            try:
                connect_ip = str(ipaddress.ip_address(extras.get("remote_ip")))
                connect_port = extras.get("remote_port")
                if (
                    isinstance(connect_port, bool)
                    or not isinstance(connect_port, int)
                    or not 1 <= connect_port <= 65535
                ):
                    raise ValueError
            except (TypeError, ValueError):
                raise ValueError("connect destination is invalid") from None
            extras = {
                "remote_ip": connect_ip,
                "remote_port": connect_port,
                "source": "ebpf_sys_enter_connect",
            }
        if rule_id == "agent_network_snapshot":
            raw_connections = extras.get("connections")
            if not isinstance(raw_connections, list) or len(raw_connections) > 20:
                raise ValueError("network snapshot connections must be a bounded list")
            connections = []
            for row in raw_connections:
                if not isinstance(row, dict):
                    raise ValueError("network snapshot connection must be an object")
                pid = row.get("pid")
                port = row.get("remote_port")
                ticks = row.get("process_start_time_ticks")
                if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 0xFFFFFFFF:
                    raise ValueError("network snapshot pid is invalid")
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    raise ValueError("network snapshot remote_port is invalid")
                if isinstance(ticks, bool) or not isinstance(ticks, int) or not 0 <= ticks <= 0xFFFFFFFFFFFFFFFF:
                    raise ValueError("network snapshot process start time is invalid")
                if not isinstance(row.get("remote_ip"), str):
                    raise ValueError("network snapshot remote_ip is invalid")
                try:
                    remote_ip = str(ipaddress.ip_address(row["remote_ip"]))
                except (TypeError, ValueError):
                    raise ValueError("network snapshot remote_ip is invalid") from None
                connection_boot_id = row.get("boot_id")
                if connection_boot_id is not None and (
                    not isinstance(connection_boot_id, str) or not connection_boot_id or len(connection_boot_id) > 128
                ):
                    raise ValueError("network snapshot boot_id is invalid")
                state = row.get("state")
                if not isinstance(state, str) or state not in {"established", "syn_sent"}:
                    raise ValueError("network snapshot state is invalid")
                normalized_row = {
                    "pid": pid,
                    "process_start_time_ticks": ticks,
                    "remote_ip": remote_ip,
                    "remote_port": port,
                    "state": state,
                }
                if connection_boot_id is not None:
                    normalized_row["boot_id"] = connection_boot_id
                for string_key, limit in (("comm", 128), ("exe", 1024)):
                    value = row.get(string_key)
                    if value is not None:
                        if not isinstance(value, str) or len(value) > limit:
                            raise ValueError(f"network snapshot {string_key} is invalid")
                        normalized_row[string_key] = value
                connections.append(normalized_row)
            observed = extras.get("observed", len(connections))
            dropped = extras.get("dropped", 0)
            has_scan_counts = "scan_dropped" in extras or "connection_rows_omitted" in extras
            scan_dropped = extras.get("scan_dropped", 0)
            connection_rows_omitted = extras.get("connection_rows_omitted", 0)
            for key, value in (("observed", observed), ("dropped", dropped)):
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000:
                    raise ValueError(f"network snapshot {key} is invalid")
            for key, value in (
                ("scan_dropped", scan_dropped),
                ("connection_rows_omitted", connection_rows_omitted),
            ):
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000:
                    raise ValueError(f"network snapshot {key} is invalid")
            if observed < len(connections) or dropped > observed:
                raise ValueError("network snapshot counts do not match the connection list")
            if has_scan_counts and (
                connection_rows_omitted != dropped
                or observed != len(connections) + dropped
            ):
                raise ValueError("network snapshot omitted-row count does not match the connection list")
            extras = {
                "connections": connections,
                "observed": observed,
                "dropped": dropped,
                "process_attribution": "procfs_inode",
            }
            if has_scan_counts:
                extras["scan_dropped"] = scan_dropped
                extras["connection_rows_omitted"] = connection_rows_omitted
        return cls(
            rule_id=rule_id,
            severity=sev,
            message=str(data.get("message") or ""),
            host_id=str(data.get("host_id") or ""),
            ts=float(data.get("ts") or time.time()),
            pid=data.get("pid"),
            ppid=data.get("ppid"),
            boot_id=boot_id,
            process_start_time_ticks=start_ticks,
            comm=comm,
            path=data.get("path"),
            extras=extras,
            kind=kind,
            ip=connect_ip,
            port=connect_port,
            event_id=event_id,
            source=source,
            source_quality=source_quality,
            timestamp_source=timestamp_source,
        )


@dataclass
class MetricsSample:
    ts: float
    cpu_percent: float
    mem_percent: float
    net_packets_sent_per_s: float = 0.0
    net_packets_recv_per_s: float = 0.0
    net_bytes_sent_per_s: float = 0.0
    net_bytes_recv_per_s: float = 0.0
    host_id: str = ""
    agent_instance_id: str | None = None
    feature_order: tuple[str, ...] = ()
    host_features: dict[str, float | None] = field(default_factory=dict)
    unavailable_features: tuple[str, ...] = ()
    skipped_features: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MetricsSample:
        values = {
            "ts": float(data.get("ts") or time.time()),
            "cpu_percent": float(data.get("cpu_percent") or 0.0),
            "mem_percent": float(data.get("mem_percent") or 0.0),
            "net_packets_sent_per_s": float(data.get("net_packets_sent_per_s") or 0.0),
            "net_packets_recv_per_s": float(data.get("net_packets_recv_per_s") or 0.0),
            "net_bytes_sent_per_s": float(data.get("net_bytes_sent_per_s") or 0.0),
            "net_bytes_recv_per_s": float(data.get("net_bytes_recv_per_s") or 0.0),
        }
        if not all(math.isfinite(value) for value in values.values()):
            raise ValueError("metrics values must be finite")
        if not 0.0 <= values["cpu_percent"] <= 100.0:
            raise ValueError("cpu_percent must be between 0 and 100")
        if not 0.0 <= values["mem_percent"] <= 100.0:
            raise ValueError("mem_percent must be between 0 and 100")
        if any(
            values[key] < 0
            for key in (
                "net_packets_sent_per_s",
                "net_packets_recv_per_s",
                "net_bytes_sent_per_s",
                "net_bytes_recv_per_s",
            )
        ):
            raise ValueError("network rates must be non-negative")
        instance_id = data.get("agent_instance_id")
        if instance_id is not None and not isinstance(instance_id, str):
            raise ValueError("agent_instance_id must be a string")
        extension_keys = {"feature_order", "host_features", "unavailable_features", "skipped_features"}
        supplied_extension = extension_keys.intersection(data)
        feature_order: tuple[str, ...] = ()
        host_features: dict[str, float | None] = {}
        unavailable_features: tuple[str, ...] = ()
        skipped_features: tuple[str, ...] = ()
        if supplied_extension:
            if supplied_extension != extension_keys:
                raise ValueError("metrics feature extension must include all three fields")
            raw_order = data["feature_order"]
            raw_features = data["host_features"]
            raw_unavailable = data["unavailable_features"]
            raw_skipped = data["skipped_features"]
            if (
                not isinstance(raw_order, list)
                or len(raw_order) > 64
                or not isinstance(raw_features, dict)
                or len(raw_features) > 64
                or not isinstance(raw_unavailable, list)
                or len(raw_unavailable) > 64
                or not isinstance(raw_skipped, list)
                or len(raw_skipped) > 64
            ):
                raise ValueError("metrics feature extension exceeds bounds or has invalid types")

            def valid_name(value: Any) -> bool:
                return (
                    isinstance(value, str)
                    and 1 <= len(value) <= 64
                    and value[0].isascii()
                    and value[0].islower()
                    and value[0].isalpha()
                    and all(char.isascii() and (char.islower() or char.isdigit() or char == "_") for char in value)
                )

            if any(not valid_name(name) for name in raw_order) or len(set(raw_order)) != len(raw_order):
                raise ValueError("feature_order must contain unique metric names")
            if set(raw_features) != set(raw_order):
                raise ValueError("host_features keys must match feature_order")
            for name, value in raw_features.items():
                if value is None:
                    host_features[name] = None
                    continue
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError("host feature values must be finite numbers or null")
                numeric = float(value)
                if not math.isfinite(numeric):
                    raise ValueError("host feature values must be finite numbers or null")
                host_features[name] = numeric
            if any(not valid_name(name) for name in raw_unavailable) or len(set(raw_unavailable)) != len(raw_unavailable):
                raise ValueError("unavailable_features must contain unique metric names")
            unavailable_features = tuple(raw_unavailable)
            if any(not valid_name(name) for name in raw_skipped) or len(set(raw_skipped)) != len(raw_skipped):
                raise ValueError("skipped_features must contain unique metric names")
            skipped_features = tuple(raw_skipped)
            expected_unavailable = {name for name, value in host_features.items() if value is None}
            if set(unavailable_features) != expected_unavailable:
                raise ValueError("unavailable_features must identify exactly the null values")
            if not set(skipped_features).issubset(raw_order) or set(skipped_features) & expected_unavailable:
                raise ValueError("skipped_features must refer to available ordered metrics")
            feature_order = tuple(raw_order)
        return cls(
            **values,
            host_id=str(data.get("host_id") or ""),
            agent_instance_id=instance_id,
            feature_order=feature_order,
            host_features=host_features,
            unavailable_features=unavailable_features,
            skipped_features=skipped_features,
        )


def _peer_cred_from_ancillary(ancdata: list) -> tuple[int | None, int | None]:
    """Parse SCM_CREDENTIALS from recvmsg (required for AF_UNIX SOCK_DGRAM)."""
    for _level, typ, data in ancdata or []:
        if typ == getattr(socket, "SCM_CREDENTIALS", None) and data and len(data) >= 12:
            pid, uid, _gid = struct.unpack("3i", data[:12])
            return int(pid), int(uid)
    return None, None


def _peer_cred(sock: socket.socket) -> tuple[int | None, int | None]:
    """Legacy helper for connected sockets; prefer SCM_CREDENTIALS for datagram."""
    try:
        cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", cred)
        return int(pid), int(uid)
    except OSError:
        return None, None


class AgentSocketListener:
    def __init__(
        self,
        path: str | Path,
        on_alert: Callable[[AgentAlert], None] | None = None,
        *,
        on_metrics: Callable[[MetricsSample], None] | None = None,
        on_metrics_error: Callable[[str], None] | None = None,
        on_metrics_drop: Callable[[str], None] | None = None,
        on_alert_error: Callable[[str], None] | None = None,
        on_pids: Callable[[set[int]], None] | None = None,
        cooldown_sec: float = 60.0,
        require_same_uid: bool = True,
        max_alerts_per_min: int = 30,
        max_network_alerts_per_min: int = 120,
        max_metrics_per_sec: float = 2.0,
        hmac_secret: str | None = None,
        require_hmac_critical: bool = True,
    ) -> None:
        self.path = Path(path)
        self.on_alert = on_alert
        self.on_metrics = on_metrics
        self.on_metrics_error = on_metrics_error
        self.on_metrics_drop = on_metrics_drop
        self.on_alert_error = on_alert_error
        self.on_pids = on_pids
        self.cooldown_sec = cooldown_sec
        self.require_same_uid = require_same_uid
        self.max_alerts_per_min = max_alerts_per_min
        self.max_network_alerts_per_min = max_network_alerts_per_min
        self.max_metrics_per_sec = max_metrics_per_sec
        self.hmac_secret = hmac_secret
        self.require_hmac_critical = require_hmac_critical
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._cooldown: dict[str, float] = {}
        self._alert_times: list[float] = []
        self._network_alert_times: list[float] = []
        self._critical_alert_times: list[float] = []
        self._last_metrics = 0.0
        self._self_uid = os.getuid()
        self.allowed_pids: set[int] | None = None
        self.allowed_exe_paths: set[str] = set()
        self.expected_exe_sha256: str | None = None
        self.on_exe_mismatch: Callable[[int, str], None] | None = None

    def set_allowed_pids(self, pids: set[int] | None) -> None:
        self.allowed_pids = pids

    def set_exe_seal(self, paths: set[str], sha256: str | None = None) -> None:
        self.allowed_exe_paths = {str(Path(p).resolve()) for p in paths if p}
        self.expected_exe_sha256 = sha256

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        if self.path.exists():
            self.path.unlink(missing_ok=True)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            # Needed so recvmsg yields SCM_CREDENTIALS for datagram peers.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        except OSError:
            pass
        sock.bind(str(self.path))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        sock.settimeout(1.0)
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="agent-sock", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass

    def _rate_ok_alert(self, alert: AgentAlert) -> bool:
        now = time.time()
        if alert.severity in {"high", "critical"}:
            times = self._critical_alert_times
            limit = self.max_alerts_per_min
        elif alert.rule_id in {"agent_ebpf_connect", "agent_network_snapshot", "agent_connect_burst"}:
            times = self._network_alert_times
            limit = self.max_network_alerts_per_min
        else:
            times = self._alert_times
            limit = self.max_alerts_per_min
        times[:] = [t for t in times if now - t < 60.0]
        if limit <= 0 or len(times) >= limit:
            return False
        times.append(now)
        return True

    @staticmethod
    def _cooldown_key(alert: AgentAlert) -> str:
        extras = alert.extras or {}
        identity = f"{alert.rule_id}:{alert.pid}:{alert.path}"
        if alert.rule_id in {"agent_ebpf_connect", "agent_network_snapshot", "agent_connect_burst"}:
            if extras.get("remote_ip") is not None:
                identity += f":{extras.get('remote_ip')}:{extras.get('remote_port')}"
            elif isinstance(extras.get("connections"), list):
                endpoints = sorted(
                    (
                        f"{item.get('boot_id', '')}:{item.get('pid')}:{item.get('process_start_time_ticks')}"
                        f"@{item.get('remote_ip')}:{item.get('remote_port')}"
                    )
                    for item in extras["connections"] if isinstance(item, dict)
                )
                identity += ":" + ",".join(endpoints[:20])
        return identity

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, anc, _flags, _addr = self._sock.recvmsg(65535, 1024)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            if self.require_same_uid or self.allowed_pids is not None:
                pid, uid = _peer_cred_from_ancillary(anc)
                if pid is None and uid is None:
                    # fallback for odd kernels / connected sockets
                    pid, uid = _peer_cred(self._sock)
                if self.require_same_uid:
                    if uid is None or uid < 0 or uid != self._self_uid:
                        continue
                if self.allowed_pids is not None:
                    if pid is None or pid <= 0 or pid not in self.allowed_pids:
                        continue
                if pid and (self.allowed_exe_paths or self.expected_exe_sha256):
                    from sysspectogram.trusted_pids import pid_matches_seal, resolve_exe

                    if not pid_matches_seal(
                        int(pid),
                        allowed_paths=self.allowed_exe_paths,
                        expected_sha256=self.expected_exe_sha256,
                    ):
                        exe = resolve_exe(int(pid))
                        if self.on_exe_mismatch:
                            try:
                                self.on_exe_mismatch(int(pid), str(exe or "?"))
                            except Exception:
                                pass
                        continue
            for line in data.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                schema = str(obj.get("schema") or "")
                kind = str(obj.get("kind") or "agent")
                if kind == "metrics":
                    if schema != "sysspectogram.metrics.v1":
                        continue
                    now = time.time()
                    if now - self._last_metrics < (1.0 / max(self.max_metrics_per_sec, 0.1)):
                        if self.on_metrics_drop:
                            try:
                                self.on_metrics_drop("rate_limited")
                            except Exception:
                                pass
                        continue
                    self._last_metrics = now
                    if self.on_metrics:
                        try:
                            sample = MetricsSample.from_dict(obj)
                        except Exception:
                            if self.on_metrics_error:
                                try:
                                    self.on_metrics_error("invalid_sample")
                                except Exception:
                                    pass
                            continue
                        try:
                            self.on_metrics(sample)
                        except Exception:
                            if self.on_metrics_error:
                                try:
                                    self.on_metrics_error("callback_error")
                                except Exception:
                                    pass
                    continue
                if kind == "pids":
                    # Guest process view for VMI cross-check (ADR 0003). Not an alert.
                    if schema != "sysspectogram.pids.v1" or self.on_pids is None:
                        continue
                    raw = obj.get("pids")
                    if isinstance(raw, list):
                        pids = set()
                        for x in raw:
                            if isinstance(x, bool) or not isinstance(x, (int, float)):
                                continue
                            if isinstance(x, float) and not x.is_integer():
                                continue
                            if int(x) > 0:
                                pids.add(int(x))
                        try:
                            self.on_pids(pids)
                        except Exception:
                            pass
                    continue
                if schema != "sysspectogram.agent.v1":
                    continue
                rule = str(obj.get("rule_id") or "")
                hmac_ok: bool | None = None
                try:
                    if self.hmac_secret:
                        hmac_ok = verify_hmac(self.hmac_secret, obj)
                        if needs_hmac(rule) and self.require_hmac_critical and not hmac_ok:
                            continue
                    alert = AgentAlert.from_dict(obj)
                except (TypeError, ValueError, OverflowError, UnicodeError):
                    if self.on_alert_error:
                        try:
                            self.on_alert_error("invalid_alert")
                        except Exception:
                            pass
                    continue
                if not self._rate_ok_alert(alert):
                    continue
                alert.hmac_ok = hmac_ok
                comm = (alert.comm or "").lower()
                risky = any(
                    comm == x or comm.startswith(x)
                    for x in (
                        "bash",
                        "sh",
                        "zsh",
                        "python",
                        "perl",
                        "ruby",
                        "node",
                        "curl",
                        "wget",
                        "nc",
                        "ncat",
                        "socat",
                    )
                )
                merged = dict(alert.extras or {})
                merged["risky_comm"] = risky
                merged["hmac_ok"] = hmac_ok
                alert.extras = merged
                key = self._cooldown_key(alert)
                now = time.time()
                prev = self._cooldown.get(key, 0.0)
                if now - prev < self.cooldown_sec:
                    continue
                self._cooldown[key] = now
                if len(self._cooldown) > 5000:
                    items = sorted(self._cooldown.items(), key=lambda kv: kv[1])
                    self._cooldown = dict(items[len(items) // 2 :])
                if self.on_alert:
                    try:
                        self.on_alert(alert)
                    except Exception:
                        pass
