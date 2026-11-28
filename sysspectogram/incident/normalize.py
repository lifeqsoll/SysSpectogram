"""Normalize heterogeneous alert records (guard, agent, perimeter) for correlation."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import math
from typing import Any, Mapping

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_ENTITY_KEYS = ("pid", "comm", "path", "ip")
_IP_KEYS = ("ip", "src_ip", "remote_ip", "peer_ip")
_MAX_TOP_PIDS = 3


def to_epoch(value: Any) -> float | None:
    """Accept epoch seconds (int/float/numeric str) or ISO-8601 (with or without Z)."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        epoch = float(value)
        return epoch if math.isfinite(epoch) else None
    text = str(value).strip()
    try:
        epoch = float(text)
        return epoch if math.isfinite(epoch) else None
    except ValueError:
        pass
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _severity(event: Mapping[str, Any]) -> str:
    raw = str(event.get("severity") or "").strip().lower()
    if raw in SEVERITY_ORDER:
        return raw
    if str(event.get("type") or "") == "host_anomaly":
        score = _float(event.get("score"))
        thr = _float(event.get("threshold"))
        if score is not None and thr is not None and score >= thr:
            return "high"
        return "low"
    return "medium"


def _float(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _risk(event: Mapping[str, Any]) -> float | None:
    for key in ("risk", "score", "agent_score"):
        val = _float(event.get(key))
        if val is not None:
            return val
    extras = event.get("extras")
    if isinstance(extras, Mapping):
        val = _float(extras.get("agent_score"))
        if val is not None:
            return val
    return None


def _entities(event: Mapping[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    pid = event.get("pid")
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        boot_id = event.get("boot_id")
        start_ticks = event.get("process_start_time_ticks")
        if (
            isinstance(boot_id, str)
            and boot_id.strip()
            and isinstance(start_ticks, int)
            and not isinstance(start_ticks, bool)
            and start_ticks >= 0
            and start_ticks <= 18_446_744_073_709_551_615
            and len(boot_id.strip()) <= 128
        ):
            out["process"] = [f"{boot_id.strip()}:{pid}:{start_ticks}"]
        else:
            out["pid"] = [str(pid)]
    comm = str(event.get("comm") or "").strip()
    if comm:
        out["comm"] = [comm.lower()]
    path = str(event.get("path") or "").strip()
    if path:
        out["path"] = [path]
    for key in _IP_KEYS:
        ip = str(event.get(key) or "").strip()
        if ip:
            out.setdefault("ip", []).append(ip)
    extras = event.get("extras")
    if isinstance(extras, Mapping):
        remote_ip = str(extras.get("remote_ip") or "").strip()
        if remote_ip:
            out.setdefault("ip", []).append(remote_ip)
    top = event.get("top_processes")
    if isinstance(top, list):
        pids: list[str] = []
        for proc in top[:_MAX_TOP_PIDS]:
            if isinstance(proc, Mapping):
                p = proc.get("pid")
                if isinstance(p, int) and not isinstance(p, bool) and p > 0:
                    pids.append(str(p))
        if pids:
            out.setdefault("pid", []).extend(pids)
    extras = event.get("extras")
    connections = extras.get("connections") if isinstance(extras, Mapping) else None
    if isinstance(connections, list):
        for connection in connections[:20]:
            if not isinstance(connection, Mapping):
                continue
            conn_pid = connection.get("pid")
            boot_id = connection.get("boot_id")
            start_ticks = connection.get("process_start_time_ticks")
            if (
                isinstance(conn_pid, int)
                and not isinstance(conn_pid, bool)
                and conn_pid > 0
                and isinstance(boot_id, str)
                and boot_id.strip()
                and len(boot_id.strip()) <= 128
                and isinstance(start_ticks, int)
                and not isinstance(start_ticks, bool)
                and 0 <= start_ticks <= 18_446_744_073_709_551_615
            ):
                out.setdefault("process", []).append(
                    f"{boot_id.strip()}:{conn_pid}:{start_ticks}"
                )
            elif isinstance(conn_pid, int) and not isinstance(conn_pid, bool) and conn_pid > 0:
                out.setdefault("pid", []).append(str(conn_pid))
            remote_ip = connection.get("remote_ip")
            if isinstance(remote_ip, str):
                try:
                    out.setdefault("ip", []).append(str(ipaddress.ip_address(remote_ip)))
                except ValueError:
                    pass
            exe = connection.get("exe")
            if isinstance(exe, str) and exe.strip():
                out.setdefault("path", []).append(exe.strip()[:1024])
    for k in list(out):
        out[k] = sorted(set(out[k]))
    return out


def normalize(event: Mapping[str, Any], source_index: int = -1) -> dict[str, Any] | None:
    """Return a flat record or None when the event has no usable timestamp."""
    ts = to_epoch(event.get("ts"))
    if ts is None:
        return None
    rule = str(event.get("rule_id") or event.get("pattern") or event.get("type") or "unknown")
    normalized = {
        "ts": ts,
        "host_id": str(event.get("host_id") or ""),
        "kind": str(event.get("type") or "agent"),
        "rule_id": rule,
        "severity": _severity(event),
        "message": str(event.get("message") or "")[:300],
        "risk": _risk(event),
        "entities": _entities(event),
        "source_index": source_index,
    }
    event_id = event.get("event_id")
    if (
        isinstance(event_id, str)
        and 1 <= len(event_id) <= 128
        and event_id.isascii()
        and all(char.isalnum() or char in "._:-" for char in event_id)
    ):
        normalized["event_id"] = event_id
    source = event.get("source")
    if (
        isinstance(source, str)
        and 1 <= len(source) <= 64
        and source.isascii()
        and all(char.islower() or char.isdigit() or char in "_-." for char in source)
    ):
        normalized["source"] = source
    source_quality = event.get("source_quality")
    if isinstance(source_quality, str) and source_quality in {
        "direct",
        "sampled",
        "inferred",
        "derived",
        "unknown",
    }:
        normalized["source_quality"] = source_quality
    timestamp_source = event.get("timestamp_source")
    if timestamp_source == "agent_emit_time":
        normalized["timestamp_source"] = timestamp_source
    return normalized
