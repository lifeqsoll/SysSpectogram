"""Bounded, privacy-filtered incident evidence bundles.

Bundles contain normalized incident metadata, allowlisted metric samples, and
bounded response-action metadata. They intentionally exclude raw alert text,
action details and payloads, process command lines, traffic payloads, and
arbitrary file contents. Local hashes detect accidental changes; they do not
protect evidence from a compromised local root account.
"""

from __future__ import annotations

import hashlib
import hmac
import fcntl
import json
import math
import os
import re
import stat
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any, Mapping

SCHEMA = "evidence.v1"
MAX_BUNDLE_BYTES = 1_048_576
MAX_METRIC_POINTS = 360
MAX_SIGNALS = 200
MAX_ACTIONS = 100
MAX_RESPONSE_AUDIT_BYTES = 8 * 1024 * 1024
METRIC_ALLOWLIST = (
    "cpu_percent",
    "mem_percent",
    "swap_percent",
    "gpu_util_percent",
    "net_bytes_recv_per_s",
    "net_bytes_sent_per_s",
    "disk_write_bytes_per_s",
    "disk_read_bytes_per_s",
)
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _finite(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _safe_string(value: Any, limit: int = 256) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _snapshot_incident(incident: Mapping[str, Any]) -> dict[str, Any]:
    """Copy only fields needed to investigate; do not persist raw messages/extras."""
    entity_src = incident.get("entities")
    entities: dict[str, list[str]] = {}
    if isinstance(entity_src, Mapping):
        for kind in ("process", "pid", "comm", "path", "ip"):
            values = entity_src.get(kind)
            if isinstance(values, list):
                clean = [v for raw in values[:20] if (v := _safe_string(raw))]
                if clean:
                    entities[kind] = clean

    signals: list[dict[str, Any]] = []
    timeline = incident.get("timeline")
    if isinstance(timeline, list):
        for item in timeline[:MAX_SIGNALS]:
            if not isinstance(item, Mapping):
                continue
            ts = _finite(item.get("ts"))
            rule_id = _safe_string(item.get("rule_id"), 128)
            if ts is None or rule_id is None:
                continue
            severity = _safe_string(item.get("severity"), 16) or "medium"
            if severity not in SEVERITIES:
                severity = "medium"
            signals.append(
                {
                    "ts": ts,
                    "rule_id": rule_id,
                    "kind": _safe_string(item.get("kind"), 64) or "unknown",
                    "severity": severity,
                }
            )

    risk = _finite(incident.get("risk_max"))
    explanation = incident.get("risk_explanation")
    risk_explanation = (
        [s[:200] for raw in explanation[:12] if (s := _safe_string(raw, 200))]
        if isinstance(explanation, list)
        else []
    )
    rules = incident.get("rules")
    safe_rules = (
        sorted({s for raw in rules[:64] if (s := _safe_string(raw, 128))})
        if isinstance(rules, list)
        else []
    )
    return {
        "id": _safe_string(incident.get("id"), 128),
        "host_id": _safe_string(incident.get("host_id"), 128),
        "first_ts": _finite(incident.get("first_ts")),
        "last_ts": _finite(incident.get("last_ts")),
        "severity": _safe_string(incident.get("severity"), 16) or "unknown",
        "risk_max": risk,
        "risk_explanation": risk_explanation,
        "rules": safe_rules,
        "entities": entities,
        "signals": signals,
    }


def _metric_snapshot(
    metrics_path: Path, first_ts: float | None, last_ts: float | None
) -> dict[str, list[dict[str, float]]]:
    if first_ts is None or last_ts is None or not metrics_path.is_file():
        return {}
    # Keep the bundle window bounded to one hour, including up to five minutes
    # before the incident and one minute after its latest event.
    end = last_ts + 60.0
    start = max(first_ts - 300.0, end - 3600.0)
    out: dict[str, list[dict[str, float]]] = {}
    from sysspectogram.timeseries.store import TimeseriesStore

    try:
        store = TimeseriesStore(metrics_path)
    except Exception:
        return out
    try:
        available = set(store.metrics())
        for metric in METRIC_ALLOWLIST:
            if metric not in available:
                continue
            rows = store.window(metric, start, end)[-MAX_METRIC_POINTS:]
            clean: list[dict[str, float]] = []
            for ts, value in rows:
                ts_num, value_num = _finite(ts), _finite(value)
                if ts_num is not None and value_num is not None:
                    clean.append({"ts": ts_num, "value": value_num})
            if clean:
                out[metric] = clean
    except Exception:
        # Evidence capture is best-effort and must not fail incident handling.
        return out
    finally:
        store.close()
    return out


def _action_snapshot(
    audit_path: Path | None,
    first_ts: float | None,
    last_ts: float | None,
    incident_host: str | None,
) -> list[dict[str, Any]]:
    """Keep bounded action metadata for this incident window, never payloads."""
    if audit_path is None or first_ts is None or last_ts is None:
        return []
    path = Path(audit_path)
    if path.is_symlink() or not path.is_file():
        return []
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return []
            if info.st_size > MAX_RESPONSE_AUDIT_BYTES:
                handle.seek(info.st_size - MAX_RESPONSE_AUDIT_BYTES)
                handle.readline()  # discard a possibly partial first record
            rows: deque[dict[str, Any]] = deque(maxlen=MAX_ACTIONS)
            for raw_line in handle:
                if len(raw_line) > 16_384:
                    continue
                try:
                    item = json.loads(raw_line)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if not isinstance(item, Mapping):
                    continue
                ts = _finite(item.get("ts"))
                action = _safe_string(item.get("action"), 64)
                if ts is None or action is None or not first_ts - 300.0 <= ts <= last_ts + 60.0:
                    continue
                host_id = _safe_string(item.get("host_id"), 128)
                if incident_host and host_id != incident_host:
                    continue
                if not incident_host and host_id is not None:
                    continue
                rows.append(
                    {
                        "ts": ts,
                        "action": action,
                        "actor": _safe_string(item.get("actor"), 64) or "unknown",
                        "dry_run": item.get("dry_run") is True,
                        "ok": item.get("ok") is True,
                    }
                )
            return list(rows)
    except OSError:
        return []


def _prune_evidence(directory: Path, *, now: float, retention_days: int, max_bytes: int) -> None:
    cutoff = now - retention_days * 86_400
    files: list[tuple[float, Path, int]] = []
    for path in directory.iterdir():
        if path.is_symlink():
            path.unlink(missing_ok=True)
            continue
        if path.name.startswith(".bundle-") and path.suffix == ".tmp":
            path.unlink(missing_ok=True)
            continue
        if path.suffix != ".json" or not path.is_file():
            continue
        try:
            info = path.stat()
        except OSError:
            continue
        if info.st_mtime < cutoff:
            path.unlink(missing_ok=True)
        else:
            files.append((info.st_mtime, path, info.st_size))
    total = sum(size for _, _, size in files)
    for _, path, size in sorted(files):
        if total <= max_bytes:
            break
        try:
            path.unlink(missing_ok=True)
            total -= size
        except OSError:
            continue


def _store_encoded(
    directory: Path,
    *,
    filename: str,
    encoded: bytes,
    metrics_count: int,
    signal_count: int,
    action_count: int,
    digest: str,
    now: float,
    retention_days: int,
    max_disk_mb: int,
) -> dict[str, Any] | None:
    lock_path = directory / ".evidence.lock"
    lock_fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        target = directory / filename
        max_bytes = max_disk_mb * 1024 * 1024
        current_size = sum(
            p.stat().st_size
            for p in directory.glob("*.json")
            if p.is_file() and not p.is_symlink() and p != target
        )
        if len(encoded) > max_bytes or current_size + len(encoded) > max_bytes:
            return None

        if target.exists():
            try:
                fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                with os.fdopen(fd, "rb") as handle:
                    existing = handle.read(MAX_BUNDLE_BYTES + 1)
            except OSError:
                return None
            if existing != encoded:
                return None
        else:
            fd, temp_name = tempfile.mkstemp(prefix=".bundle-", suffix=".tmp", dir=directory)
            try:
                with os.fdopen(fd, "wb") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.link(temp_name, target, follow_symlinks=False)
                except FileExistsError:
                    with target.open("rb") as handle:
                        if handle.read(MAX_BUNDLE_BYTES + 1) != encoded:
                            return None
                os.unlink(temp_name)
                dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except Exception:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
                raise

        return {
            "schema": SCHEMA,
            "file": filename,
            "sha256": digest,
            "size_bytes": len(encoded),
            "metrics_samples": metrics_count,
            "signal_count": signal_count,
            "action_count": action_count,
        }
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _verified_reference_payload(
    reference: Mapping[str, Any] | None, evidence_dir: Path
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    if not isinstance(reference, Mapping):
        return None
    filename = reference.get("file")
    digest = reference.get("sha256")
    if (
        reference.get("schema") != SCHEMA
        or not isinstance(filename, str)
        or re.fullmatch(r"[0-9a-f]{64}\.json", filename) is None
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        return None
    path = evidence_dir / filename
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BUNDLE_BYTES:
                return None
            encoded = handle.read(MAX_BUNDLE_BYTES + 1)
        if len(encoded) > MAX_BUNDLE_BYTES:
            return None
        if not hmac.compare_digest(hashlib.sha256(encoded).hexdigest(), digest):
            return None
        payload = json.loads(encoded)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    return dict(reference), payload


def prune_evidence(
    evidence_dir: Path, *, now: float | None = None, retention_days: int = 7,
    max_disk_mb: int = 256,
) -> int:
    """Explicitly prune expired/over-budget evidence bundles; never runs on capture."""
    if not 1 <= retention_days <= 3650 or not 1 <= max_disk_mb <= 10_240:
        raise ValueError("forensic retention_days/max_disk_mb are out of bounds")
    current = time.time() if now is None else float(now)
    if not math.isfinite(current):
        raise ValueError("forensic clock must be finite")
    directory = Path(evidence_dir)
    if not directory.exists():
        return 0
    if directory.is_symlink() or not directory.is_dir():
        raise OSError("evidence directory must be a real directory")
    lock_path = directory / ".evidence.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        before = sum(
            item.stat().st_size for item in directory.iterdir()
            if item.is_file() and not item.is_symlink()
        )
        _prune_evidence(
            directory,
            now=current,
            retention_days=retention_days,
            max_bytes=max_disk_mb * 1024 * 1024,
        )
        after = sum(
            item.stat().st_size for item in directory.iterdir()
            if item.is_file() and not item.is_symlink()
        )
        return max(0, before - after)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def capture_bundle(
    incident: Mapping[str, Any],
    *,
    metrics_path: Path,
    response_audit_path: Path | None = None,
    evidence_dir: Path,
    now: float | None = None,
    retention_days: int = 7,
    max_disk_mb: int = 256,
    previous_reference: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Atomically store one bounded bundle; return an incident-safe reference."""
    if not 1 <= retention_days <= 3650 or not 1 <= max_disk_mb <= 10_240:
        raise ValueError("forensic retention_days/max_disk_mb are out of bounds")
    current = time.time() if now is None else float(now)
    if not math.isfinite(current):
        raise ValueError("forensic clock must be finite")
    snapshot = _snapshot_incident(incident)
    incident_id = snapshot.get("id")
    if not incident_id:
        return None
    first_ts, last_ts = snapshot["first_ts"], snapshot["last_ts"]
    if first_ts is not None and last_ts is not None and last_ts < first_ts:
        return None

    actions = _action_snapshot(
        response_audit_path,
        first_ts,
        last_ts,
        snapshot.get("host_id"),
    )
    payload = {
        "schema": SCHEMA,
        "captured_at": current,
        "window": {"before_sec": 300, "after_sec": 60, "max_span_sec": 3600},
        "incident": {key: val for key, val in snapshot.items() if key != "signals"},
        "signals": snapshot["signals"],
        "actions": actions,
        "metrics": _metric_snapshot(Path(metrics_path), first_ts, last_ts),
        "privacy": "normalized metadata, allowlisted metrics and action metadata only; no raw alert text, response payloads or extras",
    }
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    if len(encoded) > MAX_BUNDLE_BYTES:
        return None

    evidence_dir = Path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise OSError("evidence directory must be a real directory")
    os.chmod(evidence_dir, 0o700)
    existing = _verified_reference_payload(previous_reference, evidence_dir)
    if existing is not None:
        reference, previous_payload = existing
        previous_payload.pop("captured_at", None)
        comparable = dict(payload)
        comparable.pop("captured_at", None)
        if previous_payload == comparable:
            return reference
    digest = hashlib.sha256(encoded).hexdigest()
    filename = digest + ".json"
    return _store_encoded(
        evidence_dir,
        filename=filename,
        encoded=encoded,
        metrics_count=sum(len(rows) for rows in payload["metrics"].values()),
        signal_count=len(payload["signals"]),
        action_count=len(actions),
        digest=digest,
        now=current,
        retention_days=retention_days,
        max_disk_mb=max_disk_mb,
    )


def verify_bundle(path: Path, expected_sha256: str) -> bool:
    """Verify a local evidence bundle against its incident-store hash reference."""
    path = Path(path)
    if path.is_symlink() or not path.is_file() or len(expected_sha256) != 64:
        return False
    if any(c not in "0123456789abcdef" for c in expected_sha256.lower()):
        return False
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BUNDLE_BYTES:
                return False
            content = handle.read(MAX_BUNDLE_BYTES + 1)
        if len(content) > MAX_BUNDLE_BYTES:
            return False
        got = hashlib.sha256(content).hexdigest()
    except OSError:
        return False
    return hmac.compare_digest(got, expected_sha256.lower())
