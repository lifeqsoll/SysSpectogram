"""JSONL store for incidents (schema incident.v1). Upsert by id, atomic replace."""

from __future__ import annotations

import json
import fcntl
import heapq
import math
import os
from pathlib import Path
import tempfile
import time
from collections import deque
from typing import Any, Iterable, Iterator, Mapping

DEFAULT_MAX_INCIDENTS = 10_000
MAX_INCIDENTS = 100_000
DEFAULT_RETENTION_DAYS = 365
MAX_RETENTION_DAYS = 3650
DEFAULT_MAX_DISK_MB = 256
MAX_INCIDENT_DISK_MB = 10_240
MAX_INCIDENT_RECORD_BYTES = 1_048_576


def _capacity(value: int) -> int:
    if isinstance(value, bool):
        return DEFAULT_MAX_INCIDENTS
    try:
        return max(1, min(int(value), MAX_INCIDENTS))
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_MAX_INCIDENTS


def _retention(value: int) -> int:
    if isinstance(value, bool):
        return DEFAULT_RETENTION_DAYS
    try:
        return max(1, min(int(value), MAX_RETENTION_DAYS))
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_RETENTION_DAYS


def _disk_limit_mb(value: int) -> int:
    if isinstance(value, bool):
        return DEFAULT_MAX_DISK_MB
    try:
        return max(1, min(int(value), MAX_INCIDENT_DISK_MB))
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_MAX_DISK_MB


def _timestamp(incident: Mapping[str, Any]) -> float | None:
    raw = incident.get("first_ts")
    if isinstance(raw, bool):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    return value if math.isfinite(value) else None


def _retention_timestamp(incident: Mapping[str, Any]) -> float | None:
    """Use the most recent event when available; fall back to incident start."""
    last_raw = incident.get("last_ts")
    if not isinstance(last_raw, bool):
        try:
            last = float(last_raw)
        except (TypeError, ValueError, OverflowError):
            last = float("nan")
        if math.isfinite(last):
            return last
    return _timestamp(incident)


def _retention_sort_key(incident: Mapping[str, Any]) -> float:
    value = _retention_timestamp(incident)
    return value if value is not None else float("-inf")


def _finite_json_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("nonfinite JSON number")
    return value


def _reject_json_constant(raw: str) -> None:
    raise ValueError(f"nonstandard JSON number {raw}")


def _readline_bounded(stream) -> str:
    line = stream.readline(MAX_INCIDENT_RECORD_BYTES + 1)
    if len(line) > MAX_INCIDENT_RECORD_BYTES:
        while line and not line.endswith("\n"):
            line = stream.readline(MAX_INCIDENT_RECORD_BYTES + 1)
        return "\n" if line.endswith("\n") else ""
    return line


def read_incidents(
    path: Path, *, max_records: int = DEFAULT_MAX_INCIDENTS
) -> list[dict[str, Any]]:
    capacity = _capacity(max_records)
    out: deque[dict[str, Any]] = deque(maxlen=capacity)
    out.extend(_iter_incidents(path))
    return list(out)


def _iter_incidents(path: Path) -> Iterator[dict[str, Any]]:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        while line := _readline_bounded(stream):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(
                    line,
                    parse_float=_finite_json_float,
                    parse_constant=_reject_json_constant,
                )
            except (json.JSONDecodeError, ValueError):
                continue
            incident_id = obj.get("id") if isinstance(obj, dict) else None
            if (
                isinstance(obj, dict)
                and obj.get("schema") == "incident.v1"
                and isinstance(incident_id, str)
                and incident_id
                and len(incident_id) <= 128
            ):
                yield obj


def _read_latest_incidents(path: Path, capacity: int) -> list[dict[str, Any]]:
    """Select by activity before truncation while keeping memory bounded."""
    newest: list[tuple[float, int, dict[str, Any]]] = []
    for sequence, incident in enumerate(_iter_incidents(path)):
        entry = (_retention_sort_key(incident), sequence, incident)
        if len(newest) < capacity:
            heapq.heappush(newest, entry)
        elif entry[:2] > newest[0][:2]:
            heapq.heapreplace(newest, entry)
    # A damaged legacy file can contain duplicate IDs; retain the latest
    # physical record among selected rows before merging incoming updates.
    by_id: dict[str, tuple[int, dict[str, Any]]] = {}
    for _activity, sequence, incident in newest:
        incident_id = str(incident["id"])
        previous = by_id.get(incident_id)
        if previous is None or sequence > previous[0]:
            by_id[incident_id] = (sequence, incident)
    return [item for _sequence, item in by_id.values()]


def _upsert_incidents_unlocked(
    path: Path,
    incidents: Iterable[Mapping[str, Any]],
    *,
    max_records: int = DEFAULT_MAX_INCIDENTS,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    max_disk_mb: int = DEFAULT_MAX_DISK_MB,
    now: float | None = None,
) -> int:
    """Merge by id and retain only recent, bounded incident history."""
    capacity = _capacity(max_records)
    retention = _retention(retention_days)
    disk_limit = _disk_limit_mb(max_disk_mb) * 1024 * 1024
    current = time.time() if now is None else float(now)
    if not math.isfinite(current):
        raise ValueError("incident store clock must be finite")
    existing = {inc["id"]: inc for inc in _read_latest_incidents(path, capacity)}
    count = 0
    for inc in incidents:
        incident_id = str(inc["id"])
        merged = dict(inc)
        previous = existing.get(incident_id)
        if (
            previous is not None
            and isinstance(previous.get("evidence"), dict)
            and not isinstance(merged.get("evidence"), dict)
        ):
            # Refreshes that skipped capture must not erase a reference committed
            # by a concurrent refresh since the caller last read the store.
            merged["evidence"] = previous["evidence"]
        existing[incident_id] = merged
        count += 1
        if len(existing) > capacity * 2:
            ordered = sorted(
                existing.values(), key=_retention_sort_key
            )
            existing = {str(item["id"]): item for item in ordered[-capacity:]}
    cutoff = current - retention * 86_400
    kept = [
        item
        for item in existing.values()
        if _retention_timestamp(item) is None or _retention_timestamp(item) >= cutoff
    ]
    newest_first = sorted(
        kept, key=_retention_sort_key, reverse=True
    )
    selected: list[Mapping[str, Any]] = []
    used_bytes = 0
    for item in newest_first:
        line = (
            json.dumps(item, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )
        encoded_size = len(line.encode("utf-8"))
        if encoded_size > MAX_INCIDENT_RECORD_BYTES:
            raise ValueError("incident record exceeds the maximum size")
        if used_bytes + encoded_size <= disk_limit:
            selected.append(item)
            used_bytes += encoded_size
        if len(selected) >= capacity:
            break
    ordered = sorted(selected, key=lambda item: _timestamp(item) or float("-inf"))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            for inc in ordered:
                line = (
                    json.dumps(inc, ensure_ascii=False, sort_keys=True, allow_nan=False)
                    + "\n"
                )
                if len(line.encode("utf-8")) > MAX_INCIDENT_RECORD_BYTES:
                    raise ValueError("incident record exceeds the maximum size")
                fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return count


def upsert_incidents(
    path: Path,
    incidents: Iterable[Mapping[str, Any]],
    *,
    max_records: int = DEFAULT_MAX_INCIDENTS,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    max_disk_mb: int = DEFAULT_MAX_DISK_MB,
    now: float | None = None,
) -> int:
    """Serialize the complete merge/prune/replace transaction with a sibling lock."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(f".{path.name}.lock")
    lock_fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        return _upsert_incidents_unlocked(
            path,
            incidents,
            max_records=max_records,
            retention_days=retention_days,
            max_disk_mb=max_disk_mb,
            now=now,
        )
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def find_incident(path: Path, incident_id: str) -> dict[str, Any] | None:
    for inc in _iter_incidents(path):
        if inc.get("id") == incident_id:
            return inc
    return None
