"""Bounded, allowlisted log excerpts for the Telegram operator interface."""

from __future__ import annotations

import json
import math
import shutil
import subprocess
from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

DEFAULT_MAX_BYTES = 1_048_576
DEFAULT_MAX_RECORDS = 2_000
MAX_TELEGRAM_TEXT = 3_500
JOURNAL_WINDOW_SEC = 120


def _record_ts(record: Mapping[str, object]) -> float | None:
    for key in ("ts", "timestamp", "event_ts"):
        value = record.get(key)
        if isinstance(value, (int, float)):
            try:
                ts = float(value)
            except (TypeError, ValueError, OverflowError):
                continue
            if math.isfinite(ts) and 0 < ts < 253_402_300_799:
                return ts
        if isinstance(value, str) and value:
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except (ValueError, OverflowError):
                continue
    return None


def _bounded_int(value: int, minimum: int, maximum: int) -> int:
    return min(max(int(value), minimum), maximum)


def read_recent_jsonl(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[list[dict], bool]:
    """Read the newest valid JSON objects and report when the scan was truncated."""
    path = Path(path)
    max_bytes = _bounded_int(max_bytes, 1, DEFAULT_MAX_BYTES)
    max_records = _bounded_int(max_records, 1, DEFAULT_MAX_RECORDS)
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            offset = max(0, size - max_bytes)
            stream.seek(offset)
            data = stream.read(max_bytes)
            if offset and b"\n" in data:
                data = data.split(b"\n", 1)[
                    1
                ]  # discard an incomplete first row in the tail
            elif offset:
                data = b""
    except OSError:
        return [], False

    truncated = size > max_bytes
    records: list[dict] = []
    for raw_line in data.splitlines():
        try:
            row = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(row, dict):
            records.append(row)
    if len(records) > max_records:
        records = records[-max_records:]
        truncated = True
    return records, truncated


def related_agent_records(
    path: Path,
    *,
    event_id: str | None,
    pid: int | None,
    event_ts: float | None,
    limit: int = 6,
) -> list[dict]:
    rows, _truncated = read_recent_jsonl(path)
    event_id = str(event_id or "")
    safe_pid = int(pid or 0)
    candidates: list[tuple[int, float, dict]] = []
    for row in rows:
        exact = bool(event_id and str(row.get("event_id") or "") == event_id)
        row_pid = row.get("pid")
        try:
            same_pid = safe_pid > 1 and int(row_pid or 0) == safe_pid
        except (TypeError, ValueError, OverflowError):
            same_pid = False
        if not exact and not same_pid:
            continue
        row_ts = _record_ts(row)
        delta = (
            abs(row_ts - event_ts)
            if row_ts is not None and event_ts is not None
            else 0.0
        )
        if (
            not exact
            and event_ts is not None
            and (row_ts is None or delta > JOURNAL_WINDOW_SEC)
        ):
            continue
        candidates.append((0 if exact else 1, delta, row))
    candidates.sort(key=lambda item: (item[0], item[1]))
    return [row for _, _, row in candidates[: _bounded_int(limit, 1, 20)]]


def _safe_line_value(value: object, limit: int = 240) -> str:
    return " ".join(str(value or "?").split())[:limit]


def format_record(record: Mapping[str, object]) -> str:
    ts = _record_ts(record)
    time_label = (
        datetime.fromtimestamp(ts).astimezone().strftime("%H:%M:%S")
        if ts
        else "--:--:--"
    )
    parts = [time_label]
    for key in ("severity", "rule_id", "comm", "pid", "path", "message"):
        value = record.get(key)
        if value is not None and value != "":
            parts.append(f"{key}={_safe_line_value(value)}")
    return " | ".join(parts)


def format_recent_records(path: Path, *, limit: int = 10) -> str:
    rows, truncated = read_recent_jsonl(path)
    if not rows:
        return "No readable log records found. Check the configured log path and permissions."
    chosen = rows[-_bounded_int(limit, 1, 20) :]
    prefix = ["Recent log records:"]
    if truncated:
        prefix.append(
            "Partial scan: showing the recent tail only (1 MiB / 2,000 records max)."
        )
    lines = prefix + [format_record(row) for row in reversed(chosen)]
    return "\n".join(lines)[:MAX_TELEGRAM_TEXT]


def journal_for_pid(
    pid: int,
    event_ts: float,
    *,
    runner=subprocess.run,
) -> str:
    """Return a short journal excerpt for one PID around the alert timestamp."""
    try:
        safe_pid = int(pid)
        ts = float(event_ts)
    except (TypeError, ValueError, OverflowError):
        return "Cannot query the system journal: invalid PID or event time."
    if (
        safe_pid <= 1
        or safe_pid > 4_194_304
        or not math.isfinite(ts)
        or not 0 < ts < 253_402_300_799
    ):
        return "Cannot query the system journal: invalid PID or event time."
    since = (
        datetime.fromtimestamp(ts - JOURNAL_WINDOW_SEC)
        .astimezone()
        .isoformat(timespec="seconds")
    )
    until = (
        datetime.fromtimestamp(ts + JOURNAL_WINDOW_SEC)
        .astimezone()
        .isoformat(timespec="seconds")
    )
    command = shutil.which("journalctl", path="/usr/bin:/usr/sbin:/bin:/sbin")
    if command is None:
        return "System journal is unavailable: journalctl is not installed."
    args = [
        command,
        "--no-pager",
        "--output=short-iso-precise",
        "--lines=30",
        "--since",
        since,
        "--until",
        until,
        f"_PID={safe_pid}",
    ]
    try:
        result = runner(args, capture_output=True, text=True, timeout=4, check=False)
    except FileNotFoundError:
        return "System journal is unavailable: journalctl is not installed."
    except subprocess.TimeoutExpired:
        return "System journal query timed out; try again later."
    except OSError:
        return (
            "System journal is unavailable to this process. Check journal permissions."
        )
    output = str(getattr(result, "stdout", "") or "").strip()
    if getattr(result, "returncode", 1) != 0 and not output:
        return (
            "System journal is unavailable to this process. Check journal permissions."
        )
    if not output:
        return f"No system journal entries for PID {safe_pid} within ±2 minutes of the alert."
    lines = output.splitlines()
    if len(lines) > 30:
        lines = lines[-30:]
    body = "\n".join(lines)
    return ("System journal (PID-filtered, alert time ±2 min):\n" + body)[
        :MAX_TELEGRAM_TEXT
    ]


def summarize_logs(
    paths: Mapping[str, Path],
    *,
    since_ts: float,
    now_ts: float | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> str:
    """Summarize configured JSONL sources, de-duplicating records by event ID."""
    now = float(now_ts) if now_ts is not None else datetime.now().timestamp()
    since = float(since_ts)
    severities: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    processes: Counter[str] = Counter()
    paths_count: Counter[str] = Counter()
    seen: set[str] = set()
    total = 0
    oldest: float | None = None
    partial_sources: list[str] = []
    missing_sources: list[str] = []
    for source, path in paths.items():
        rows, truncated = read_recent_jsonl(path, max_bytes=max_bytes)
        if not Path(path).is_file():
            missing_sources.append(source)
        if truncated:
            partial_sources.append(source)
        for row in rows:
            row_ts = _record_ts(row)
            if row_ts is None or row_ts < since or row_ts > now:
                continue
            event_id = str(row.get("event_id") or "")
            signature = event_id or "|".join(
                str(row.get(key) or "")
                for key in ("ts", "rule_id", "pid", "path", "message")
            )
            if signature in seen:
                continue
            seen.add(signature)
            total += 1
            oldest = row_ts if oldest is None else min(oldest, row_ts)
            severity = _safe_line_value(row.get("severity") or "unknown", 40)
            rule = _safe_line_value(
                row.get("rule_id") or row.get("type") or "unknown", 96
            )
            severities[severity] += 1
            rules[rule] += 1
            comm = _safe_line_value(row.get("comm") or row.get("process") or "", 64)
            if comm != "?":
                paths_count_key = _safe_line_value(row.get("path") or "", 160)
                processes[comm] += 1
                if paths_count_key != "?":
                    paths_count[f"{comm}: {paths_count_key}"] += 1

    lines = [
        "Log analytics",
        f"window={int(max(0, now - since) // 3600)}h events={total}",
    ]
    if oldest is not None:
        lines.append(
            "oldest_scanned="
            + datetime.fromtimestamp(oldest)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M:%S %Z")
        )
    if partial_sources:
        lines.append(
            "Partial scan: recent tail limit reached for "
            + ", ".join(sorted(partial_sources))
            + "."
        )
    if missing_sources:
        lines.append("Missing logs: " + ", ".join(sorted(missing_sources)) + ".")
    lines.append(
        "Severity: "
        + (
            ", ".join(f"{key} {count}" for key, count in severities.most_common(6))
            or "none"
        )
    )
    lines.append("Top rules:")
    lines.extend(f"{key}: {count}" for key, count in rules.most_common(8))
    if processes:
        lines.append("Top processes:")
        lines.extend(f"{key}: {count}" for key, count in processes.most_common(5))
    if paths_count:
        lines.append("Repeated process/path pairs:")
        lines.extend(f"{key}: {count}" for key, count in paths_count.most_common(5))
    return "\n".join(lines)[:MAX_TELEGRAM_TEXT]
