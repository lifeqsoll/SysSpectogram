from __future__ import annotations

import json
import subprocess
from pathlib import Path

from sysspectogram.telegram_logs import (
    format_recent_records,
    journal_for_pid,
    read_recent_jsonl,
    related_agent_records,
    summarize_logs,
)


def _write_rows(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_read_recent_jsonl_skips_malformed_rows_and_reports_truncation(tmp_path: Path):
    path = tmp_path / "agent.jsonl"
    path.write_text(
        '{"ts":1,"rule_id":"first"}\nnot-json\n{"ts":2,"rule_id":"last"}\n',
        encoding="utf-8",
    )

    rows, truncated = read_recent_jsonl(path, max_bytes=40, max_records=10)

    assert truncated is True
    assert rows
    assert rows[-1]["rule_id"] == "last"
    assert all(isinstance(row, dict) for row in rows)


def test_related_agent_records_prefers_event_id_and_correlates_same_pid(tmp_path: Path):
    path = tmp_path / "agent.jsonl"
    _write_rows(
        path,
        [
            {"ts": 90, "event_id": "older", "pid": 41, "rule_id": "openat"},
            {"ts": 100, "event_id": "target", "pid": 42, "rule_id": "execve"},
            {"ts": 101, "event_id": "nearby", "pid": 42, "rule_id": "openat"},
            {"ts": 100, "event_id": "other", "pid": 99, "rule_id": "openat"},
        ],
    )

    rows = related_agent_records(path, event_id="target", pid=42, event_ts=100)

    assert [row["event_id"] for row in rows] == ["target", "nearby"]


def test_journal_for_pid_queries_only_pid_and_four_minute_window():
    calls: list[tuple[list[str], dict]] = []

    def runner(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(
            args, 0, stdout="2026-11-29T10:00:00Z service: relevant\n", stderr=""
        )

    result = journal_for_pid(42, 1_700_000_000, runner=runner)

    args, kwargs = calls[0]
    assert "_PID=42" in args
    assert "--since" in args and "--until" in args
    assert kwargs["timeout"] == 4
    assert "relevant" in result


def test_journal_for_invalid_pid_does_not_call_runner():
    def runner(*_args, **_kwargs):
        raise AssertionError("journal must not run for invalid PID")

    assert "invalid PID" in journal_for_pid(-1, 1_700_000_000, runner=runner)


def test_format_recent_records_uses_safe_fields_and_caps_rows(tmp_path: Path):
    path = tmp_path / "agent.jsonl"
    _write_rows(
        path,
        [
            {
                "ts": i,
                "rule_id": "agent_ebpf_openat",
                "pid": i,
                "comm": "python",
                "path": "/var/tmp/x",
                "cmdline": "SECRET",
            }
            for i in range(1, 8)
        ],
    )

    text = format_recent_records(path, limit=2)

    assert "agent_ebpf_openat" in text
    assert "SECRET" not in text
    assert text.count("pid=") == 2


def test_summarize_logs_deduplicates_event_ids_and_marks_partial_scan(tmp_path: Path):
    agent = tmp_path / "agent.jsonl"
    perimeter = tmp_path / "perimeter.jsonl"
    alerts = tmp_path / "alerts.jsonl"
    shared = {
        "ts": 100,
        "event_id": "same",
        "rule_id": "agent_ebpf_openat",
        "severity": "medium",
        "pid": 7,
        "comm": "python",
        "path": "/var/tmp/etilqs_x",
    }
    _write_rows(
        agent,
        [
            {"ts": 10, "event_id": f"old-{i}", "rule_id": "old", "noise": "x" * 120}
            for i in range(20)
        ]
        + [shared, {**shared, "ts": 101, "event_id": "another"}],
    )
    _write_rows(perimeter, [shared])
    alerts.write_text("{bad json\n", encoding="utf-8")

    text = summarize_logs(
        {"agent": agent, "perimeter": perimeter, "alerts": alerts},
        since_ts=50,
        now_ts=200,
        max_bytes=1_000,
    )

    assert "events=2" in text
    assert "agent_ebpf_openat: 2" in text
    assert "python" in text
    assert "partial scan" in text.lower()
