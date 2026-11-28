from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from sysspectogram.incident.store import MAX_INCIDENT_RECORD_BYTES, read_incidents, upsert_incidents


def _incident(incident_id: str) -> dict:
    return {
        "schema": "incident.v1",
        "id": incident_id,
        "first_ts": 1_800_000_000.0,
        "last_ts": 1_800_000_001.0,
        "rules": [],
    }


def test_oversized_line_does_not_hide_later_valid_record(tmp_path):
    path = tmp_path / "incidents.jsonl"
    valid = json.dumps(_incident("valid-after-oversized"))
    path.write_text("x" * (MAX_INCIDENT_RECORD_BYTES + 10) + "\n" + valid + "\n")

    records = read_incidents(path)

    assert [row["id"] for row in records] == ["valid-after-oversized"]


def test_concurrent_upserts_preserve_all_distinct_ids(tmp_path):
    path = tmp_path / "incidents.jsonl"
    writers = 16
    start = Barrier(writers)

    def write_one(index: int) -> None:
        start.wait()
        upsert_incidents(path, [_incident(f"incident-{index}")])

    with ThreadPoolExecutor(max_workers=writers) as pool:
        list(pool.map(write_one, range(writers)))

    assert {row["id"] for row in read_incidents(path)} == {
        f"incident-{index}" for index in range(writers)
    }


def test_legacy_nonfinite_record_does_not_block_upsert(tmp_path):
    path = tmp_path / "incidents.jsonl"
    path.write_text(
        '{"schema":"incident.v1","id":"legacy","first_ts":1800000000,"risk_max":NaN}\n'
    )

    upsert_incidents(path, [_incident("fresh")], now=1_800_000_100)

    assert [row["id"] for row in read_incidents(path)] == ["fresh"]


def test_retention_uses_last_event_time_for_active_incident(tmp_path):
    path = tmp_path / "incidents.jsonl"
    upsert_incidents(
        path,
        [{"schema": "incident.v1", "id": "active", "first_ts": 1, "last_ts": 95_000}],
        retention_days=1,
        now=100_000,
    )

    assert [row["id"] for row in read_incidents(path)] == ["active"]


def test_capacity_selects_by_activity_before_truncating_first_ts_order(tmp_path):
    path = tmp_path / "incidents.jsonl"
    rows = [
        {"schema": "incident.v1", "id": "long-active", "first_ts": 10, "last_ts": 900},
        {"schema": "incident.v1", "id": "recent-start", "first_ts": 500, "last_ts": 510},
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))

    upsert_incidents(path, [], max_records=1, retention_days=3650, now=1000)

    assert [row["id"] for row in read_incidents(path)] == ["long-active"]
