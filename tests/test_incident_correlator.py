from __future__ import annotations

import json
import math
import stat
import pytest

from sysspectogram.incident.attack_map import techniques_for
from sysspectogram.incident.correlator import correlate
from sysspectogram.incident.normalize import normalize, to_epoch
from sysspectogram.incident.report import render_html
from sysspectogram.incident.store import find_incident, read_incidents, upsert_incidents


def test_to_epoch_accepts_epoch_and_iso():
    assert to_epoch(1_700_000_000) == 1_700_000_000.0
    assert to_epoch("2023-11-14T22:13:20+00:00") == 1_700_000_000.0


def test_to_epoch_rejects_non_finite_numbers():
    assert to_epoch(math.nan) is None
    assert to_epoch(math.inf) is None
    assert to_epoch("-inf") is None


def test_normalized_event_retains_id_and_source_quality():
    event = normalize(
        {
            "ts": 1.0,
            "event_id": "agent-1-42",
            "source": "ebpf",
            "source_quality": "direct",
            "timestamp_source": "agent_emit_time",
        }
    )
    assert event["event_id"] == "agent-1-42"
    assert event["source"] == "ebpf"
    assert event["source_quality"] == "direct"
    assert event["timestamp_source"] == "agent_emit_time"


def test_shared_pid_within_window_is_one_incident():
    events = [
        {"ts": 1000.0, "host_id": "h", "type": "agent", "rule_id": "exec", "pid": 42, "comm": "sh"},
        {"ts": 1100.0, "host_id": "h", "type": "agent", "rule_id": "openat", "pid": 42, "comm": "sh"},
        {"ts": 9000.0, "host_id": "h", "type": "agent", "rule_id": "exec", "pid": 7, "comm": "cron"},
    ]
    incidents = correlate(events, window_sec=300.0)
    assert len(incidents) == 2
    big = max(incidents, key=lambda i: i["event_count"])
    assert big["event_count"] == 2
    assert big["schema"] == "incident.v1"
    assert "highest severity: medium" in big["risk_explanation"]
    assert "shared entities: comm, pid" in big["risk_explanation"]


def test_different_hosts_never_merge():
    events = [
        {"ts": 1000.0, "host_id": "a", "rule_id": "exec", "pid": 42},
        {"ts": 1001.0, "host_id": "b", "rule_id": "exec", "pid": 42},
    ]
    assert len(correlate(events)) == 2


def test_unknown_rule_has_no_techniques():
    assert techniques_for("definitely_not_a_rule") == []


def test_html_report_escapes_message():
    events = [{"ts": 1000.0, "host_id": "h", "rule_id": "x", "pid": 1, "message": "<script>alert(1)</script>"}]
    inc = correlate(events)[0]
    html = render_html(inc)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_incident_reports_include_evidence_reference():
    from sysspectogram.incident.report import render_markdown

    incident = correlate([{"ts": 1000.0, "rule_id": "auth_fail"}])[0]
    incident["evidence"] = {
        "file": "a" * 32 + ".json",
        "sha256": "b" * 64,
        "signal_count": 2,
        "metrics_samples": 12,
        "action_count": 3,
    }
    assert "SHA-256" in render_markdown(incident)
    assert "operator actions: 3" in render_markdown(incident)
    html = render_html(incident)
    assert "b" * 64 in html
    assert "12 metric samples" in html
    assert "3 operator actions" in html


def test_store_upsert_is_idempotent(tmp_path):
    path = tmp_path / "incidents.jsonl"
    events = [{"ts": 1000.0, "host_id": "h", "rule_id": "x", "pid": 1}]
    incidents = correlate(events)
    upsert_incidents(path, incidents, now=1000.0)
    upsert_incidents(path, incidents, now=1000.0)
    lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    assert len(lines) == 1
    assert find_incident(path, incidents[0]["id"]) is not None


def test_incident_store_prunes_by_age_and_keeps_newest_bounded_records(tmp_path):
    path = tmp_path / "incidents.jsonl"
    incidents = [
        {"schema": "incident.v1", "id": f"incident-{stamp}", "first_ts": stamp}
        for stamp in (1, 50, 90_000, 95_000)
    ]

    upsert_incidents(path, incidents, max_records=2, retention_days=1, now=100_000)

    assert [row["id"] for row in read_incidents(path)] == ["incident-90000", "incident-95000"]


def test_incident_store_ignores_corrupt_lines_and_caps_legacy_history(tmp_path):
    path = tmp_path / "incidents.jsonl"
    path.write_text(
        "not-json\n"
        + "".join(
            json.dumps({"schema": "incident.v1", "id": f"incident-{i}", "first_ts": i}) + "\n"
            for i in range(5)
        ),
        encoding="utf-8",
    )

    assert [row["id"] for row in read_incidents(path, max_records=2)] == ["incident-3", "incident-4"]


def test_incident_store_uses_owner_only_permissions(tmp_path):
    path = tmp_path / "incidents.jsonl"
    upsert_incidents(
        path,
        [{"schema": "incident.v1", "id": "incident-a", "first_ts": 100}],
        now=100,
    )

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_incident_store_preserves_latest_evidence_when_refresh_omits_it(tmp_path):
    path = tmp_path / "incidents.jsonl"
    original = {
        "schema": "incident.v1",
        "id": "incident-a",
        "first_ts": 100,
        "evidence": {"file": "fresh.json", "sha256": "f" * 64},
    }
    upsert_incidents(path, [original], now=100)

    upsert_incidents(
        path,
        [{"schema": "incident.v1", "id": "incident-a", "first_ts": 100, "event_count": 2}],
        now=101,
    )

    assert find_incident(path, "incident-a")["evidence"] == original["evidence"]


def test_oversized_incident_does_not_replace_the_existing_store(tmp_path):
    path = tmp_path / "incidents.jsonl"
    original = {"schema": "incident.v1", "id": "incident-a", "first_ts": 100}
    upsert_incidents(path, [original], now=100)
    before = path.read_bytes()

    with pytest.raises(ValueError, match="maximum size"):
        upsert_incidents(
            path,
            [{"schema": "incident.v1", "id": "incident-b", "first_ts": 100, "detail": "x" * 1_100_000}],
            now=100,
        )

    assert path.read_bytes() == before
    assert list(tmp_path.glob("*.tmp")) == []


def test_incident_store_prunes_oldest_records_to_respect_disk_limit(tmp_path):
    path = tmp_path / "incidents.jsonl"
    upsert_incidents(
        path,
        [
            {"schema": "incident.v1", "id": "old", "first_ts": 90_000, "detail": "a" * 700_000},
            {"schema": "incident.v1", "id": "new", "first_ts": 95_000, "detail": "b" * 700_000},
        ],
        max_disk_mb=1,
        now=100_000,
    )

    retained = read_incidents(path)
    assert [row["id"] for row in retained] == ["new"]
    assert path.stat().st_size <= 1024 * 1024


def test_find_incident_streams_past_default_read_limit(tmp_path):
    path = tmp_path / "incidents.jsonl"
    with path.open("w", encoding="utf-8") as stream:
        for index in range(10_001):
            stream.write(
                json.dumps(
                    {"schema": "incident.v1", "id": f"incident-{index}", "first_ts": index}
                )
                + "\n"
            )

    assert find_incident(path, "incident-0")["first_ts"] == 0


def test_incident_store_update_respects_a_configured_limit_above_default(tmp_path):
    path = tmp_path / "incidents.jsonl"
    with path.open("w", encoding="utf-8") as stream:
        for index in range(10_001):
            stream.write(
                json.dumps(
                    {"schema": "incident.v1", "id": f"incident-{index}", "first_ts": index}
                )
                + "\n"
            )

    upsert_incidents(
        path,
        [{"schema": "incident.v1", "id": "incident-new", "first_ts": 10_001}],
        max_records=10_002,
        max_disk_mb=1,
        now=10_001,
    )

    retained = read_incidents(path, max_records=10_002)
    assert len(retained) == 10_002
    assert retained[0]["id"] == "incident-0"


def test_pid_reuse_uses_boot_and_start_identity_when_available():
    events = [
        {
            "ts": 100.0,
            "host_id": "host-a",
            "rule_id": "process_start",
            "pid": 4242,
            "boot_id": "boot-a",
            "process_start_time_ticks": 1000,
        },
        {
            "ts": 101.0,
            "host_id": "host-a",
            "rule_id": "process_activity",
            "pid": 4242,
            "boot_id": "boot-a",
            "process_start_time_ticks": 2000,
        },
    ]
    incidents = correlate(events, window_sec=300)
    assert len(incidents) == 2
    assert incidents[0]["entities"]["process"] == ["boot-a:4242:1000"]
    assert incidents[1]["entities"]["process"] == ["boot-a:4242:2000"]


def test_shared_process_identity_correlates_across_event_kinds():
    identity = {
        "host_id": "host-a",
        "pid": 4242,
        "boot_id": "boot-a",
        "process_start_time_ticks": 1000,
    }
    incidents = correlate(
        [
            {"ts": 100.0, "rule_id": "process_start", **identity},
            {"ts": 101.0, "rule_id": "process_activity", **identity},
        ],
        window_sec=300,
    )
    assert len(incidents) == 1
    assert incidents[0]["event_count"] == 2
    assert incidents[0]["entities"]["process"] == ["boot-a:4242:1000"]


def test_network_snapshot_correlates_by_socket_process_identity():
    incidents = correlate(
        [
            {
                "ts": 100.0,
                "host_id": "host-a",
                "rule_id": "process_start",
                "pid": 4242,
                "boot_id": "boot-a",
                "process_start_time_ticks": 1000,
            },
            {
                "ts": 101.0,
                "host_id": "host-a",
                "rule_id": "agent_network_snapshot",
                "extras": {
                    "connections": [
                        {
                            "pid": 4242,
                            "boot_id": "boot-a",
                            "process_start_time_ticks": 1000,
                            "remote_ip": "203.0.113.5",
                            "exe": "/tmp/worker",
                        }
                    ]
                },
            },
        ],
        window_sec=10,
    )
    assert len(incidents) == 1
    assert incidents[0]["event_count"] == 2
    assert incidents[0]["entities"]["process"] == ["boot-a:4242:1000"]
    assert incidents[0]["entities"]["ip"] == ["203.0.113.5"]


def test_incomplete_or_oversized_process_identity_falls_back_to_legacy_pid():
    from sysspectogram.incident.normalize import normalize

    incomplete = normalize(
        {"ts": 1.0, "pid": 42, "boot_id": "", "process_start_time_ticks": 100}
    )
    oversized = normalize(
        {
            "ts": 1.0,
            "pid": 42,
            "boot_id": "b" * 129,
            "process_start_time_ticks": 100,
        }
    )
    assert incomplete["entities"]["pid"] == ["42"]
    assert oversized["entities"]["pid"] == ["42"]


def test_incident_jsonl_loader_streams_and_keeps_only_newest_records(tmp_path):
    from sysspectogram.cli import _load_jsonl

    source = tmp_path / "alerts.jsonl"
    source.write_text(
        "\n".join(json.dumps({"id": index}) for index in range(5)) + "\n",
        encoding="utf-8",
    )
    records, dropped = _load_jsonl(source, max_records=2)
    assert [record["id"] for record in records] == [3, 4]
    assert dropped == 3


def test_incident_jsonl_loader_keeps_newest_timestamps_not_last_physical_rows(tmp_path):
    from sysspectogram.cli import _load_jsonl

    source = tmp_path / "out-of-order.jsonl"
    source.write_text(
        "\n".join(
            json.dumps({"id": name, "ts": timestamp})
            for name, timestamp in (("new", 300), ("old-1", 100), ("old-2", 200))
        )
        + "\n",
        encoding="utf-8",
    )

    records, dropped = _load_jsonl(source, max_records=2)

    assert {record["id"] for record in records} == {"new", "old-2"}
    assert dropped == 1


def test_incident_jsonl_iterator_skips_oversized_record_and_continues(tmp_path):
    from sysspectogram.cli import _iter_jsonl

    source = tmp_path / "oversized-source.jsonl"
    source.write_bytes(
        b'{"id":"before","ts":1}\n'
        + b"{" + b" " * (1_048_577) + b"}\n"
        + b'{"id":"after","ts":2}\n'
    )

    assert [record["id"] for record in _iter_jsonl(source)] == ["before", "after"]


def test_correlator_deduplicates_only_explicit_event_ids_per_host():
    events = [
        {"ts": 100.0, "host_id": "host-a", "rule_id": "exec", "event_id": "evt-1"},
        {"ts": 101.0, "host_id": "host-a", "rule_id": "exec", "event_id": "evt-1"},
        {"ts": 101.0, "host_id": "host-b", "rule_id": "exec", "event_id": "evt-1"},
        {"ts": 102.0, "host_id": "host-a", "rule_id": "exec"},
        {"ts": 102.0, "host_id": "host-a", "rule_id": "exec"},
    ]
    incidents = correlate(events)
    by_host = {incident["host_id"]: incident for incident in incidents}
    assert by_host["host-a"]["event_count"] == 3
    assert by_host["host-b"]["event_count"] == 1


def test_correlator_merges_richer_duplicate_event_metadata():
    incidents = correlate(
        [
            {
                "ts": 100.0,
                "host_id": "host-a",
                "rule_id": "agent_ebpf_connect",
                "event_id": "evt-1",
                "severity": "medium",
                "source_quality": "derived",
            },
            {
                "ts": 100.1,
                "host_id": "host-a",
                "rule_id": "agent_ebpf_connect",
                "event_id": "evt-1",
                "severity": "high",
                "agent_score": 0.91,
                "source_quality": "direct",
                "extras": {"remote_ip": "203.0.113.7"},
            },
        ]
    )

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["event_count"] == 1
    assert incident["severity"] == "high"
    assert incident["risk_max"] == 0.91
    assert incident["entities"]["ip"] == ["203.0.113.7"]


def test_correlator_orders_late_delivered_events_by_event_timestamp():
    incidents = correlate(
        [
            {"ts": 102.0, "host_id": "host-a", "rule_id": "later", "ip": "203.0.113.4"},
            {"ts": 100.0, "host_id": "host-a", "rule_id": "earlier", "ip": "203.0.113.4"},
        ],
        window_sec=10,
    )
    assert len(incidents) == 1
    assert [event["rule_id"] for event in incidents[0]["timeline"]] == ["earlier", "later"]


def test_incident_timeline_retains_event_provenance():
    incidents = correlate(
        [{
            "ts": 100.0,
            "host_id": "host-a",
            "rule_id": "agent_exec",
            "event_id": "event-1",
            "source": "procfs",
            "source_quality": "sampled",
            "timestamp_source": "agent_emit_time",
        }]
    )

    assert incidents[0]["timeline"][0] == {
        "ts": 100.0,
        "rule_id": "agent_exec",
        "kind": "agent",
        "severity": "medium",
        "message": "",
        "event_id": "event-1",
        "source": "procfs",
        "source_quality": "sampled",
        "timestamp_source": "agent_emit_time",
    }


def test_ebpf_connect_normalization_preserves_destination_ip():
    from sysspectogram.incident.normalize import normalize

    record = normalize(
        {
            "ts": 1_800_000_000,
            "type": "agent",
            "rule_id": "agent_ebpf_connect",
            "pid": 4242,
            "extras": {"remote_ip": "203.0.113.7", "remote_port": 443},
        }
    )
    assert record is not None
    assert record["entities"]["ip"] == ["203.0.113.7"]
