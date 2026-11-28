from __future__ import annotations

import json
import stat
import time
import os
from pathlib import Path

from sysspectogram.incident.evidence import capture_bundle, prune_evidence, verify_bundle
from sysspectogram.timeseries.store import TimeseriesStore


def test_bundle_contains_bounded_metric_snapshot_and_redacts_raw_alert_fields(tmp_path):
    metrics_path = tmp_path / "timeseries.sqlite"
    store = TimeseriesStore(metrics_path)
    base = time.time()
    for second in range(-5, 6):
        store.write("cpu_percent", float(second), ts=base + second)
    store.write("unapproved_secret_metric", 1.0, ts=base)
    store.flush()
    store.close()

    incident = {
        "schema": "incident.v1",
        "id": "incident-1",
        "host_id": "host-a",
        "first_ts": base,
        "last_ts": base + 1,
        "severity": "high",
        "risk_max": 0.9,
        "risk_explanation": ["highest severity: high"],
        "rules": ["suspicious_egress"],
        "entities": {"ip": ["203.0.113.10"], "process": ["boot:42:10"]},
        "timeline": [
            {
                "ts": base,
                "rule_id": "suspicious_egress",
                "kind": "agent",
                "severity": "high",
                "message": "password=do-not-store",
                "extras": {"token": "do-not-store"},
            }
        ],
        "message": "secret alert text",
        "extras": {"api_token": "do-not-store"},
    }

    ref = capture_bundle(
        incident,
        metrics_path=metrics_path,
        evidence_dir=tmp_path / "evidence",
        now=base + 2,
    )
    assert ref is not None
    path = tmp_path / "evidence" / ref["file"]
    payload = json.loads(path.read_text(encoding="utf-8"))
    serialized = path.read_text(encoding="utf-8")
    assert payload["schema"] == "evidence.v1"
    assert payload["signals"][0] == {
        "ts": base,
        "rule_id": "suspicious_egress",
        "kind": "agent",
        "severity": "high",
    }
    assert payload["metrics"]["cpu_percent"]
    assert "unapproved_secret_metric" not in payload["metrics"]
    assert "message" not in payload["signals"][0]
    assert "do-not-store" not in serialized
    assert "api_token" not in serialized
    assert verify_bundle(path, ref["sha256"])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_bundle_integrity_check_detects_tampering(tmp_path):
    ref = capture_bundle(
        {"id": "simple", "first_ts": 1.0, "last_ts": 1.0, "timeline": []},
        metrics_path=tmp_path / "missing.sqlite",
        evidence_dir=tmp_path / "evidence",
        now=2,
    )
    assert ref is not None
    path = tmp_path / "evidence" / ref["file"]
    assert verify_bundle(path, ref["sha256"])
    path.write_text("{}", encoding="utf-8")
    assert not verify_bundle(path, ref["sha256"])
    link = tmp_path / "bundle-link.json"
    link.symlink_to(path)
    assert not verify_bundle(link, ref["sha256"])


def test_bundle_includes_bounded_allowlisted_response_actions(tmp_path):
    base = 1_700_000_000.0
    audit_path = tmp_path / "response_audit.jsonl"
    audit_path.write_text(
        "\n".join(
            json.dumps(row)
            for row in (
                {
                    "ts": base - 301,
                    "action": "too_old",
                    "actor": "operator",
                    "dry_run": False,
                    "ok": True,
                    "payload": {"ip": "203.0.113.99"},
                },
                {
                    "ts": base,
                    "action": "unban_ip",
                    "actor": "operator",
                    "dry_run": False,
                    "ok": True,
                    "host_id": "host-a",
                    "detail": "secret-detail-do-not-store",
                    "payload": {"token": "secret-token-do-not-store"},
                },
                {
                    "ts": base,
                    "action": "wrong_host",
                    "actor": "operator",
                    "dry_run": False,
                    "ok": True,
                    "host_id": "host-b",
                },
                {
                    "ts": base,
                    "action": "unknown_host",
                    "actor": "operator",
                    "dry_run": False,
                    "ok": True,
                },
                {
                    "ts": base + 61,
                    "action": "too_new",
                    "actor": "operator",
                    "dry_run": False,
                    "ok": True,
                },
            )
        )
        + "\n",
        encoding="utf-8",
    )

    ref = capture_bundle(
        {
            "id": "action-window",
            "host_id": "host-a",
            "first_ts": base,
            "last_ts": base,
            "timeline": [],
        },
        metrics_path=tmp_path / "missing.sqlite",
        response_audit_path=audit_path,
        evidence_dir=tmp_path / "evidence",
        now=base + 2,
    )

    assert ref is not None
    bundle_path = tmp_path / "evidence" / ref["file"]
    payload = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert payload["actions"] == [
        {"ts": base, "action": "unban_ip", "actor": "operator", "dry_run": False, "ok": True}
    ]
    assert ref["action_count"] == 1
    serialized = bundle_path.read_text(encoding="utf-8")
    assert "secret-detail-do-not-store" not in serialized
    assert "secret-token-do-not-store" not in serialized


def test_bundle_rejects_missing_incident_identifier(tmp_path):
    assert capture_bundle(
        {"first_ts": 1.0, "last_ts": 1.0},
        metrics_path=tmp_path / "missing.sqlite",
        evidence_dir=tmp_path / "evidence",
        now=2,
    ) is None


def test_capture_bundle_keeps_output_inside_private_evidence_directory(tmp_path):
    evidence_dir = tmp_path / "evidence"
    ref = capture_bundle(
        {"id": "with/path", "first_ts": 1.0, "last_ts": 1.0, "timeline": []},
        metrics_path=tmp_path / "missing.sqlite",
        evidence_dir=evidence_dir,
        now=2,
    )
    assert ref is not None
    assert "/" not in ref["file"]
    assert stat.S_IMODE(evidence_dir.stat().st_mode) == 0o700


def test_capture_never_prunes_existing_evidence_implicitly(tmp_path):
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    expired = evidence_dir / "expired.json"
    expired.write_text("expired", encoding="utf-8")
    os.utime(expired, (time.time() - 9 * 86_400, time.time() - 9 * 86_400))
    fills_disk = evidence_dir / "large.json"
    fills_disk.write_bytes(b"x" * (1024 * 1024 + 100))

    ref = capture_bundle(
        {"id": "bounded", "first_ts": 1.0, "last_ts": 1.0, "timeline": []},
        metrics_path=tmp_path / "missing.sqlite",
        evidence_dir=evidence_dir,
        retention_days=7,
        max_disk_mb=1,
    )

    assert ref is None
    assert expired.exists()
    assert fills_disk.exists()

    removed = prune_evidence(
        evidence_dir,
        now=time.time(),
        retention_days=7,
        max_disk_mb=1,
    )
    assert removed > 0
    assert not expired.exists()
    assert not fills_disk.exists()
    ref = capture_bundle(
        {"id": "bounded", "first_ts": 1.0, "last_ts": 1.0, "timeline": []},
        metrics_path=tmp_path / "missing.sqlite",
        evidence_dir=evidence_dir,
        retention_days=7,
        max_disk_mb=1,
    )
    assert ref is not None
    files = [p for p in evidence_dir.glob("*.json") if p.is_file()]
    assert len(files) == 1
    assert sum(p.stat().st_size for p in files) <= 1024 * 1024


def test_incidents_cli_attaches_bundle_only_when_forensic_enabled(tmp_path, monkeypatch):
    from argparse import Namespace

    import sysspectogram.cli as cli
    from sysspectogram.incident.store import read_incidents
    from sysspectogram.timeseries.store import TimeseriesStore

    monkeypatch.setenv("SYSSPECTOGRAM_HOME", str(tmp_path))
    metrics_path = tmp_path / "state" / "custom-metrics.sqlite"
    metrics_store = TimeseriesStore(metrics_path)
    event_ts = time.time()
    metrics_store.write("cpu_percent", 42.0, ts=event_ts)
    metrics_store.flush()
    metrics_store.close()
    monkeypatch.setattr(
        cli,
        "load_config",
        lambda _path=None: {
            "host": {"id": "host-a"},
            "forensic": {"enabled": True, "retention_days": 7, "max_disk_mb": 1},
            "timeseries": {"path": "state/custom-metrics.sqlite"},
        },
    )
    source = tmp_path / "source.jsonl"
    source.write_text(
        json.dumps(
            {
                "ts": event_ts,
                "host_id": "host-a",
                "rule_id": "suspicious_egress",
                "severity": "high",
                "ip": "203.0.113.7",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    args = Namespace(
        incidents_action="list",
        source=[str(source)],
        max_events=100,
        window=None,
        min_events=1,
        no_save=False,
        store="reports/incidents.jsonl",
        config=None,
    )

    assert cli._cmd_incidents(args) == 0
    saved = read_incidents(tmp_path / "reports" / "incidents.jsonl")
    assert len(saved) == 1
    evidence = saved[0]["evidence"]
    bundle_path = tmp_path / "state" / "evidence" / evidence["file"]
    assert bundle_path.is_file()
    assert verify_bundle(bundle_path, evidence["sha256"])
    assert json.loads(bundle_path.read_text())["metrics"]["cpu_percent"]
    assert cli._cmd_incidents(
        Namespace(incidents_action="verify-evidence", id=saved[0]["id"], store="reports/incidents.jsonl")
    ) == 0
    bundle_path.write_text("tampered", encoding="utf-8")
    assert cli._cmd_incidents(
        Namespace(incidents_action="verify-evidence", id=saved[0]["id"], store="reports/incidents.jsonl")
    ) == 1


def test_incidents_cli_does_not_capture_when_forensic_is_disabled(tmp_path, monkeypatch):
    from argparse import Namespace

    import sysspectogram.cli as cli
    from sysspectogram.incident.store import read_incidents

    monkeypatch.setenv("SYSSPECTOGRAM_HOME", str(tmp_path))
    from sysspectogram.incident.correlator import correlate
    from sysspectogram.incident.store import upsert_incidents

    monkeypatch.setenv("SYSSPECTOGRAM_HOME", str(tmp_path))
    event = {"ts": time.time(), "rule_id": "auth_fail", "severity": "high"}
    prior = correlate([event])[0]
    prior["evidence"] = {"schema": "evidence.v1", "file": "a" * 64 + ".json", "sha256": "b" * 64}
    upsert_incidents(tmp_path / "reports" / "incidents.jsonl", [prior])
    monkeypatch.setattr(cli, "load_config", lambda _path=None: {"forensic": {"enabled": False}})
    source = tmp_path / "source.jsonl"
    source.write_text(
        json.dumps(event) + "\n",
        encoding="utf-8",
    )
    args = Namespace(
        incidents_action="list",
        source=[str(source)],
        max_events=100,
        window=None,
        min_events=1,
        no_save=False,
        store="reports/incidents.jsonl",
        config=None,
    )

    assert cli._cmd_incidents(args) == 0
    saved = read_incidents(tmp_path / "reports" / "incidents.jsonl")
    assert len(saved) == 1
    assert saved[0]["evidence"] == prior["evidence"]
    assert not (tmp_path / "state" / "evidence").exists()


def test_incidents_cli_does_not_attach_local_metrics_to_remote_host(tmp_path, monkeypatch):
    from argparse import Namespace

    import sysspectogram.cli as cli
    from sysspectogram.incident.store import read_incidents

    monkeypatch.setenv("SYSSPECTOGRAM_HOME", str(tmp_path))
    monkeypatch.setattr(
        cli,
        "load_config",
        lambda _path=None: {
            "host": {"id": "local-host"},
            "forensic": {"enabled": True, "retention_days": 7, "max_disk_mb": 1},
        },
    )
    monkeypatch.setattr(
        "sysspectogram.incident.evidence.capture_bundle",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("remote incident must not use local metrics")
        ),
    )
    source = tmp_path / "remote.jsonl"
    source.write_text(
        json.dumps({"ts": time.time(), "host_id": "remote-host", "rule_id": "auth_fail"})
        + "\n",
        encoding="utf-8",
    )
    args = Namespace(
        incidents_action="list",
        source=[str(source)],
        max_events=100,
        window=None,
        min_events=1,
        no_save=False,
        store="reports/incidents.jsonl",
        config=None,
    )

    assert cli._cmd_incidents(args) == 0
    saved = read_incidents(tmp_path / "reports" / "incidents.jsonl")
    assert len(saved) == 1
    assert "evidence" not in saved[0]


def test_refresh_uses_new_immutable_digest_path(tmp_path):
    base = time.time()
    incident = {
        "schema": "incident.v1",
        "id": "same-incident",
        "host_id": "host-a",
        "first_ts": base,
        "last_ts": base + 1.0,
        "severity": "high",
        "rules": ["auth_fail"],
        "timeline": [],
    }
    evidence_dir = tmp_path / "evidence"
    first = capture_bundle(
        incident, metrics_path=tmp_path / "missing.sqlite", evidence_dir=evidence_dir,
        now=base + 10,
    )
    second = capture_bundle(
        incident, metrics_path=tmp_path / "missing.sqlite", evidence_dir=evidence_dir,
        now=base + 20, previous_reference=first,
    )

    first_path = evidence_dir / first["file"]
    second_path = evidence_dir / second["file"]
    assert first_path == second_path
    assert first_path.is_file()
    assert len(list(evidence_dir.glob("*.json"))) == 1
    assert verify_bundle(first_path, first["sha256"])
    assert verify_bundle(second_path, second["sha256"])

    changed = {**incident, "severity": "critical"}
    third = capture_bundle(
        changed, metrics_path=tmp_path / "missing.sqlite", evidence_dir=evidence_dir,
        now=base + 30, previous_reference=first,
    )
    assert third["file"] != first["file"]
    assert verify_bundle(evidence_dir / third["file"], third["sha256"])


def test_cli_prunes_evidence_only_on_explicit_action(tmp_path, monkeypatch):
    from argparse import Namespace

    from sysspectogram import cli

    monkeypatch.setenv("SYSSPECTOGRAM_HOME", str(tmp_path))
    monkeypatch.setattr(
        cli,
        "load_config",
        lambda _path=None: {"forensic": {"enabled": True, "retention_days": 7}},
    )
    evidence_dir = tmp_path / "state" / "evidence"
    evidence_dir.mkdir(parents=True)
    expired = evidence_dir / ("a" * 64 + ".json")
    expired.write_text("expired", encoding="utf-8")
    os.utime(expired, (time.time() - 9 * 86_400, time.time() - 9 * 86_400))

    result = cli._cmd_incidents(
        Namespace(incidents_action="prune-evidence", config=None)
    )

    assert result == 0
    assert not expired.exists()


def test_incident_input_cap_keeps_newest_events_across_sources(tmp_path, monkeypatch):
    from argparse import Namespace

    import sysspectogram.cli as cli

    earlier = tmp_path / "earlier.jsonl"
    later = tmp_path / "later.jsonl"
    earlier.write_text(
        json.dumps({"ts": 100, "rule_id": "first"}) + "\n"
        + json.dumps({"ts": 200, "rule_id": "second"}) + "\n",
        encoding="utf-8",
    )
    later.write_text(
        json.dumps({"ts": 10, "rule_id": "old-a"}) + "\n"
        + json.dumps({"ts": 20, "rule_id": "old-b"}) + "\n",
        encoding="utf-8",
    )
    selected = []

    def capture(events, **_kwargs):
        selected.extend(events)
        return []

    monkeypatch.setattr("sysspectogram.incident.correlator.correlate", capture)
    monkeypatch.setattr(cli, "_resolve", lambda path: Path(path))
    args = Namespace(
        incidents_action="list", source=[str(earlier), str(later)],
        max_events=2, window=None, min_events=1, no_save=True,
        store="reports/incidents.jsonl",
    )

    assert cli._cmd_incidents(args) == 0
    assert [event["ts"] for event in selected] == [100, 200]


def test_incident_refresh_loads_prior_evidence_in_one_store_read(tmp_path, monkeypatch):
    from argparse import Namespace

    import sysspectogram.cli as cli
    from sysspectogram.incident.correlator import correlate
    from sysspectogram.incident.store import read_incidents, upsert_incidents

    monkeypatch.setenv("SYSSPECTOGRAM_HOME", str(tmp_path))
    source = tmp_path / "source.jsonl"
    events = [
        {"ts": time.time(), "host_id": "host-a", "rule_id": "auth_fail", "ip": "203.0.113.1"},
        {"ts": time.time() + 400, "host_id": "host-b", "rule_id": "auth_fail", "ip": "203.0.113.2"},
    ]
    source.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    prior = correlate(events)
    evidence_ref = {
        "schema": "evidence.v1", "file": "a" * 64 + ".json", "sha256": "b" * 64
    }
    for incident in prior:
        incident["evidence"] = evidence_ref
    store = tmp_path / "reports" / "incidents.jsonl"
    upsert_incidents(store, prior)
    monkeypatch.setattr(cli, "_resolve", lambda path: Path(path))
    monkeypatch.setattr(cli, "load_config", lambda _path=None: {"forensic": {"enabled": False}})
    monkeypatch.setattr(
        "sysspectogram.incident.store.find_incident",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("repeated incident scan")),
    )
    args = Namespace(
        incidents_action="list", source=[str(source)], max_events=100,
        window=300, min_events=1, no_save=False, store=str(store), config=None,
    )

    assert cli._cmd_incidents(args) == 0
    assert [row["evidence"] for row in read_incidents(store)] == [evidence_ref, evidence_ref]
