from __future__ import annotations

import json
import math
import socket
import threading
import time
from pathlib import Path

import pytest

from sysspectogram.agent_bridge import AgentAlert, AgentSocketListener


def test_agent_alert_from_dict():
    a = AgentAlert.from_dict(
        {
            "rule_id": "agent_open_sensitive",
            "severity": "high",
            "message": "touch ssh",
            "pid": 42,
            "path": "/root/.ssh/id_rsa",
        }
    )
    assert a.rule_id == "agent_open_sensitive"
    assert a.pid == 42
    assert a.path.endswith("id_rsa")


def test_agent_socket_listener_roundtrip(tmp_path: Path):
    sock_path = tmp_path / "agent.sock"
    got: list[AgentAlert] = []
    ready = threading.Event()

    def on_alert(a: AgentAlert) -> None:
        got.append(a)
        ready.set()

    listener = AgentSocketListener(sock_path, on_alert=on_alert, cooldown_sec=0)
    listener.start()
    time.sleep(0.25)

    payload = {
        "schema": "sysspectogram.agent.v1",
        "kind": "agent",
        "rule_id": "agent_module_load",
        "severity": "high",
        "message": "new kernel module appeared: demo",
        "host_id": "test",
        "ts": time.time(),
        "path": "demo",
    }
    client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
    client.close()

    assert ready.wait(3), "timeout waiting for agent alert"
    listener.stop()
    assert len(got) == 1
    assert got[0].rule_id == "agent_module_load"
    assert got[0].path == "demo"


def test_malformed_alert_does_not_stop_later_valid_alert(tmp_path: Path):
    sock_path = tmp_path / "malformed-then-valid.sock"
    got: list[AgentAlert] = []
    errors: list[str] = []
    ready = threading.Event()

    def on_alert(alert: AgentAlert) -> None:
        got.append(alert)
        ready.set()

    listener = AgentSocketListener(
        sock_path,
        on_alert=on_alert,
        on_alert_error=errors.append,
        cooldown_sec=0,
        hmac_secret="test-secret",
    )
    listener.start()
    try:
        time.sleep(0.1)
        malformed = {
            "schema": "sysspectogram.agent.v1",
            "kind": "agent",
            "rule_id": "agent_legacy",
            "severity": "medium",
            "message": "malformed identity",
            "ts": time.time(),
            "pid": "not-a-pid",
            "hmac": "0" * 64,
        }
        malformed_parser = {
            "schema": "sysspectogram.agent.v1",
            "kind": "agent",
            "rule_id": "agent_legacy",
            "severity": "medium",
            "message": "malformed boot identity",
            "ts": time.time(),
            "boot_id": "b" * 129,
        }
        valid = {
            "schema": "sysspectogram.agent.v1",
            "kind": "agent",
            "rule_id": "agent_legacy",
            "severity": "low",
            "message": "still delivered",
            "ts": time.time(),
        }
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        client.sendto(
            (
                json.dumps(malformed)
                + "\n"
                + json.dumps(malformed_parser)
                + "\n"
                + json.dumps(valid)
                + "\n"
            ).encode(),
            str(sock_path),
        )
        client.close()
        assert ready.wait(3), "valid event after malformed event was not delivered"
    finally:
        listener.stop()

    assert [alert.message for alert in got] == ["still delivered"]
    assert errors == ["invalid_alert", "invalid_alert"]


def test_network_alert_budget_does_not_consume_critical_budget(tmp_path: Path):
    sock_path = tmp_path / "alert-budgets.sock"
    got: list[AgentAlert] = []
    ready = threading.Event()
    listener = AgentSocketListener(
        sock_path, on_alert=lambda alert: (got.append(alert), ready.set()),
        cooldown_sec=0, max_alerts_per_min=1, max_network_alerts_per_min=1,
    )
    listener.start()
    try:
        time.sleep(0.1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        for payload in (
            {
                "rule_id": "agent_ebpf_connect", "severity": "low", "message": "connect",
                "extras": {"remote_ip": "203.0.113.8", "remote_port": 443},
            },
            {"rule_id": "agent_module_load", "severity": "high", "message": "critical"},
        ):
            payload.update(schema="sysspectogram.agent.v1", kind="agent", ts=time.time())
            client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
        client.close()
        assert ready.wait(3)
        deadline = time.monotonic() + 1
        while len(got) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        listener.stop()
    assert [item.rule_id for item in got] == ["agent_ebpf_connect", "agent_module_load"]


def test_network_cooldown_identity_includes_remote_endpoint(tmp_path: Path):
    sock_path = tmp_path / "network-cooldown.sock"
    got: list[AgentAlert] = []
    ready = threading.Event()
    listener = AgentSocketListener(
        sock_path, on_alert=lambda alert: (got.append(alert), ready.set()),
        cooldown_sec=60,
    )
    listener.start()
    try:
        time.sleep(0.1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        for port in (443, 8443):
            payload = {
                "schema": "sysspectogram.agent.v1", "kind": "agent",
                "rule_id": "agent_ebpf_connect", "severity": "low",
                "message": "connect", "ts": time.time(), "pid": 42,
                "extras": {"remote_ip": "203.0.113.8", "remote_port": port},
            }
            client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
        client.close()
        deadline = time.monotonic() + 3
        while len(got) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        listener.stop()
    assert len(got) == 2


def test_network_snapshot_cooldown_includes_each_connection_process(tmp_path: Path):
    sock_path = tmp_path / "network-process-cooldown.sock"
    got: list[AgentAlert] = []
    listener = AgentSocketListener(sock_path, on_alert=got.append, cooldown_sec=60)
    listener.start()
    try:
        time.sleep(0.1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        for pid in (41, 42):
            payload = {
                "schema": "sysspectogram.agent.v1", "kind": "agent",
                "rule_id": "agent_network_snapshot", "severity": "low",
                "message": "snapshot", "ts": time.time(),
                "extras": {"connections": [{
                    "pid": pid, "process_start_time_ticks": pid * 10,
                    "boot_id": "boot", "remote_ip": "203.0.113.8",
                    "remote_port": 443, "state": "established",
                }], "observed": 1, "dropped": 0},
            }
            client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
        client.close()
        deadline = time.monotonic() + 2
        while len(got) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        listener.stop()
    assert len(got) == 2


def test_non_string_comm_is_rejected_without_stopping_listener(tmp_path: Path):
    sock_path = tmp_path / "bad-comm-then-valid.sock"
    got: list[AgentAlert] = []
    errors: list[str] = []
    ready = threading.Event()
    listener = AgentSocketListener(
        sock_path, on_alert=lambda alert: (got.append(alert), ready.set()),
        on_alert_error=errors.append, cooldown_sec=0,
    )
    listener.start()
    try:
        time.sleep(0.1)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        invalid = {"schema": "sysspectogram.agent.v1", "kind": "agent",
                   "rule_id": "agent_exec", "severity": "high", "message": "bad", "comm": {}}
        valid = {"schema": "sysspectogram.agent.v1", "kind": "agent",
                 "rule_id": "agent_exec", "severity": "high", "message": "valid", "comm": "sh"}
        for payload in (invalid, valid):
            client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
        client.close()
        assert ready.wait(2)
        deadline = time.monotonic() + 1
        while not errors and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        listener.stop()
    assert len(got) == 1 and got[0].message == "valid"
    assert errors == ["invalid_alert"]


def test_network_connection_boot_id_does_not_shadow_host_boot_id():
    alert = AgentAlert.from_dict(
        {
            "rule_id": "agent_network_snapshot",
            "severity": "low",
            "message": "snapshot",
            "host_id": "host-a",
            "boot_id": "host-boot",
            "process_start_time_ticks": 10,
            "extras": {
                "connections": [
                    {
                        "pid": 42,
                        "boot_id": "connection-boot",
                        "process_start_time_ticks": 11,
                        "remote_ip": "203.0.113.4",
                        "remote_port": 443,
                        "state": "established",
                    }
                ],
                "observed": 1,
                "dropped": 0,
            },
        }
    )
    assert alert.boot_id == "host-boot"
    assert alert.extras["connections"][0]["boot_id"] == "connection-boot"


def test_perimeter_mirror_preserves_agent_identity_for_deduplication():
    from types import SimpleNamespace

    from sysspectogram.guard import _agent_alert_mirror_record
    from sysspectogram.incident.correlator import correlate

    alert = SimpleNamespace(
        rule_id="agent_ebpf_execve", severity="high", message="exec",
        host_id="host-a", ts=100.0, pid=42, ppid=1, boot_id="boot-a",
        process_start_time_ticks=1000, comm="sh", path="/tmp/a",
        event_id="agent-event-1", source="ebpf", source_quality="direct",
        timestamp_source="agent_emit_time", extras={"risky_comm": True},
    )
    primary = {
        "type": "agent", "rule_id": alert.rule_id, "severity": alert.severity,
        "message": alert.message, "host_id": alert.host_id, "ts": alert.ts,
        "pid": alert.pid, "ppid": alert.ppid, "boot_id": alert.boot_id,
        "process_start_time_ticks": alert.process_start_time_ticks,
        "comm": alert.comm, "path": alert.path, "event_id": alert.event_id,
        "source": alert.source, "source_quality": alert.source_quality,
        "timestamp_source": alert.timestamp_source, "extras": alert.extras,
    }
    mirror = _agent_alert_mirror_record(alert)
    incidents = correlate([primary, mirror])

    for key in (
        "host_id", "event_id", "boot_id", "process_start_time_ticks", "source",
        "source_quality", "timestamp_source", "extras",
    ):
        assert mirror[key] == primary[key]
    assert len(incidents) == 1
    assert incidents[0]["event_count"] == 1


def test_metrics_dispatch(tmp_path: Path):
    sock_path = tmp_path / "metrics.sock"
    got_m = []
    ready = threading.Event()

    def on_m(s):
        got_m.append(s)
        ready.set()

    listener = AgentSocketListener(sock_path, on_metrics=on_m, cooldown_sec=0)
    listener.start()
    time.sleep(0.25)
    payload = {
        "schema": "sysspectogram.metrics.v1",
        "kind": "metrics",
        "host_id": "t",
        "agent_instance_id": "agent-1",
        "ts": time.time(),
        "cpu_percent": 12.5,
        "mem_percent": 40.0,
        "net_packets_sent_per_s": 3.0,
        "net_packets_recv_per_s": 1.0,
        "net_bytes_sent_per_s": 300.0,
        "net_bytes_recv_per_s": 100.0,
    }
    client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
    client.close()
    assert ready.wait(3)
    listener.stop()
    assert got_m[0].cpu_percent == 12.5
    assert got_m[0].net_bytes_sent_per_s == 300.0
    assert got_m[0].agent_instance_id == "agent-1"


def test_invalid_metrics_samples_report_runtime_errors(tmp_path: Path):
    sock_path = tmp_path / "invalid-metrics.sock"
    errors = []
    ready = threading.Event()

    def on_error(reason):
        errors.append(reason)
        ready.set()

    listener = AgentSocketListener(
        sock_path,
        on_metrics=lambda _sample: None,
        on_metrics_error=on_error,
        max_metrics_per_sec=100.0,
    )
    listener.start()
    try:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        payload = {
            "schema": "sysspectogram.metrics.v1",
            "kind": "metrics",
            "ts": time.time(),
            "cpu_percent": 101.0,
            "mem_percent": 10.0,
        }
        client.sendto((json.dumps(payload) + "\n").encode(), str(sock_path))
        client.close()
        assert ready.wait(3)
    finally:
        listener.stop()
    assert errors == ["invalid_sample"]


def test_metrics_sample_accepts_legacy_payload_without_instance_id():
    from sysspectogram.agent_bridge import MetricsSample

    sample = MetricsSample.from_dict({"ts": 1.0, "cpu_percent": 1.0, "mem_percent": 2.0})
    assert sample.agent_instance_id is None


def test_metrics_sample_accepts_optional_ordered_host_feature_extension():
    from sysspectogram.agent_bridge import MetricsSample

    sample = MetricsSample.from_dict(
        {
            "ts": 1.0,
            "cpu_percent": 1.0,
            "mem_percent": 2.0,
            "feature_order": ["cpu_percent", "syscalls_per_s"],
            "host_features": {"cpu_percent": 1.0, "syscalls_per_s": None},
            "unavailable_features": ["syscalls_per_s"],
            "skipped_features": [],
        }
    )
    assert sample.feature_order == ("cpu_percent", "syscalls_per_s")
    assert sample.host_features["cpu_percent"] == 1.0
    assert sample.host_features["syscalls_per_s"] is None
    assert sample.unavailable_features == ("syscalls_per_s",)
    assert sample.skipped_features == ()


def test_metrics_sample_accepts_unavailable_tcp_fields_without_skipped_conflict():
    from sysspectogram.agent_bridge import MetricsSample

    sample = MetricsSample.from_dict(
        {
            "ts": 1.0,
            "cpu_percent": 1.0,
            "mem_percent": 2.0,
            "feature_order": ["sock_established", "sock_listen"],
            "host_features": {"sock_established": None, "sock_listen": None},
            "unavailable_features": ["sock_established", "sock_listen"],
            "skipped_features": [],
        }
    )
    assert sample.unavailable_features == ("sock_established", "sock_listen")


def test_metrics_sample_rejects_nonfinite_or_inconsistent_feature_extension():
    from sysspectogram.agent_bridge import MetricsSample

    base = {
        "ts": 1.0,
        "cpu_percent": 1.0,
        "mem_percent": 2.0,
        "feature_order": ["cpu_percent"],
        "host_features": {"cpu_percent": 1.0},
        "unavailable_features": [],
        "skipped_features": [],
    }
    with pytest.raises(ValueError):
        MetricsSample.from_dict({**base, "host_features": {"cpu_percent": float("nan")}})
    with pytest.raises(ValueError):
        MetricsSample.from_dict({**base, "feature_order": ["cpu_percent", "cpu_percent"]})


def test_agent_alert_parser_accepts_shared_golden_wire_record():
    from sysspectogram.agent_bridge import AgentAlert

    fixture = Path(__file__).parent / "fixtures" / "agent_v1_alert.json"
    alert = AgentAlert.from_dict(json.loads(fixture.read_text(encoding="utf-8")))
    assert alert.rule_id == "agent_module_load"
    assert alert.severity == "high"
    assert alert.host_id == "fixture-host"
    assert alert.pid == 4242
    assert alert.boot_id == "boot-fixture-001"
    assert alert.process_start_time_ticks == 987654
    assert alert.extras["source"] == "golden"


def test_agent_alert_parser_accepts_shared_legacy_wire_record():
    from sysspectogram.agent_bridge import AgentAlert

    fixture = Path(__file__).parent / "fixtures" / "agent_v1_alert_legacy.json"
    alert = AgentAlert.from_dict(json.loads(fixture.read_text(encoding="utf-8")))
    assert alert.rule_id == "agent_legacy"
    assert alert.pid is None
    assert alert.extras == {}
    assert alert.boot_id is None


def test_agent_alert_parser_preserves_valid_event_provenance_and_rejects_partial_metadata():
    from sysspectogram.agent_bridge import AgentAlert

    payload = {
        "schema": "sysspectogram.agent.v1",
        "kind": "agent",
        "rule_id": "agent_ebpf_execve",
        "severity": "medium",
        "message": "connect",
        "ts": 1.0,
        "event_id": "42-123456-0",
        "source": "ebpf",
        "source_quality": "direct",
        "timestamp_source": "agent_emit_time",
    }
    alert = AgentAlert.from_dict(payload)
    assert alert.event_id == "42-123456-0"
    assert alert.source == "ebpf"
    assert alert.source_quality == "direct"
    assert alert.timestamp_source == "agent_emit_time"
    with pytest.raises(ValueError, match="provenance"):
        AgentAlert.from_dict({key: value for key, value in payload.items() if key != "source"})


def test_agent_alert_parser_rejects_oversized_process_identity():
    import pytest

    with pytest.raises(ValueError, match="boot_id"):
        AgentAlert.from_dict(
            {
                "ts": 1.0,
                "boot_id": "b" * 129,
                "process_start_time_ticks": 1,
            }
        )


def test_network_snapshot_alert_validates_and_bounds_connection_metadata():
    import pytest

    payload = {
        "schema": "sysspectogram.agent.v1",
        "kind": "agent",
        "rule_id": "agent_network_snapshot",
        "severity": "low",
        "message": "one new connection",
        "extras": {
            "connections": [
                {
                    "pid": 42,
                    "process_start_time_ticks": 100,
                    "boot_id": "boot-a",
                    "comm": "worker",
                    "exe": "/usr/bin/worker",
                    "remote_ip": "2001:db8::1",
                    "remote_port": 443,
                    "state": "established",
                    "password": "discard-me",
                }
            ],
            "observed": 1,
            "dropped": 0,
            "scan_dropped": 500,
            "connection_rows_omitted": 0,
            "api_token": "discard-me",
        },
    }
    alert = AgentAlert.from_dict(payload)
    assert alert.extras["connections"][0]["remote_ip"] == "2001:db8::1"
    assert alert.extras["scan_dropped"] == 500
    assert "password" not in alert.extras["connections"][0]
    assert "api_token" not in alert.extras
    with pytest.raises(ValueError):
        AgentAlert.from_dict(
            {
                **payload,
                "extras": {"connections": [payload["extras"]["connections"][0]] * 21},
            }
        )
    invalid = {**payload["extras"]["connections"][0], "remote_ip": "not-an-ip"}
    with pytest.raises(ValueError):
        AgentAlert.from_dict({**payload, "extras": {"connections": [invalid]}})


def test_metrics_sample_rejects_non_finite_values():
    import pytest

    from sysspectogram.agent_bridge import MetricsSample

    with pytest.raises(ValueError, match="finite"):
        MetricsSample.from_dict(
            {
                "ts": 1.0,
                "cpu_percent": math.nan,
                "mem_percent": 40.0,
            }
        )


def test_metrics_sample_rejects_out_of_range_percent_and_negative_rates():
    import pytest

    from sysspectogram.agent_bridge import MetricsSample

    with pytest.raises(ValueError, match="between 0 and 100"):
        MetricsSample.from_dict({"ts": 1.0, "cpu_percent": 101.0, "mem_percent": 40.0})
    with pytest.raises(ValueError, match="non-negative"):
        MetricsSample.from_dict(
            {
                "ts": 1.0,
                "cpu_percent": 10.0,
                "mem_percent": 40.0,
                "net_packets_sent_per_s": -1.0,
            }
        )
    with pytest.raises(ValueError, match="non-negative"):
        MetricsSample.from_dict(
            {
                "ts": 1.0,
                "cpu_percent": 10.0,
                "mem_percent": 40.0,
                "net_bytes_recv_per_s": -1.0,
            }
        )


def test_ebpf_connect_alert_validates_and_normalizes_destination():
    from sysspectogram.agent_bridge import AgentAlert

    alert = AgentAlert.from_dict(
        {
            "rule_id": "agent_ebpf_connect",
            "severity": "low",
            "message": "outbound connect",
            "pid": 4242,
            "extras": {
                "remote_ip": "203.0.113.7",
                "remote_port": 443,
                "source": "ebpf_sys_enter_connect",
                "untrusted_extra": "drop me",
            },
        }
    )
    assert alert.ip == "203.0.113.7"
    assert alert.port == 443
    assert alert.extras == {
        "remote_ip": "203.0.113.7",
        "remote_port": 443,
        "source": "ebpf_sys_enter_connect",
    }


def test_ebpf_connect_alert_rejects_invalid_destination():
    import pytest
    from sysspectogram.agent_bridge import AgentAlert

    with pytest.raises(ValueError, match="connect destination"):
        AgentAlert.from_dict(
            {
                "rule_id": "agent_ebpf_connect",
                "extras": {"remote_ip": "not-an-ip", "remote_port": 70000},
            }
        )
