from sysspectogram.collect.shadow import MetricsShadow
import time


def test_guard_python_sample_hook_pairs_without_mutating_model_row():
    from sysspectogram.collect.shadow import record_python_sample

    shadow = MetricsShadow(tolerance_seconds=0.5)
    row = {"timestamp": 10.0, "cpu_percent": 20.0, "mem_percent": 30.0}
    shadow.add_agent({"ts": 10.1, "cpu_percent": 21.0, "mem_percent": 31.0})
    reported = []

    result = record_python_sample(shadow, row, reported.append)

    assert result["matched"] is True
    assert reported == [result]
    assert row == {"timestamp": 10.0, "cpu_percent": 20.0, "mem_percent": 30.0}


def test_matches_python_and_agent_samples_in_either_arrival_order():
    shadow = MetricsShadow(tolerance_seconds=0.5)
    assert shadow.add_python({"timestamp": 10.0, "cpu_percent": 20.0, "mem_percent": 30.0}) is None
    result = shadow.add_agent({"ts": 10.2, "cpu_percent": 21.0, "mem_percent": 30.0})
    assert result["matched"] is True
    assert result["deltas"]["cpu_percent"] == -1.0

    assert shadow.add_agent({"ts": 11.0, "cpu_percent": 25.0, "mem_percent": 30.0}) is None
    result = shadow.add_python({"timestamp": 11.1, "cpu_percent": 24.0, "mem_percent": 31.0})
    assert result["deltas"]["cpu_percent"] == -1.0
    assert result["deltas"]["mem_percent"] == 1.0


def test_records_skew_and_all_shared_network_fields():
    shadow = MetricsShadow(tolerance_seconds=1.0)
    shadow.add_python(
        {
            "timestamp": 10.0,
            "net_packets_sent_per_s": 4.0,
            "net_packets_recv_per_s": 5.0,
            "net_bytes_sent_per_s": 100.0,
            "net_bytes_recv_per_s": 200.0,
        }
    )
    result = shadow.add_agent(
        {
            "ts": 10.25,
            "net_packets_sent_per_s": 3.0,
            "net_packets_recv_per_s": 5.0,
            "net_bytes_sent_per_s": 90.0,
            "net_bytes_recv_per_s": 210.0,
        }
    )
    assert result["skew_seconds"] == 0.25
    assert result["deltas"] == {
        "net_packets_sent_per_s": 1.0,
        "net_packets_recv_per_s": 0.0,
        "net_bytes_sent_per_s": 10.0,
        "net_bytes_recv_per_s": -10.0,
    }
    assert shadow.compared_fields["net_bytes_sent_per_s"] == 1


def test_compares_available_extended_host_features_in_declared_order():
    shadow = MetricsShadow(tolerance_seconds=0.5)
    shadow.add_python(
        {
            "timestamp": 10.0,
            "ctx_switches_per_s": 20.0,
            "syscalls_per_s": 99.0,
            "sock_established": 3.0,
            "cpu_core_16": 10.0,
        }
    )
    result = shadow.add_agent(
        {
            "ts": 10.1,
            "feature_order": ["ctx_switches_per_s", "syscalls_per_s", "sock_established"],
            "host_features": {
                "ctx_switches_per_s": 18.0,
                "syscalls_per_s": None,
                "sock_established": 4.0,
            },
            "unavailable_features": ["syscalls_per_s"],
            "skipped_features": ["sock_established"],
        }
    )
    assert result["deltas"] == {"ctx_switches_per_s": 2.0}
    assert result["skipped_features"] == ["syscalls_per_s", "sock_established", "cpu_core_16"]
    assert shadow.compared_fields["ctx_switches_per_s"] == 1
    assert "syscalls_per_s" not in shadow.compared_fields
    assert shadow.comparable_pairs == 1
    assert shadow.skipped_feature_counts == {
        "syscalls_per_s": 1,
        "sock_established": 1,
        "cpu_core_16": 1,
    }


def test_does_not_reuse_agent_sample_for_duplicate_python_rows():
    shadow = MetricsShadow(tolerance_seconds=0.5)
    shadow.add_agent({"ts": 10.0, "cpu_percent": 20.0, "mem_percent": 30.0})
    assert shadow.add_python({"timestamp": 10.1, "cpu_percent": 20.0, "mem_percent": 30.0})
    assert shadow.add_python({"timestamp": 10.1, "cpu_percent": 20.0, "mem_percent": 30.0}) is None


def test_discards_unmatched_samples_after_bounded_history_fills():
    shadow = MetricsShadow(tolerance_seconds=0.01, capacity=2)
    for ts in (1.0, 2.0, 3.0):
        shadow.add_python({"timestamp": ts, "cpu_percent": 1.0, "mem_percent": 1.0})
    assert shadow.pending_python == 2
    assert shadow.dropped_python == 1


def test_ignores_non_finite_values_without_poisoning_pending_queue():
    shadow = MetricsShadow()
    assert shadow.add_python(
        {"timestamp": float("nan"), "cpu_percent": 1.0, "mem_percent": 1.0}
    ) is None
    assert shadow.add_agent(
        {"ts": 1.0, "cpu_percent": float("inf"), "mem_percent": 1.0}
    ) is None
    assert shadow.pending_python == 0
    assert shadow.invalid_samples == 2


def test_expires_pending_samples_using_monotonic_receive_time():
    shadow = MetricsShadow(pending_ttl_seconds=0.01)
    shadow.add_python({"timestamp": 10.0, "cpu_percent": 1.0})
    time.sleep(0.02)
    assert shadow.add_agent({"ts": 10.0, "cpu_percent": 1.0}) is None
    assert shadow.pending_python == 0
    assert shadow.expired_python == 1


def test_agent_restart_does_not_pair_across_sampler_instances():
    shadow = MetricsShadow()
    shadow.add_agent({"ts": 100.0, "agent_instance_id": "instance-a", "cpu_percent": 1.0})
    shadow.add_python({"timestamp": 200.0, "cpu_percent": 2.0})

    assert shadow.add_agent(
        {"ts": 200.0, "agent_instance_id": "instance-b", "cpu_percent": 2.0}
    ) is None
    assert shadow.pending_python == 0
    assert shadow.agent_restarts == 1
