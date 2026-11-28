from sysspectogram.guard import _agent_alert_warrants_telegram


def test_metrics_history_flag_is_only_sent_to_agents_that_advertise_it():
    from sysspectogram.guard import _agent_metrics_history_args

    assert _agent_metrics_history_args({"metrics": True}, "--metrics-ms --mode") == []
    assert _agent_metrics_history_args(
        {"metrics": True, "metrics_history": 90}, "--metrics-ms --metrics-history --mode"
    ) == ["--metrics-history", "90"]
    assert _agent_metrics_history_args(
        {"metrics": True, "metrics_history": 90}, "--metrics-ms --mode"
    ) == []


def test_network_sensor_flags_are_only_sent_to_agents_that_advertise_them():
    from sysspectogram.guard import _agent_network_sensor_args

    cfg = {"enabled": True, "interval_sec": 15}
    assert _agent_network_sensor_args(cfg, "--mode --metrics-ms") == []
    assert _agent_network_sensor_args(
        cfg, "--mode --network-sensor --network-interval-sec"
    ) == ["--network-sensor", "--network-interval-sec", "15"]


def test_ebpf_connect_alerts_are_quiet_until_agent_score_is_hot():
    assert not _agent_alert_warrants_telegram("agent_ebpf_connect", 0.1, 0.7)
    assert _agent_alert_warrants_telegram("agent_ebpf_connect", 0.7, 0.7)
    assert not _agent_alert_warrants_telegram("agent_ebpf_execve", 0.1, 0.7)


def test_network_snapshot_and_connect_burst_are_quiet_until_hot():
    for rule in ("agent_network_snapshot", "agent_connect_burst"):
        assert not _agent_alert_warrants_telegram(rule, 0.1, 0.7)
        assert _agent_alert_warrants_telegram(rule, 0.7, 0.7)
