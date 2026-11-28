from pathlib import Path

from scripts.benchmark_metrics_sources import build_agent_args, summarize_shadow
from sysspectogram.collect.shadow import MetricsShadow


def test_benchmark_uses_options_shared_with_legacy_agent_binaries(tmp_path: Path):
    args = build_agent_args(
        Path("/usr/bin/sysspectogram-agent"),
        tmp_path / "guard.sock",
        tmp_path,
        1000,
    )

    assert "--metrics-history" not in args
    assert args[args.index("--metrics-ms") + 1] == "1000"
    assert "--no-root-watch" in args


def test_shadow_summary_reports_per_field_error_and_skipped_counts():
    shadow = MetricsShadow()
    shadow.add_python({"timestamp": 1.0, "cpu_percent": 4.0, "mem_percent": 10.0})
    shadow.add_agent(
        {
            "ts": 1.0,
            "cpu_percent": 1.0,
            "mem_percent": 10.0,
            "feature_order": ["cpu_percent", "mem_percent", "syscalls_per_s"],
            "host_features": {"cpu_percent": 1.0, "mem_percent": 10.0, "syscalls_per_s": None},
            "unavailable_features": ["syscalls_per_s"],
            "skipped_features": [],
        }
    )

    summary = summarize_shadow(shadow)
    assert summary["matched_pairs"] == 1
    assert summary["errors"]["cpu_percent"]["max_abs"] == 3.0
    assert summary["skipped_fields"] == {"syscalls_per_s": 1}
