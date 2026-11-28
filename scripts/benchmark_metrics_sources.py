#!/usr/bin/env python3
"""Measure Python collector and Rust agent resource use on the current host.

This is informational, not an apples-to-apples performance claim: Python runs
the collector in-process, while Rust runs the full userspace agent, including
its watchers and IPC. Python remains the full CSV/ML source; Rust feature
availability is partial and is reported separately in the telemetry wire.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

import psutil


ROOT = Path(__file__).resolve().parents[1]


def summarize_shadow(shadow) -> dict[str, object]:
    """Summarize paired samples without treating deltas as pass/fail gates."""
    matches = shadow.recent_matches
    errors: dict[str, list[float]] = {}
    for match in matches:
        for name, delta in match.get("deltas", {}).items():
            errors.setdefault(name, []).append(abs(float(delta)))

    def summary(values: list[float]) -> dict[str, float | int | None]:
        ordered = sorted(values)

        def percentile(p: float) -> float | None:
            if not ordered:
                return None
            return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * p))]

        return {
            "n": len(ordered),
            "median_abs": percentile(0.50),
            "p95_abs": percentile(0.95),
            "max_abs": max(ordered) if ordered else None,
        }

    return {
        "matched_pairs": shadow.match_count,
        "comparable_pairs": shadow.comparable_pairs,
        "incomplete_pairs": shadow.incomplete_pairs,
        "skew_median_sec": summary(
            [abs(float(match["skew_seconds"])) for match in matches]
        )["median_abs"],
        "compared_fields": dict(shadow.compared_fields),
        "skipped_fields": dict(shadow.skipped_feature_counts),
        "errors": {name: summary(values) for name, values in sorted(errors.items())},
        "invalid": shadow.invalid_samples,
        "expired": {"python": shadow.expired_python, "rust": shadow.expired_agent},
    }


def percentiles(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"p50_ms": None, "p95_ms": None, "p99_ms": None}
    ordered = sorted(values)

    def percentile(p: float) -> float:
        index = min(len(ordered) - 1, int((len(ordered) - 1) * p))
        return ordered[index]

    return {
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "p99_ms": percentile(0.99),
    }


def measure_python(duration: float, interval: float) -> dict[str, object]:
    from sysspectogram.collect.metrics import MetricsCollector

    collector = MetricsCollector()
    proc = psutil.Process()
    start_cpu = proc.cpu_times()
    start = time.monotonic()
    deadline = start + duration
    next_tick = start
    latencies = []
    count = 0
    peak_rss = proc.memory_info().rss
    while time.monotonic() < deadline:
        tick = time.monotonic()
        collector.sample()
        latencies.append((time.monotonic() - tick) * 1000.0)
        count += 1
        peak_rss = max(peak_rss, proc.memory_info().rss)
        next_tick += interval
        time.sleep(max(0.0, min(next_tick - time.monotonic(), deadline - time.monotonic())))
    elapsed = time.monotonic() - start
    end_cpu = proc.cpu_times()
    return {
        "mode": "python_collector",
        "elapsed_sec": elapsed,
        "samples": count,
        "samples_per_sec": count / elapsed,
        "process_cpu_sec": (end_cpu.user - start_cpu.user) + (end_cpu.system - start_cpu.system),
        "peak_rss_bytes": peak_rss,
        "sample_latency": percentiles(latencies),
    }


def build_agent_args(
    agent_bin: Path,
    sock_path: Path,
    tmp_path: Path,
    interval_ms: int,
) -> list[str]:
    """Build arguments shared by current and legacy userspace agents."""
    return [
        str(agent_bin.resolve()),
        "--mode",
        "userspace",
        "--socket",
        str(sock_path),
        "--metrics-ms",
        str(max(200, interval_ms)),
        "--poll-ms",
        "10",
        "--no-root-watch",
        "--pidfile",
        str(tmp_path / "agent.pid"),
        "--watchdog-pidfile",
        str(tmp_path / "watchdog.pid"),
        "--guard-pidfile",
        str(tmp_path / "guard.pid"),
        "--hmac-secret",
        str(tmp_path / "hmac.secret"),
        "--clean-marker",
        str(tmp_path / "clean.marker"),
    ]


def measure_rust(duration: float, interval_ms: int, agent_bin: Path) -> dict[str, object]:
    agent_bin = agent_bin.resolve()
    if not agent_bin.is_file():
        raise FileNotFoundError(f"Rust agent binary not found: {agent_bin}")
    with tempfile.TemporaryDirectory(prefix="sysspectogram-metrics-bench-") as tmp:
        tmp_path = Path(tmp)
        sock_path = tmp_path / "guard.sock"
        receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.bind(str(sock_path))
        receiver.settimeout(0.05)
        args = build_agent_args(agent_bin, sock_path, tmp_path, interval_ms)
        env = os.environ.copy()
        env["SYSSPECTOGRAM_SKIP_EBPF"] = "1"
        child = subprocess.Popen(
            args,
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        proc = psutil.Process(child.pid)
        start = time.monotonic()
        start_cpu = proc.cpu_times()
        deadline = start + duration
        count = 0
        sample_timestamps = []
        peak_rss = 0
        try:
            while time.monotonic() < deadline and child.poll() is None:
                try:
                    payload = receiver.recv(65535)
                    try:
                        message = json.loads(payload)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        message = {}
                    if isinstance(message, dict) and message.get("kind") == "metrics":
                        count += 1
                        timestamp = message.get("ts")
                        if isinstance(timestamp, (int, float)):
                            sample_timestamps.append(float(timestamp))
                except socket.timeout:
                    pass
                try:
                    peak_rss = max(peak_rss, proc.memory_info().rss)
                except psutil.Error:
                    break
            if child.poll() is not None:
                raise RuntimeError(f"Rust agent exited early with status {child.returncode}")
            if count == 0:
                raise RuntimeError("Rust agent emitted no metrics datagrams")
            try:
                end_cpu = proc.cpu_times()
                cpu_sec = (end_cpu.user - start_cpu.user) + (end_cpu.system - start_cpu.system)
            except psutil.Error:
                cpu_sec = None
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
            receiver.close()
        elapsed = time.monotonic() - start
        intervals = [
            (right - left) * 1000.0
            for left, right in zip(sample_timestamps, sample_timestamps[1:])
            if right >= left
        ]
        return {
            "mode": "rust_agent_userspace",
            "elapsed_sec": elapsed,
            "samples": count,
            "samples_per_sec": count / elapsed,
            "process_cpu_sec": cpu_sec,
            "peak_rss_bytes": peak_rss,
            "sample_latency": None,
            "sample_interval": percentiles(intervals),
            "agent_exit_code": child.returncode,
        }


def measure_shadow(duration: float, interval_ms: int, agent_bin: Path) -> dict[str, object]:
    """Run the Python collector beside the Rust agent and compare live pairs."""
    from sysspectogram.agent_bridge import MetricsSample
    from sysspectogram.collect.metrics import MetricsCollector
    from sysspectogram.collect.shadow import MetricsShadow

    agent_bin = agent_bin.resolve()
    if not agent_bin.is_file():
        raise FileNotFoundError(f"Rust agent binary not found: {agent_bin}")
    interval = interval_ms / 1000.0
    with tempfile.TemporaryDirectory(prefix="sysspectogram-shadow-bench-") as tmp:
        tmp_path = Path(tmp)
        sock_path = tmp_path / "guard.sock"
        receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.bind(str(sock_path))
        receiver.settimeout(0.02)
        args = build_agent_args(agent_bin, sock_path, tmp_path, interval_ms)
        env = os.environ.copy()
        env["SYSSPECTOGRAM_SKIP_EBPF"] = "1"
        child = subprocess.Popen(
            args,
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        collector = MetricsCollector(max_cores=16, socket_sample_every=5)
        shadow = MetricsShadow(tolerance_seconds=0.5, capacity=120, pending_ttl_seconds=3.0)
        start = time.monotonic()
        deadline = start + duration
        next_python = start
        python_samples = 0
        rust_samples = 0

        def receive_one() -> bool:
            try:
                payload = receiver.recv(65535)
                message = json.loads(payload)
            except socket.timeout:
                return False
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False
            if not isinstance(message, dict) or message.get("kind") != "metrics":
                return False
            sample = MetricsSample.from_dict(message)
            shadow.add_agent(
                {
                    "ts": sample.ts,
                    "agent_instance_id": sample.agent_instance_id,
                    "cpu_percent": sample.cpu_percent,
                    "mem_percent": sample.mem_percent,
                    "net_packets_sent_per_s": sample.net_packets_sent_per_s,
                    "net_packets_recv_per_s": sample.net_packets_recv_per_s,
                    "net_bytes_sent_per_s": sample.net_bytes_sent_per_s,
                    "net_bytes_recv_per_s": sample.net_bytes_recv_per_s,
                    "feature_order": sample.feature_order,
                    "host_features": sample.host_features,
                    "unavailable_features": sample.unavailable_features,
                    "skipped_features": sample.skipped_features,
                }
            )
            return True

        try:
            while time.monotonic() < deadline and child.poll() is None:
                now = time.monotonic()
                if now >= next_python:
                    shadow.add_python(collector.sample())
                    python_samples += 1
                    next_python += interval
                    if next_python <= now:
                        next_python = now + interval
                if receive_one():
                    rust_samples += 1
            if child.poll() is not None:
                raise RuntimeError(f"Rust agent exited early with status {child.returncode}")
            drain_until = time.monotonic() + min(interval * 1.5, 2.0)
            while time.monotonic() < drain_until and child.poll() is None:
                if receive_one():
                    rust_samples += 1
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
            receiver.close()
        result = summarize_shadow(shadow)
        result.update(
            {
                "mode": "live_shadow",
                "duration_sec": time.monotonic() - start,
                "python_samples": python_samples,
                "rust_samples": rust_samples,
                "interval_ms": interval_ms,
                "agent_exit_code": child.returncode,
                "max_pending_samples": 120,
            }
        )
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("python", "rust", "shadow"))
    parser.add_argument("--duration-sec", type=float, default=30.0)
    parser.add_argument("--interval-ms", type=int, default=200)
    parser.add_argument(
        "--agent-bin",
        type=Path,
        default=ROOT / "agent/target/release/sysspectogram-agent",
    )
    args = parser.parse_args()
    if args.duration_sec <= 0 or args.interval_ms < 200:
        parser.error("duration must be positive and interval must be at least 200 ms")
    if args.mode == "python":
        result = measure_python(args.duration_sec, args.interval_ms / 1000.0)
    elif args.mode == "rust":
        result = measure_rust(args.duration_sec, args.interval_ms, args.agent_bin)
    else:
        result = measure_shadow(args.duration_sec, args.interval_ms, args.agent_bin)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
