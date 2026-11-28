"""Bounded pairing of Python and agent telemetry for shadow comparisons."""

from __future__ import annotations

from collections import deque
import math
from threading import Lock
import time
from typing import Any


class MetricsShadow:
    """Match one Python row to one nearby Rust-agent sample."""

    def __init__(
        self,
        tolerance_seconds: float = 0.5,
        capacity: int = 120,
        pending_ttl_seconds: float = 10.0,
    ) -> None:
        self.tolerance_seconds = max(0.0, float(tolerance_seconds))
        self._capacity = max(1, int(capacity))
        self._pending_ttl_seconds = max(0.01, float(pending_ttl_seconds))
        self._python: deque[dict[str, Any]] = deque(maxlen=self._capacity)
        self._agent: deque[dict[str, Any]] = deque(maxlen=self._capacity)
        self._matches: deque[dict[str, Any]] = deque(maxlen=self._capacity)
        self.match_count = 0
        self.comparable_pairs = 0
        self.incomplete_pairs = 0
        self.dropped_python = 0
        self.dropped_agent = 0
        self.invalid_samples = 0
        self.expired_python = 0
        self.expired_agent = 0
        self.agent_restarts = 0
        self._agent_instance_id: str | None = None
        self.compared_fields: dict[str, int] = {}
        self.skipped_feature_counts: dict[str, int] = {}
        self._lock = Lock()

    @property
    def pending_python(self) -> int:
        with self._lock:
            return len(self._python)

    @property
    def pending_agent(self) -> int:
        with self._lock:
            return len(self._agent)

    @property
    def recent_matches(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(self._matches)

    def add_python(self, row: dict[str, Any]) -> dict[str, Any] | None:
        return self._add(row, "timestamp", self._python, self._agent)

    def add_agent(self, row: dict[str, Any]) -> dict[str, Any] | None:
        return self._add(row, "ts", self._agent, self._python)

    def _add(
        self,
        row: dict[str, Any],
        timestamp_key: str,
        own: deque[dict[str, Any]],
        other: deque[dict[str, Any]],
    ) -> dict[str, Any] | None:
        try:
            timestamp = float(row[timestamp_key])
        except (KeyError, TypeError, ValueError, OverflowError):
            with self._lock:
                self.invalid_samples += 1
            return None
        if not math.isfinite(timestamp):
            with self._lock:
                self.invalid_samples += 1
            return None
        for key in (
            "cpu_percent",
            "mem_percent",
            "net_packets_sent_per_s",
            "net_packets_recv_per_s",
            "net_bytes_sent_per_s",
            "net_bytes_recv_per_s",
        ):
            if key in row:
                try:
                    if not math.isfinite(float(row[key])):
                        with self._lock:
                            self.invalid_samples += 1
                        return None
                except (TypeError, ValueError, OverflowError):
                    with self._lock:
                        self.invalid_samples += 1
                    return None
        host_features = row.get("host_features", {})
        feature_order = row.get("feature_order", ())
        skipped_features = row.get("skipped_features", ())
        if host_features or feature_order:
            if (
                not isinstance(host_features, dict)
                or not isinstance(feature_order, (list, tuple))
                or not isinstance(skipped_features, (list, tuple))
            ):
                with self._lock:
                    self.invalid_samples += 1
                return None
            if (
                len(feature_order) > 64
                or len(host_features) > 64
                or any(not isinstance(name, str) for name in feature_order)
                or len(set(feature_order)) != len(feature_order)
                or any(not isinstance(name, str) for name in skipped_features)
            ):
                with self._lock:
                    self.invalid_samples += 1
                return None
            if set(host_features) != set(feature_order):
                with self._lock:
                    self.invalid_samples += 1
                return None
            if not set(skipped_features).issubset(feature_order):
                with self._lock:
                    self.invalid_samples += 1
                return None
            for value in host_features.values():
                if value is None:
                    continue
                try:
                    if isinstance(value, bool):
                        raise ValueError("boolean feature")
                    if not math.isfinite(float(value)):
                        with self._lock:
                            self.invalid_samples += 1
                        return None
                except (TypeError, ValueError, OverflowError):
                    with self._lock:
                        self.invalid_samples += 1
                    return None

        with self._lock:
            now_monotonic = time.monotonic()
            self._expire_pending(self._python, "python", now_monotonic)
            self._expire_pending(self._agent, "agent", now_monotonic)
            if own is self._agent:
                instance_id = row.get("agent_instance_id")
                if instance_id is not None and not isinstance(instance_id, str):
                    self.invalid_samples += 1
                    return None
                if instance_id != self._agent_instance_id:
                    if self._agent_instance_id is not None:
                        self.agent_restarts += 1
                        self._python.clear()
                    self._agent.clear()
                    self._agent_instance_id = instance_id
            candidate_key = "ts" if own is self._python else "timestamp"
            candidates = []
            for index, candidate in enumerate(other):
                try:
                    candidate_ts = float(candidate[candidate_key])
                except (KeyError, TypeError, ValueError, OverflowError):
                    continue
                if math.isfinite(candidate_ts):
                    candidates.append((abs(timestamp - candidate_ts), index, candidate))
            if candidates:
                delta, index, match = min(candidates, key=lambda item: item[0])
                if delta <= self.tolerance_seconds:
                    del other[index]
                    python_row, agent_row = (row, match) if own is self._python else (match, row)
                    try:
                        metric_deltas = {
                            key: float(python_row[key]) - float(agent_row[key])
                            for key in (
                                "cpu_percent",
                                "mem_percent",
                                "net_packets_sent_per_s",
                                "net_packets_recv_per_s",
                                "net_bytes_sent_per_s",
                                "net_bytes_recv_per_s",
                            )
                            if key in python_row and key in agent_row
                        }
                        agent_features = agent_row.get("host_features", {})
                        feature_order = agent_row.get("feature_order", ())
                        sample_skips = set(agent_row.get("skipped_features", ()))
                        skipped_features = list(agent_row.get("unavailable_features", ()))
                        agent_metric_names = set(agent_features) | {
                            "cpu_percent",
                            "mem_percent",
                            "net_packets_sent_per_s",
                            "net_packets_recv_per_s",
                            "net_bytes_sent_per_s",
                            "net_bytes_recv_per_s",
                        }
                        for key in feature_order:
                            rust_value = agent_features.get(key)
                            if key in sample_skips or rust_value is None or key not in python_row:
                                if key not in skipped_features:
                                    skipped_features.append(key)
                                continue
                            metric_deltas[key] = float(python_row[key]) - float(rust_value)
                        for key, value in python_row.items():
                            if (
                                key != "timestamp"
                                and not key.startswith("_")
                                and key not in agent_metric_names
                                and isinstance(value, (int, float))
                            ):
                                skipped_features.append(key)
                    except (TypeError, ValueError, OverflowError):
                        return None
                    result = {
                        "matched": True,
                        "python_ts": float(python_row["timestamp"]),
                        "agent_ts": float(agent_row["ts"]),
                        "skew_seconds": float(agent_row["ts"]) - float(python_row["timestamp"]),
                        "deltas": metric_deltas,
                        "skipped_features": skipped_features,
                    }
                    self._matches.append(result)
                    self.match_count += 1
                    if metric_deltas:
                        self.comparable_pairs += 1
                    else:
                        self.incomplete_pairs += 1
                    for key in metric_deltas:
                        self.compared_fields[key] = self.compared_fields.get(key, 0) + 1
                    for key in skipped_features:
                        self.skipped_feature_counts[key] = self.skipped_feature_counts.get(key, 0) + 1
                    return result
            if len(own) == self._capacity:
                if own is self._python:
                    self.dropped_python += 1
                else:
                    self.dropped_agent += 1
            pending = dict(row)
            pending["_received_monotonic"] = now_monotonic
            own.append(pending)
        return None

    def _expire_pending(self, queue: deque[dict[str, Any]], source: str, now: float) -> None:
        while queue and now - queue[0].get("_received_monotonic", now) > self._pending_ttl_seconds:
            queue.popleft()
            if source == "python":
                self.expired_python += 1
            else:
                self.expired_agent += 1


def record_python_sample(
    shadow: MetricsShadow | None,
    row: dict[str, Any],
    on_match=None,
) -> dict[str, Any] | None:
    """Compare a collector row without mutating the row used by CSV/ML paths."""
    if shadow is None:
        return None
    matched = shadow.add_python(row)
    if matched is not None and on_match is not None:
        on_match(matched)
    return matched
