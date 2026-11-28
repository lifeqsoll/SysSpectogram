from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class LiveAlert:
    ts: float
    severity: str
    title: str
    body: str
    rule_id: str | None = None
    kind: str = "host"
    score: float | None = None
    extras: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LiveBus:
    """Thread-safe ring buffers for the live web dashboard."""

    def __init__(self, window: int = 60, max_alerts: int = 40) -> None:
        self.window = window
        self._lock = threading.Lock()
        self.host_id = "host"
        self.threshold = 0.5
        self.score = 0.0
        self.cnn = 0.0
        self.iforest = 0.0
        self.agent_score = 0.0
        self.risk = 0.0
        self.is_anomaly = False
        self.pattern = "idle"
        self.load_profile = "lite"
        self.cpu: deque[float] = deque(maxlen=window)
        self.mem: deque[float] = deque(maxlen=window)
        self.net: deque[float] = deque(maxlen=window)
        self.alerts: deque[LiveAlert] = deque(maxlen=max_alerts)
        self.started = time.time()
        self.model_loaded = False
        self.quiet = False
        self.lockdown = False
        self.processes: list[dict[str, Any]] = []
        self.kirk_trust: str = "best-effort"
        self.kirk_isolated: bool = False
        self.kirk_details: list[str] = []
        self.agent_metrics: dict[str, Any] = {
            "enabled": False,
            "last_sample_ts": None,
            "received": 0,
            "invalid": 0,
            "rate_limited": 0,
            "shadow_enabled": False,
            "sample_interval_ms": None,
            "callback_ms": None,
            "stale_after_seconds": 3.0,
            "shadow": {},
        }

    def set_kirk(
        self,
        *,
        trust: str | None = None,
        isolated: bool | None = None,
        details: list[str] | None = None,
    ) -> None:
        with self._lock:
            if trust is not None:
                self.kirk_trust = str(trust)
            if isolated is not None:
                self.kirk_isolated = bool(isolated)
            if details is not None:
                self.kirk_details = list(details)[:8]

    def set_host(self, host_id: str, threshold: float, model_loaded: bool) -> None:
        with self._lock:
            self.host_id = host_id
            self.threshold = threshold
            self.model_loaded = model_loaded

    def set_processes(self, procs: list[dict[str, Any]]) -> None:
        with self._lock:
            self.processes = list(procs[:12])

    def set_agent_runtime(
        self,
        *,
        enabled: bool,
        last_sample_ts: float | None,
        received: int,
        invalid: int,
        rate_limited: int = 0,
        shadow_enabled: bool = False,
        sample_interval_ms: float | None,
        callback_ms: float | None,
        shadow: dict[str, int],
        stale_after_seconds: float = 3.0,
    ) -> None:
        with self._lock:
            self.agent_metrics = {
                "enabled": bool(enabled),
                "last_sample_ts": last_sample_ts,
                "received": max(0, int(received)),
                "invalid": max(0, int(invalid)),
                "rate_limited": max(0, int(rate_limited)),
                "shadow_enabled": bool(shadow_enabled),
                "sample_interval_ms": sample_interval_ms,
                "callback_ms": callback_ms,
                "stale_after_seconds": max(0.1, float(stale_after_seconds)),
                "shadow": {str(k): max(0, int(v)) for k, v in shadow.items()},
            }

    def push_sample(
        self,
        *,
        cpu: float,
        mem: float,
        net: float,
        score: float | None = None,
        cnn: float | None = None,
        iforest: float | None = None,
        agent_score: float | None = None,
        risk: float | None = None,
        is_anomaly: bool | None = None,
        pattern: str | None = None,
        processes: list[dict[str, Any]] | None = None,
        load_profile: str | None = None,
    ) -> None:
        with self._lock:
            self.cpu.append(float(cpu))
            self.mem.append(float(mem))
            self.net.append(float(net))
            if score is not None:
                self.score = float(score)
            if cnn is not None:
                self.cnn = float(cnn)
            if iforest is not None:
                self.iforest = float(iforest)
            if agent_score is not None:
                self.agent_score = float(agent_score)
            if risk is not None:
                self.risk = float(risk)
            if is_anomaly is not None:
                self.is_anomaly = bool(is_anomaly)
            if pattern is not None:
                self.pattern = pattern
            if processes is not None:
                self.processes = list(processes[:12])
            if load_profile is not None:
                self.load_profile = load_profile

    def push_alert(self, alert: LiveAlert) -> None:
        with self._lock:
            self.alerts.appendleft(alert)

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            captured_at = time.time() if now is None else float(now)
            agent_metrics = dict(self.agent_metrics)
            last_sample_ts = agent_metrics["last_sample_ts"]
            age = max(0.0, captured_at - float(last_sample_ts)) if last_sample_ts is not None else None
            if not agent_metrics["enabled"]:
                agent_status = "disabled"
            elif age is None:
                agent_status = "awaiting"
            elif age > agent_metrics["stale_after_seconds"]:
                agent_status = "stale"
            else:
                agent_status = "healthy"
            agent_metrics["status"] = agent_status
            agent_metrics["age_seconds"] = age
            agent_metrics.pop("stale_after_seconds", None)
            return {
                "host_id": self.host_id,
                "threshold": self.threshold,
                "score": self.score,
                "cnn": self.cnn,
                "iforest": self.iforest,
                "agent_score": self.agent_score,
                "risk": self.risk,
                "is_anomaly": self.is_anomaly,
                "pattern": self.pattern,
                "model_loaded": self.model_loaded,
                "load_profile": self.load_profile,
                "quiet": self.quiet,
                "lockdown": self.lockdown,
                "uptime_s": int(time.time() - self.started),
                "cpu": list(self.cpu),
                "mem": list(self.mem),
                "net": list(self.net),
                "processes": list(self.processes),
                "alerts": [a.to_dict() for a in self.alerts],
                "kirk_trust": self.kirk_trust,
                "kirk_isolated": self.kirk_isolated,
                "kirk_details": list(self.kirk_details),
                "agent_metrics": agent_metrics,
                "ts": captured_at,
            }


# process-wide bus for guard ↔ web
GLOBAL_BUS = LiveBus()
