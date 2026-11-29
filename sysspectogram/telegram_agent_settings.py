"""Runtime controls for routine agent notifications sent to Telegram."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path

MIN_SCORE_THRESHOLD = 0.30
MAX_SCORE_THRESHOLD = 0.95
SCORE_THRESHOLD_STEP = 0.05


def _quantize(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("score threshold must be finite")
    clamped = min(max(value, MIN_SCORE_THRESHOLD), MAX_SCORE_THRESHOLD)
    steps = math.floor((clamped - MIN_SCORE_THRESHOLD) / SCORE_THRESHOLD_STEP + 0.5)
    return round(MIN_SCORE_THRESHOLD + steps * SCORE_THRESHOLD_STEP, 2)


@dataclass
class AgentTelegramSettings:
    """Live score gate, persisted atomically with owner-only file permissions."""

    path: Path
    threshold: float

    @classmethod
    def load(cls, path: Path, default_threshold: float) -> AgentTelegramSettings:
        chosen = _quantize(float(default_threshold))
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            return cls(path=path, threshold=chosen)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            value = float(data["score_threshold"]) if isinstance(data, dict) else chosen
            chosen = _quantize(value)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            json.JSONDecodeError,
            OverflowError,
        ):
            pass
        return cls(path=path, threshold=chosen)

    def adjust(self, delta_steps: int) -> float:
        try:
            steps = max(-100, min(int(delta_steps), 100))
        except (TypeError, ValueError, OverflowError):
            steps = 0
        next_threshold = _quantize(self.threshold + steps * SCORE_THRESHOLD_STEP)
        from sysspectogram.secret_file import write_secret_file

        write_secret_file(
            self.path,
            json.dumps({"score_threshold": next_threshold}, separators=(",", ":")),
        )
        self.threshold = next_threshold
        return self.threshold

    def render(self) -> str:
        return (
            f"Agent Telegram score threshold: {self.threshold:.2f}\n"
            "Lower values send more routine agent alerts; higher values send fewer.\n"
            "This changes Telegram notification gating only, not detection or automatic responses."
        )
