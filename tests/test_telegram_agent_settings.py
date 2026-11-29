from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from sysspectogram.telegram_agent_settings import AgentTelegramSettings


def test_load_uses_configured_default_and_adjust_persists(tmp_path: Path):
    path = tmp_path / "state" / "agent_runtime.json"
    settings = AgentTelegramSettings.load(path, default_threshold=0.65)

    assert settings.threshold == 0.65
    assert settings.adjust(1) == 0.70
    assert json.loads(path.read_text(encoding="utf-8"))["score_threshold"] == 0.70
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert AgentTelegramSettings.load(path, default_threshold=0.4).threshold == 0.70


def test_load_rejects_invalid_and_nonfinite_override(tmp_path: Path):
    path = tmp_path / "settings.json"
    path.write_text('{"score_threshold": NaN}', encoding="utf-8")

    settings = AgentTelegramSettings.load(path, default_threshold=0.65)

    assert settings.threshold == 0.65


def test_adjust_clamps_at_supported_bounds(tmp_path: Path):
    settings = AgentTelegramSettings.load(
        tmp_path / "settings.json", default_threshold=0.65
    )

    assert settings.adjust(-100) == 0.30
    assert settings.adjust(100) == 0.95


def test_load_quantizes_default_and_rejects_symlink_override(tmp_path: Path):
    target = tmp_path / "target.json"
    target.write_text('{"score_threshold": 0.9}', encoding="utf-8")
    link = tmp_path / "settings.json"
    link.symlink_to(target)

    settings = AgentTelegramSettings.load(link, default_threshold=0.673)

    assert settings.threshold == 0.65
    with pytest.raises(OSError, match="symlink"):
        settings.adjust(1)
    assert settings.threshold == 0.65
    assert json.loads(target.read_text(encoding="utf-8"))["score_threshold"] == 0.9
