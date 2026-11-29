from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from sysspectogram.response.tokens import TokenStore
from sysspectogram.telegram_agent_settings import AgentTelegramSettings
from sysspectogram.telegram_bot import TelegramBot


def _bot(tmp_path: Path, *, unlocked: bool = True):
    client = MagicMock()
    client.configured = True
    client.chat_id = "123"
    paths = {
        name: tmp_path / f"{name}.jsonl" for name in ("agent", "perimeter", "alerts")
    }
    settings = AgentTelegramSettings.load(
        tmp_path / "state" / "agent_runtime.json", 0.65
    )
    bot = TelegramBot(
        client,
        host_id="host",
        tokens=TokenStore(secret="test"),
        require_console_unlock=not unlocked,
        agent_settings=settings,
        log_paths=paths,
        tg_cfg={"notify": {"groups": {"agent_ebpf": True}}},
    )
    bot.unlock._unlocked = unlocked
    return bot, client, settings, paths


def _callback(data: str):
    return {
        "id": "callback-1",
        "data": data,
        "message": {"chat": {"id": 123, "type": "private"}},
        "from": {"id": 123},
    }


def test_agent_alert_adds_english_context_log_and_journal_buttons(tmp_path: Path):
    bot, client, _settings, _paths = _bot(tmp_path)
    alert = SimpleNamespace(
        rule_id="agent_ebpf_openat",
        severity="medium",
        message="openat pid=42 uid=0 path=/var/tmp/etilqs_x",
        ts=1_700_000_000,
        pid=42,
        ppid=9,
        comm="python",
        path="/var/tmp/etilqs_x",
        event_id="event-123",
        extras={"agent_score": 0.67},
    )

    bot.send_agent_alert(alert)

    markup = client.send_message.call_args.kwargs["reply_markup"]
    labels = {button["text"] for row in markup["inline_keyboard"] for button in row}
    assert {"Explain", "Agent log", "System journal"} <= labels
    assert all(
        button["text"].isascii() for row in markup["inline_keyboard"] for button in row
    )


def test_agent_log_callback_sends_correlated_jsonl_excerpt(tmp_path: Path):
    bot, client, _settings, paths = _bot(tmp_path)
    paths["agent"].write_text(
        json.dumps(
            {
                "ts": 1_700_000_000,
                "event_id": "event-123",
                "rule_id": "agent_ebpf_openat",
                "pid": 42,
                "comm": "python",
                "path": "/var/tmp/etilqs_x",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    alert = SimpleNamespace(
        rule_id="agent_ebpf_openat",
        severity="medium",
        message="openat",
        ts=1_700_000_000,
        pid=42,
        ppid=9,
        comm="python",
        path="/var/tmp/etilqs_x",
        event_id="event-123",
        extras={},
    )
    bot.send_agent_alert(alert)
    markup = client.send_message.call_args.kwargs["reply_markup"]
    token = next(
        button["callback_data"]
        for row in markup["inline_keyboard"]
        for button in row
        if button["text"] == "Agent log"
    )

    bot.handle_callback(_callback("view|" + token.split("|", 1)[1]))

    sent = client.send_message.call_args.args[0]
    assert "Agent event log" in sent
    assert "event-123" in sent or "agent_ebpf_openat" in sent
    explain_token = next(
        button["callback_data"]
        for row in markup["inline_keyboard"]
        for button in row
        if button["text"] == "Explain"
    )
    bot.handle_callback(_callback("view|" + explain_token.split("|", 1)[1]))
    assert "SQLite temporary-file prefix" in client.send_message.call_args.args[0]


def test_system_journal_callback_is_event_scoped_and_locked_callbacks_are_refused(
    tmp_path: Path, monkeypatch
):
    from sysspectogram import telegram_logs

    bot, client, _settings, _paths = _bot(tmp_path)
    monkeypatch.setattr(
        telegram_logs, "journal_for_pid", lambda pid, ts: f"journal PID={pid} time={ts}"
    )
    alert = SimpleNamespace(
        rule_id="agent_ebpf_openat",
        severity="medium",
        message="openat",
        ts=1_700_000_000,
        pid=42,
        ppid=9,
        comm="python",
        path="/var/tmp/x",
        event_id="evt",
        extras={},
    )
    bot.send_agent_alert(alert)
    markup = client.send_message.call_args.kwargs["reply_markup"]
    token = next(
        button["callback_data"]
        for row in markup["inline_keyboard"]
        for button in row
        if button["text"] == "System journal"
    )
    bot.handle_callback(_callback("view|" + token.split("|", 1)[1]))
    assert "journal PID=42" in client.send_message.call_args.args[0]

    locked, locked_client, _settings, _paths = _bot(tmp_path / "locked", unlocked=False)
    locked.handle_callback(_callback("view|" + token.split("|", 1)[1]))
    assert "LOCKED" in locked_client.send_message.call_args.args[0]
    assert "journal PID" not in locked_client.send_message.call_args.args[0]


def test_agent_threshold_command_and_callback_update_persisted_value(tmp_path: Path):
    bot, client, settings, _paths = _bot(tmp_path)

    bot.handle_command("/agent", "123")
    markup = client.send_message.call_args.kwargs["reply_markup"]
    assert "0.65" in client.send_message.call_args.args[0]
    plus = next(
        button["callback_data"]
        for row in markup["inline_keyboard"]
        for button in row
        if button["text"] == "+ 0.05"
    )

    bot.handle_callback(_callback(plus))

    assert settings.threshold == 0.70
    assert "0.70" in client.send_message.call_args.args[0]
    assert AgentTelegramSettings.load(settings.path, 0.65).threshold == 0.70


def test_logs_and_analytics_commands_validate_bounds_and_report_summary(tmp_path: Path):
    bot, client, _settings, paths = _bot(tmp_path)
    paths["agent"].write_text(
        json.dumps(
            {
                "ts": 1_700_000_000,
                "rule_id": "agent_ebpf_openat",
                "severity": "medium",
                "comm": "python",
                "pid": 42,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    bot.handle_command("/logs agent 1", "123")
    assert "agent_ebpf_openat" in client.send_message.call_args.args[0]
    bot.handle_command("/analytics 24", "123")
    assert "Log analytics" in client.send_message.call_args.args[0]
    bot.handle_command("/analytics 999", "123")
    assert "1..168" in client.send_message.call_args.args[0]
