from __future__ import annotations

import hashlib
import hmac
import json
import time

from sysspectogram.web.actions import WebControllers
from sysspectogram.web.auth import validate_webapp_init_data
from sysspectogram.web.bus import LiveAlert, LiveBus
from sysspectogram.response.actions import NftBackend


def test_web_action_dry_ban():
    bus = LiveBus()
    nft = NftBackend()
    ctl = WebControllers(bus=bus, nft=nft, watcher=None, dry_run=True)
    out = ctl.run("ban", {"ip": "203.0.113.9", "ttl": 60})
    assert out["ok"] is True
    assert "dry-run" in str(out["result"]).lower() or "ban" in str(out["result"]).lower()
    assert bus.alerts[0].kind == "action"


def test_web_action_null_ttl_is_finite_and_explicit_permanent_is_supported():
    bus = LiveBus()
    ctl = WebControllers(bus=bus, nft=NftBackend(), watcher=None, dry_run=True)

    out = ctl.run("ban", {"ip": "203.0.113.9", "ttl": None})

    assert out["ok"] is True
    assert "permanent" not in str(out["result"])
    perm = ctl.run("ban", {"ip": "203.0.113.10", "permanent": True})
    assert perm["ok"] is True
    assert "permanent" in str(perm["result"])


def test_web_action_gated_by_unlock():
    bus = LiveBus()
    nft = NftBackend()
    unlocked = {"ok": False}
    ctl = WebControllers(
        bus=bus,
        nft=nft,
        watcher=None,
        dry_run=True,
        unlock_ok=lambda: unlocked["ok"],
    )
    locked = ctl.run("ban", {"ip": "203.0.113.9", "ttl": 60})
    assert locked["ok"] is False
    assert "LOCKED" in locked["error"]
    assert locked["status"]["control_unlocked"] is False
    unlocked["ok"] = True
    opened = ctl.run("ban", {"ip": "203.0.113.9", "ttl": 60})
    assert opened["ok"] is True
    assert opened["status"]["control_unlocked"] is True
    # process list refresh stays available while locked
    unlocked["ok"] = False
    refresh = ctl.run("refresh_processes", {})
    assert refresh["ok"] is True


def test_allow_local_unauth_disabled_with_public_url():
    from sysspectogram.web.server import WebAppState

    bus = LiveBus()
    app = WebAppState(
        bus,
        bot_token="t",
        allowed_chat_id="1",
        public_url="https://example.loca.lt",
        bind_host="127.0.0.1",
    )
    assert app.allow_local_unauth("127.0.0.1") is False
    local = WebAppState(
        bus,
        bot_token="t",
        allowed_chat_id="1",
        public_url=None,
        bind_host="127.0.0.1",
    )
    assert local.allow_local_unauth("127.0.0.1") is True


def test_live_bus_snapshot():
    bus = LiveBus(window=5)
    bus.set_host("h1", 0.7, True)
    bus.push_sample(cpu=10, mem=20, net=30, score=0.2)
    bus.push_alert(LiveAlert(ts=time.time(), severity="high", title="t", body="b"))
    snap = bus.snapshot()
    assert snap["host_id"] == "h1"
    assert snap["cpu"][-1] == 10
    assert snap["alerts"][0]["title"] == "t"


def test_live_bus_exposes_agent_telemetry_runtime_diagnostics():
    bus = LiveBus()
    bus.set_agent_runtime(
        enabled=True,
        last_sample_ts=100.0,
        received=12,
        invalid=2,
        rate_limited=3,
        shadow_enabled=True,
        sample_interval_ms=1000.0,
        callback_ms=2.5,
        shadow={
            "matches": 8,
            "comparable": 7,
            "incomplete": 1,
            "expired": 2,
            "dropped": 1,
        },
    )
    diagnostics = bus.snapshot(now=105.0)["agent_metrics"]
    assert diagnostics == {
        "enabled": True,
        "status": "stale",
        "last_sample_ts": 100.0,
        "age_seconds": 5.0,
        "received": 12,
        "invalid": 2,
        "rate_limited": 3,
        "shadow_enabled": True,
        "sample_interval_ms": 1000.0,
        "callback_ms": 2.5,
        "shadow": {
            "matches": 8,
            "comparable": 7,
            "incomplete": 1,
            "expired": 2,
            "dropped": 1,
        },
    }


def test_validate_webapp_init_data_roundtrip():
    bot_token = "123456:ABC-DEF"
    user = json.dumps({"id": 42, "first_name": "T"}, separators=(",", ":"))
    auth_date = str(int(time.time()))
    pairs = {"auth_date": auth_date, "user": user}
    data_check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    digest = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
    init_data = f"auth_date={auth_date}&user={user}&hash={digest}"
    # parse_qsl will decode; user needs URL encoding for special chars — use quote
    from urllib.parse import quote

    init_data = f"auth_date={auth_date}&user={quote(user)}&hash={digest}"
    parsed = validate_webapp_init_data(init_data, bot_token)
    assert parsed is not None
    assert parsed["user"]["id"] == 42
    assert validate_webapp_init_data(init_data, "wrong") is None
