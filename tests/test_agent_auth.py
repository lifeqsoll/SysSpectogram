"""HMAC agent auth tests."""

from __future__ import annotations

import time

from sysspectogram import agent_auth
from sysspectogram.agent_auth import canonical_payload, needs_hmac, sign, verify


def test_sign_verify_roundtrip():
    secret = "a" * 64
    obj = {
        "rule_id": "agent_kirk_module_hide",
        "severity": "critical",
        "ts": time.time(),
        "pid": 1,
        "path": "/evil.ko",
        "message": "hide",
    }
    obj["hmac"] = sign(secret, obj)
    assert verify(secret, obj)
    obj["message"] = "tampered"
    assert not verify(secret, obj)


def test_provenance_fields_are_authenticated_when_present():
    secret = "b" * 64
    obj = {
        "rule_id": "agent_kirk_module_hide",
        "severity": "critical",
        "ts": time.time(),
        "pid": 42,
        "path": "/evil.ko",
        "message": "hidden module",
        "event_id": "42-123456-1",
        "source": "procfs",
        "source_quality": "inferred",
        "timestamp_source": "agent_emit_time",
    }
    legacy = {
        key: value
        for key, value in obj.items()
        if key not in {"event_id", "source", "source_quality", "timestamp_source"}
    }
    obj["hmac"] = sign(secret, legacy)
    obj["hmac_v2"] = sign(secret, obj)
    assert canonical_payload(obj).startswith("v2|")
    assert verify(secret, obj)
    obj["event_id"] = "42-123456-2"
    assert not verify(secret, obj)
    obj["event_id"] = "42-123456-1"
    del obj["hmac_v2"]
    assert not verify(secret, obj)


def test_critical_rules():
    assert needs_hmac("agent_kirk_module_hide")
    assert needs_hmac("agent_unexpected_root")
    assert not needs_hmac("agent_ebpf_execve")


def test_canonical_stable():
    a = {"rule_id": "r", "severity": "high", "ts": 1.0, "pid": None, "path": "", "message": "m"}
    assert "v1|r|high|" in canonical_payload(a)
    a.update(
        {
            "ts": 1.23456,
            "event_id": "42-123456-1",
            "source": "procfs",
            "source_quality": "inferred",
            "timestamp_source": "agent_emit_time",
        }
    )
    assert canonical_payload(a) == "v2|r|high|1.235|||m|42-123456-1|procfs|inferred|agent_emit_time"


def test_invalid_hmac_cannot_poison_replay_nonce():
    agent_auth._SEEN_NONCES.clear()
    secret = "c" * 64
    obj = {
        "rule_id": "agent_kirk_module_hide",
        "severity": "critical",
        "ts": time.time(),
        "nonce": "attacker-selected",
    }
    obj["hmac"] = "0" * 64
    assert not verify(secret, obj)

    obj["hmac"] = sign(secret, obj)
    assert verify(secret, obj)
    assert not verify(secret, obj)


def test_authenticated_replay_cache_stays_bounded():
    agent_auth._SEEN_NONCES.clear()
    secret = "d" * 64
    now = time.time()
    agent_auth._SEEN_NONCES.update(
        {f"nonce-{index}": now for index in range(agent_auth._NONCE_MAX)}
    )
    obj = {
        "rule_id": "agent_kirk_module_hide",
        "severity": "critical",
        "ts": now,
        "nonce": "fresh-nonce",
    }
    obj["hmac"] = sign(secret, obj)
    assert verify(secret, obj)
    assert len(agent_auth._SEEN_NONCES) == agent_auth._NONCE_MAX
    assert "fresh-nonce" in agent_auth._SEEN_NONCES
