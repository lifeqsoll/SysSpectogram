"""HMAC-SHA256 auth for agent -> guard critical alerts."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
from pathlib import Path
from typing import Any

CRITICAL_RULES = frozenset(
    {
        "agent_kirk_module_hide",
        "agent_kirk_pid_hide",
        "agent_kirk_symbol_drift",
        "agent_kirk_ima_mismatch",
        "agent_kirk_guard_down",
        "agent_kirk_agent_down",
        "agent_kirk_clean_shutdown",
        "agent_unexpected_root",
    }
)


def ensure_secret(path: Path) -> str:
    path = Path(path)
    if path.exists():
        raw = path.read_text(encoding="utf-8").strip()
        if raw:
            return raw
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = secrets.token_hex(32)
    path.write_text(raw + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return raw


def load_secret(path: Path | None = None, env: str = "SYSSPECTOGRAM_AGENT_HMAC") -> str | None:
    env_v = (os.environ.get(env) or "").strip()
    if env_v:
        return env_v
    if path and Path(path).exists():
        raw = Path(path).read_text(encoding="utf-8").strip()
        return raw or None
    return None


def canonical_payload(obj: dict[str, Any]) -> str:
    rule = str(obj.get("rule_id") or "")
    sev = str(obj.get("severity") or "")
    ts = float(obj.get("ts") or 0.0)
    pid = obj.get("pid")
    pid_s = "" if pid is None else str(int(pid))
    path = str(obj.get("path") or "")[:256]
    msg = str(obj.get("message") or "")[:256]
    event_id = obj.get("event_id")
    source = obj.get("source")
    source_quality = obj.get("source_quality")
    timestamp_source = obj.get("timestamp_source")
    if (
        event_id is not None
        or source is not None
        or source_quality is not None
        or timestamp_source is not None
    ):
        return (
            f"v2|{rule}|{sev}|{ts:.3f}|{pid_s}|{path}|{msg}|"
            f"{str(event_id or '')[:128]}|{str(source or '')[:64]}|{str(source_quality or '')[:64]}|"
            f"{str(timestamp_source or '')[:64]}"
        )
    return f"v1|{rule}|{sev}|{ts:.3f}|{pid_s}|{path}|{msg}"


def sign(secret: str, obj: dict[str, Any]) -> str:
    dig = hmac.new(
        secret.encode("utf-8"),
        canonical_payload(obj).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return dig


# Recent nonces for critical alerts (optional field). Process-local anti-replay.
_SEEN_NONCES: dict[str, float] = {}
_NONCE_MAX = 4096
_NONCE_LOCK = threading.Lock()


def verify(secret: str, obj: dict[str, Any], *, max_skew_sec: float = 60.0) -> bool:
    has_provenance = any(
        obj.get(key) is not None
        for key in ("event_id", "source", "source_quality", "timestamp_source")
    )
    signature_key = "hmac_v2" if has_provenance else "hmac"
    got = str(obj.get(signature_key) or "").strip().lower()
    if not got or len(got) != 64:
        return False
    try:
        ts = float(obj.get("ts") or 0.0)
    except (TypeError, ValueError):
        return False
    import time

    now = time.time()
    if abs(now - ts) > max_skew_sec:
        return False
    nonce = str(obj.get("nonce") or "").strip()
    if nonce and (len(nonce) > 128 or not nonce.isascii()):
        return False
    expect = sign(secret, obj)
    if not hmac.compare_digest(expect, got):
        return False
    if nonce:
        # Only authenticated values enter the replay cache. Keep insertion
        # atomic and bounded even when a trusted sender rotates nonces quickly.
        with _NONCE_LOCK:
            cutoff = now - max_skew_sec * 2
            for key, seen_at in list(_SEEN_NONCES.items()):
                if seen_at < cutoff:
                    _SEEN_NONCES.pop(key, None)
            if nonce in _SEEN_NONCES:
                return False
            if len(_SEEN_NONCES) >= _NONCE_MAX:
                oldest = min(_SEEN_NONCES, key=_SEEN_NONCES.__getitem__)
                _SEEN_NONCES.pop(oldest, None)
            _SEEN_NONCES[nonce] = now
    return True


def needs_hmac(rule_id: str) -> bool:
    return str(rule_id) in CRITICAL_RULES
