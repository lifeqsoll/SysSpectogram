"""Ban via sysspectogram-helper unix socket (F-02). Same string API as NftBackend.ban_ip."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any


DEFAULT_HELPER_SOCK = "/run/sysspectogram/helper.sock"


def helper_socket_path() -> Path:
    return Path(os.environ.get("SYSSPECTOGRAM_HELPER_SOCKET", DEFAULT_HELPER_SOCK))


def helper_available(path: Path | None = None) -> bool:
    p = path or helper_socket_path()
    try:
        return p.is_socket()
    except OSError:
        return False


class HelperBanBackend:
    """Talk ban.add/del/list/selftest to the root helper (group-authorized)."""

    def __init__(
        self,
        *,
        socket_path: Path | str | None = None,
        never_ban_cidrs: list[str] | None = None,
        timeout_sec: float = 5.0,
        allow_private_bans: bool = False,
    ) -> None:
        self.socket_path = Path(socket_path) if socket_path else helper_socket_path()
        self.never_ban_cidrs = list(never_ban_cidrs or [])
        self.timeout_sec = float(timeout_sec)
        self.allow_private_bans = bool(allow_private_bans)
        self.bans: dict[str, Any] = {}

    def is_never_ban(self, ip: str) -> bool:
        from sysspectogram.response.actions import NftBackend

        return NftBackend(never_ban_cidrs=self.never_ban_cidrs).is_never_ban(ip)

    def _call(self, op: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        req = json.dumps({"op": op, "args": args or {}}, separators=(",", ":")) + "\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout_sec)
            sock.connect(str(self.socket_path))
            sock.sendall(req.encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                buf = sock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
                if b"\n" in buf:
                    break
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            return {"ok": False, "message": "empty helper reply"}
        try:
            return json.loads(raw.splitlines()[0])
        except json.JSONDecodeError as exc:
            return {"ok": False, "message": f"bad helper json: {exc}"}

    def ban_ip(
        self,
        ip: str,
        ttl_sec: float | None = 3600.0,
        dry_run: bool = False,
        *,
        allow_active_ssh: bool = False,
        permanent: bool = False,
    ) -> str:
        from sysspectogram.net_ip import parse_ban_target

        try:
            ip = parse_ban_target(ip, allow_private=self.allow_private_bans)
        except ValueError as exc:
            return f"refuse ban: {exc}"
        if self.is_never_ban(ip):
            return f"never_ban skip {ip}"
        force = bool(getattr(self, "_force_ban", False))
        if not force:
            from sysspectogram.response.protect import is_protected

            reason = is_protected(
                ip,
                never_ban_cidrs=self.never_ban_cidrs,
                allow_private_bans=self.allow_private_bans,
                protect_ssh_sessions=not allow_active_ssh,
            )
            if reason:
                return f"protected skip {ip} ({reason})"
        ttl = None if permanent else (3600 if ttl_sec is None else int(ttl_sec))
        if dry_run:
            return (
                f"dry-run ban {ip} ttl={ttl} backend=helper"
                if ttl is not None
                else f"dry-run ban {ip} permanent backend=helper"
            )
        reply = self._call(
            "ban.add",
            {
                "ip": ip,
                "ttl_sec": ttl,
                "permanent": permanent,
                "reason": "manual" if allow_active_ssh else "guard",
                "allow_active_ssh": allow_active_ssh,
            },
        )
        if not reply.get("ok"):
            return f"nft failed: {reply.get('message') or 'helper error'}"
        data = reply.get("data") or {}
        effective_ttl = data.get("ttl_sec", ttl)
        return (
            f"banned {ip} ttl={effective_ttl} backend=helper"
            if effective_ttl is not None
            else f"banned {ip} permanent backend=helper"
        )

    def unban_ip(self, ip: str, dry_run: bool = False) -> str:
        from sysspectogram.net_ip import parse_ban_target

        try:
            ip = parse_ban_target(ip, allow_private=True)
        except ValueError as exc:
            return f"refuse unban: {exc}"
        if dry_run:
            return f"dry-run unban {ip}"
        reply = self._call("ban.del", {"ip": ip})
        if not reply.get("ok"):
            return f"nft unban failed: {reply.get('message') or 'helper error'}"
        return f"unbanned {ip} backend=helper"

    def list_bans(self) -> list[Any]:
        """Best-effort list; prefer :meth:`list_bans_result` when empty must not look like success."""
        out = self.list_bans_result()
        return list(out.get("ips") or []) if out.get("ok") else []

    def list_bans_result(self) -> dict[str, Any]:
        reply = self._call("ban.list", {})
        if not reply.get("ok"):
            return {
                "ok": False,
                "ips": [],
                "error": str(reply.get("message") or "helper ban.list failed"),
            }
        data = reply.get("data") or {}
        return {"ok": True, "ips": list(data.get("ips") or []), "source": "helper"}

    def selftest(self) -> str:
        reply = self._call("ban.selftest", {})
        if not reply.get("ok"):
            return f"helper selftest failed: {reply.get('message')}"
        detail = (reply.get("data") or {}).get("detail") or "ok"
        return str(detail)


def select_ban_backend(
    *,
    never_ban_cidrs: list[str] | None = None,
    config: dict | None = None,
    allow_private_bans: bool | None = None,
):
    """Root → NftBackend; else helper socket → HelperBanBackend; else NoneBackend."""
    from sysspectogram.response.actions import backend_from_config, NftBackend

    if config is not None:
        if os.geteuid() == 0:
            return backend_from_config(config)
        resp = dict(config.get("response") or {})
        never = list(never_ban_cidrs or [str(x) for x in (resp.get("never_ban_cidrs") or [])])
        allow = (
            bool(allow_private_bans)
            if allow_private_bans is not None
            else bool(resp.get("allow_private_bans", False))
        )
        if helper_available():
            return HelperBanBackend(never_ban_cidrs=never, allow_private_bans=allow)
        return NoneBanBackend()

    never = list(never_ban_cidrs or [])
    allow = bool(allow_private_bans) if allow_private_bans is not None else False
    if os.geteuid() == 0:
        return NftBackend(never_ban_cidrs=never, allow_private_bans=allow)
    if helper_available():
        return HelperBanBackend(never_ban_cidrs=never, allow_private_bans=allow)
    return NoneBanBackend()


class NoneBanBackend:
    """Honest failure when neither root nor helper is available (F-02)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.bans: dict[str, Any] = {}
        self.never_ban_cidrs: list[str] = []

    def is_never_ban(self, ip: str) -> bool:
        return False

    def ban_ip(
        self, ip: str, ttl_sec: float | None = 3600.0, dry_run: bool = False,
        *, allow_active_ssh: bool = False, permanent: bool = False,
    ) -> str:
        if dry_run:
            return f"dry-run ban {ip} ttl={ttl_sec} backend=none"
        return "nft failed: no privileges (install helper and join group sysspectogram)"

    def unban_ip(self, ip: str, dry_run: bool = False) -> str:
        if dry_run:
            return f"dry-run unban {ip}"
        return "nft unban failed: no privileges (install helper)"

    def list_bans(self) -> list[Any]:
        return []

    def list_bans_result(self) -> dict[str, Any]:
        return {
            "ok": False,
            "ips": [],
            "error": "no privileges (install helper and join group sysspectogram)",
            "hint": "sudo bash scripts/install-helper-from-release.sh <TAG> "
            "&& usermod -aG sysspectogram $USER; re-login",
        }

    def selftest(self) -> str:
        return "no privileges (run helper install)"
