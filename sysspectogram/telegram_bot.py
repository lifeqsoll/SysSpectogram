from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

from sysspectogram.explain.templates import explain_host_anomaly, explain_perimeter
from sysspectogram.notify_telegram import TelegramClient
from sysspectogram.osint.recon import run_full_recon, save_report
from sysspectogram.perimeter.connections import listening_ports, snapshot_connections
from sysspectogram.perimeter.rules import Alert
from sysspectogram.perimeter.watcher import PerimeterWatcher
from sysspectogram.response.actions import NftBackend, kill_pid, read_proc_comm
from sysspectogram.response.tokens import TokenStore
from sysspectogram.alert_text import describe, is_unattributed
from sysspectogram.console_unlock import ConsoleUnlock


HELP_TEXT = """\
SysSpectogram TG control (allowlisted chat only)

Status:
/ping /help /menu /version /status /digest /last [n]
/labels             # process label rules (As normal/anomaly)
/dashboard          # open live Mini App (needs WEBAPP_URL)
/logs [agent|perimeter|alerts] [1..20]
/analytics [hours]  # recent log summary, 1..168 hours
/agent              # tune routine agent Telegram score threshold
/unlock <code>      # host pairing code (alphanumeric, ~5 min; then session stays open)
/lock               # re-lock control plane

Host audit (CLI audit):
/audit /processes /ports /rootkit /panel /score
/charts [cpu|mem|net|gpu|disk|disk_r|swap|all] [snap|15]

Perimeter / response:
/bans /ban <ip> [ttl_sec|perm]
/unban <ip> /allow <ip> /mute <ip> [sec]
/quiet on|off /lockdown /kirk_release
/notify [on|off|list|group <id> on|off|sev <level>]
/recon <ip> /labnmap <ip> /report

Load sims (lab only; telegram.allow_destructive_sims):
/simulate cpu|mem|disk|net|gpu [duration]
/collect [duration]   # short CSV sample, max 180s

Offline (paths relative to project):
/analyze <csv>        # needs --model on guard

Recipes:
/recipes

Destructive = inline YES/NO. No shell from phone.
New agent context controls, their buttons, and replies are in English.
train / build-dataset — terminal only (see /recipes).
"""

RECIPES_TEXT = """\
Best CLI recipes (run on host):

# 1) Full train pipeline (CPU anomalies)
python -m sysspectogram collect --out data/normal.csv --duration 1800
python -m sysspectogram simulate cpu --duration 900 --workers 8 &
python -m sysspectogram collect --out data/anomaly_cpu.csv --duration 900
python -m sysspectogram build-dataset \\
  --normal data/normal.csv --anomaly data/anomaly_cpu.csv \\
  --out dataset/real --window 60 --stride 5 --png
python -m sysspectogram train --dataset dataset/real --out artifacts/real --epochs 25

# 2) Live guard + Telegram (dry-run safe)
export TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=...
python -m sysspectogram guard --model artifacts/real_v3 \\
  --telegram --dry-run --jsonl-out reports/guard.jsonl

# 3) Production guard (real nft/kill after confirm)
python -m sysspectogram guard --model artifacts/real_v3 --telegram

# 4) Perimeter only
python -m sysspectogram watch-perimeter --duration 3600 \\
  --jsonl-out reports/perimeter.jsonl

# 5) OSINT pack
python -m sysspectogram recon 203.0.113.10
python -m sysspectogram lab-nmap 127.0.0.1 --lab

# 6) Offline CSV
python -m sysspectogram analyze --csv data/anomaly_cpu.csv \\
  --model artifacts/real_v3 --out reports/analyze.json

# 7) Audit snapshot
python -m sysspectogram audit report --out reports/audit.json
python -m sysspectogram audit rootkit

# 8) Sims
python -m sysspectogram simulate mem --duration 90 --mb 8192
python -m sysspectogram simulate net --duration 60 --rate 120
python -m sysspectogram simulate gpu --duration 60 --gpu-size 4096

# 9) systemd
# scripts/systemd/sysspectogram-guard.service
"""


def _btn(text: str, data: str) -> dict:
    return {"text": text, "callback_data": data[:64]}


def _markup(rows: list[list[dict]]) -> dict:
    return {"inline_keyboard": rows}


def parse_allowed_user_ids(tg_cfg: dict | None = None) -> set[str]:
    """User ids from telegram.allowed_user_ids and TELEGRAM_ALLOWED_USER_IDS."""
    raw = ""
    if isinstance(tg_cfg, dict):
        val = tg_cfg.get("allowed_user_ids")
        if isinstance(val, (list, tuple, set)):
            raw = ",".join(str(x) for x in val)
        elif val:
            raw = str(val)
    env = (os.environ.get("TELEGRAM_ALLOWED_USER_IDS") or "").strip()
    if env:
        raw = f"{raw},{env}" if raw else env
    return {x.strip() for x in raw.replace(";", ",").split(",") if x.strip()}


class TelegramBot:
    def __init__(
        self,
        client: TelegramClient,
        *,
        watcher: PerimeterWatcher | None = None,
        nft: NftBackend | None = None,
        tokens: TokenStore | None = None,
        host_id: str | None = None,
        dry_run: bool = False,
        recon_dir: Path | None = None,
        report_path: Path | None = None,
        model_dir: Path | None = None,
        project_root: Path | None = None,
        allow_destructive_sims: bool = False,
        lab_nmap_targets: list[str] | None = None,
        include_nmap: bool = False,
        webapp_url: str | None = None,
        require_console_unlock: bool = True,
        unlock_ttl_sec: float = 0.0,
        unlock: ConsoleUnlock | None = None,
        kirk_status: dict | None = None,
        response_mode: str | None = None,
        feedback: Any | None = None,
        learner: Any | None = None,
        audit: Any | None = None,
        widen_rules: str | bool | None = "comm_prefix",
        if_refit: bool = False,
        supply_chain: dict[str, Any] | None = None,
        lang: str = "en",
        allowed_user_ids: set[str] | list[str] | None = None,
        tg_cfg: dict | None = None,
        config: dict | None = None,
        agent_settings=None,
        log_paths: dict[str, Path] | None = None,
    ) -> None:
        self.client = client
        self.watcher = watcher
        self.config = dict(config or {})
        from sysspectogram.config import resolve_runtime_path
        from sysspectogram.telegram_agent_settings import AgentTelegramSettings

        agent_cfg = dict(self.config.get("agent") or {})
        if agent_settings is None:
            agent_settings = AgentTelegramSettings.load(
                resolve_runtime_path("state/agent_runtime.json"),
                float(agent_cfg.get("score_threshold", 0.65)),
            )
        self.agent_settings = agent_settings
        if log_paths is None:
            alert_cfg = dict(self.config.get("alerts") or {})
            alert_path = "reports/alerts.jsonl"
            for sink in alert_cfg.get("sinks") or ():
                if isinstance(sink, dict) and str(sink.get("type") or "") == "file":
                    alert_path = str(sink.get("path") or alert_path)
                    break
            per_cfg = dict(self.config.get("perimeter") or {})
            log_paths = {
                "agent": resolve_runtime_path(str(agent_cfg.get("jsonl") or "reports/agent.jsonl")),
                "perimeter": resolve_runtime_path(str(per_cfg.get("jsonl_out") or "reports/perimeter.jsonl")),
                "alerts": resolve_runtime_path(alert_path),
            }
        self.log_paths = {str(name): Path(path) for name, path in log_paths.items()}
        if nft is not None:
            self.nft = nft
        else:
            from sysspectogram.response.actions import backend_from_config

            self.nft = backend_from_config(config) if config is not None else NftBackend()
        self.tokens = tokens or TokenStore()
        self.host_id = host_id or (watcher.host_id if watcher else socket.gethostname())
        self.dry_run = dry_run
        self.recon_dir = recon_dir or Path("reports/recon")
        self.report_path = report_path
        self.model_dir = model_dir
        self.project_root = project_root or Path.cwd()
        self.allow_destructive_sims = allow_destructive_sims
        self.lab_nmap_targets = list(lab_nmap_targets or ["127.0.0.1", "::1"])
        self.include_nmap = include_nmap
        self.webapp_url = (webapp_url or "").rstrip("/") or None
        self.unlock = unlock or ConsoleUnlock(
            enabled=require_console_unlock,
            ttl_sec=float(unlock_ttl_sec),
        )
        self.require_console_unlock = self.unlock.enabled
        self.unlock_ttl_sec = self.unlock.ttl_sec
        self.kirk_status = kirk_status if kirk_status is not None else {}
        self.response_mode = response_mode or "observe"
        self.feedback = feedback
        self.learner = learner
        self.audit = audit
        self.widen_rules = widen_rules
        self.if_refit = bool(if_refit)
        self.supply_chain = dict(supply_chain or {})
        self.lang = "ru" if str(lang).lower() == "ru" else "en"
        if allowed_user_ids is not None:
            self.allowed_user_ids = {str(x).strip() for x in allowed_user_ids if str(x).strip()}
        else:
            self.allowed_user_ids = parse_allowed_user_ids(tg_cfg)
        self.last_host_window = None
        self.last_host_columns: list[str] | None = None
        self.last_host_score: float | None = None
        self._offset: int | None = None
        self._started = time.time()
        self._alert_count_day = 0
        self._digest_counts: dict[str, int] = {}
        self._busy = False
        self._if_refit_lock = False
        self.last_if_refit: dict | None = None
        from sysspectogram.config import resolve_runtime_path
        from sysspectogram.telegram_notify_prefs import NotifyPrefs

        notify_cfg = dict((tg_cfg or {}).get("notify") or {})
        prefs_path = resolve_runtime_path(
            str(notify_cfg.get("path") or "state/telegram_notify.json")
        )
        self.notify_prefs = NotifyPrefs.load(prefs_path, config=notify_cfg)

    def begin_console_unlock(self) -> str:
        return self.unlock.begin()

    def session_unlocked(self) -> bool:
        return self.unlock.unlocked()

    def try_unlock(self, code: str) -> bool:
        return self.unlock.try_unlock(code)

    def lock_session(self) -> str:
        return self.unlock.lock()

    @property
    def _unlock_code(self) -> str | None:
        return self.unlock.pending_code

    @property
    def _unlock_fails(self) -> list[float]:
        return list(self.unlock._fails)

    @property
    def _on_unlock_code(self) -> Any:
        return self.unlock.on_code

    @_on_unlock_code.setter
    def _on_unlock_code(self, cb: Any) -> None:
        self.unlock.on_code = cb

    def prefix(self, text: str) -> str:
        return f"[{self.host_id}]\n{text}"

    def allowed_chat(
        self,
        chat_id: Any,
        *,
        chat_type: str | None = None,
        from_user_id: Any = None,
    ) -> bool:
        if str(chat_id) != str(self.client.chat_id):
            return False
        # In groups/supergroups any member can hit the bot — require user allowlist.
        ctype = (chat_type or "").lower()
        if ctype in ("group", "supergroup"):
            allowed = self.allowed_user_ids
            if not allowed:
                return False
            return str(from_user_id or "") in allowed
        return True

    def _proc_feedback_payload(
        self,
        *,
        pid: int | None = None,
        comm: str | None = None,
        path: str | None = None,
        name: str | None = None,
        rule_id: str = "",
    ) -> dict[str, Any]:
        return {
            "pid": int(pid or 0),
            "comm": (comm or "")[:64],
            "path": (path or "")[:200],
            "name": (name or "")[:64],
            "rule": (rule_id or "")[:64],
        }

    def _proc_feedback_row(
        self,
        *,
        pid: int | None = None,
        comm: str | None = None,
        path: str | None = None,
        name: str | None = None,
        rule_id: str = "",
    ) -> list[dict]:
        base = self._proc_feedback_payload(
            pid=pid, comm=comm, path=path, name=name, rule_id=rule_id
        )
        if not (base["comm"] or base["path"] or base["name"]):
            return []
        tign = self.tokens.issue("ignore_proc", base)
        tbase = self.tokens.issue("baseline_proc", base)
        tanom = self.tokens.issue("anomaly_proc", base)
        return [
            _btn("Ignore proc", f"do|{tign}"),
            _btn("As normal", f"do|{tbase}"),
            _btn("As anomaly", f"do|{tanom}"),
            _btn("+ similar", f"do|{self.tokens.issue('widen_proc', {**base, 'kind': 'baseline'})}"),
        ]

    def _offer_anomaly_after(self, chat_id: Any, payload: dict) -> None:
        row = self._proc_feedback_row(
            pid=int(payload.get("pid") or 0) or None,
            comm=str(payload.get("comm") or payload.get("expect_comm") or "") or None,
            path=str(payload.get("path") or "") or None,
            name=str(payload.get("name") or "") or None,
            rule_id=str(payload.get("rule") or ""),
        )
        if not row:
            return
        # only As anomaly after kill/ban of a process
        tanom = self.tokens.issue(
            "anomaly_proc",
            self._proc_feedback_payload(
                pid=int(payload.get("pid") or 0) or None,
                comm=str(payload.get("comm") or payload.get("expect_comm") or "") or None,
                path=str(payload.get("path") or "") or None,
                name=str(payload.get("name") or "") or None,
                rule_id=str(payload.get("rule") or ""),
            ),
        )
        self.client.send_message(
            self.prefix(
                "Record this process as anomalous so similar ones keep triggering?"
            ),
            chat_id=chat_id,
            reply_markup=_markup([[_btn("As anomaly", f"do|{tanom}")]]),
        )

    def alert_keyboard(self, alert: Alert) -> dict:
        ip = alert.ip or ""
        port = alert.port
        rows: list[list[dict]] = []
        if ip:
            t1h = self.tokens.issue("ban", {"ip": ip, "ttl": 3600})
            t24 = self.tokens.issue("ban", {"ip": ip, "ttl": 86400})
            tperm = self.tokens.issue("ban", {"ip": ip, "ttl": None, "permanent": True})
            rows.append(
                [
                    _btn("Ban 1h", f"ask|{t1h}"),
                    _btn("Ban 24h", f"ask|{t24}"),
                    _btn("Ban perm", f"ask|{tperm}"),
                ]
            )
            tallow = self.tokens.issue("allow", {"ip": ip})
            tmute = self.tokens.issue("mute", {"ip": ip, "ttl": 3600})
            trecon = self.tokens.issue("recon", {"ip": ip})
            rows.append(
                [
                    _btn("Allowlist", f"ask|{tallow}"),
                    _btn("Mute 1h", f"do|{tmute}"),
                    _btn("Refresh recon", f"do|{trecon}"),
                ]
            )
        if port:
            public = set()
            if self.watcher is not None:
                public = set(getattr(self.watcher.engine, "public_ports", ()) or ())
            if int(port) in public:
                # Shielding a public service port takes the site offline for everyone.
                tsh = self.tokens.issue(
                    "shield",
                    {"port": int(port), "ttl": 3600, "public_confirm": True},
                )
                rows.append(
                    [_btn(f"Shield :{port} (site offline!)", f"ask|{tsh}")]
                )
            else:
                tsh = self.tokens.issue("shield", {"port": port, "ttl": 3600})
                rows.append([_btn(f"Shield :{port}", f"ask|{tsh}")])
        extras = alert.extras or {}
        pid = extras.get("pid")
        comm = extras.get("comm") or extras.get("process")
        path = extras.get("path")
        if pid:
            expect = read_proc_comm(int(pid))
            payload = {"pid": int(pid)}
            if expect:
                payload["expect_comm"] = expect
            if comm:
                payload["comm"] = str(comm)
            if path:
                payload["path"] = str(path)
            tkill = self.tokens.issue("kill", payload)
            rows.append([_btn(f"Kill PID {pid}", f"ask|{tkill}")])
        fb = self._proc_feedback_row(
            pid=int(pid) if pid else None,
            comm=str(comm) if comm else None,
            path=str(path) if path else None,
            rule_id=str(alert.rule_id),
        )
        if fb:
            rows.append(fb)
        tign = self.tokens.issue("ignore", {"ip": ip})
        tlock = self.tokens.issue("lockdown", {})
        trep = self.tokens.issue("report", {})
        rows.append(
            [
                _btn("Ignore alert", f"do|{tign}"),
                _btn("Send report", f"do|{trep}"),
                _btn("Lockdown", f"ask2|{tlock}"),
            ]
        )
        return _markup(rows)

    def _tg_allowed(
        self,
        *,
        rule_id: str,
        severity: str = "medium",
        pattern: str | None = None,
    ) -> bool:
        try:
            return self.notify_prefs.should_notify(
                rule_id=rule_id, severity=severity, pattern=pattern
            )
        except Exception:
            return True

    def send_root_alert(self, proc) -> None:
        if not self.client.configured:
            return
        if not self._tg_allowed(rule_id="unexpected_root_process", severity="critical"):
            return
        pid = int(getattr(proc, "pid", 0) or 0)
        comm = str(getattr(proc, "comm", "") or "")
        exe = str(getattr(proc, "exe", "") or "")
        cmdline = str(getattr(proc, "cmdline", "") or "")
        text = self.prefix(
            f"ROOT [critical] unexpected_root_process\n"
            f"pid={pid} comm={comm}\n"
            f"exe={exe or '?'}\n"
            f"cmd={cmdline or '?'}\n"
            f"Cannot revoke uid=0 in-place - Kill ends the process "
            f"(needs privileges). Isolate locks network."
        )
        rows: list[list[dict]] = []
        if pid > 1:
            payload = {"pid": pid}
            if comm:
                payload["expect_comm"] = comm
            tkill = self.tokens.issue("kill", payload)
            rows.append([_btn(f"Kill root {comm}({pid})"[:40], f"ask|{tkill}")])
        tlock = self.tokens.issue("lockdown", {})
        rows.append([_btn("Lockdown", f"ask2|{tlock}")])
        fb = self._proc_feedback_row(
            pid=pid if pid > 1 else None,
            comm=comm or None,
            path=exe or None,
            rule_id="unexpected_root",
        )
        if fb:
            rows.append(fb)
        self.client.send_message(text, reply_markup=_markup(rows))

    def send_session_alert(self, session) -> None:
        if not self.client.configured:
            return
        if not self._tg_allowed(rule_id="unexpected_ssh_session", severity="high"):
            return
        user = getattr(session, "user", "?")
        tty = getattr(session, "tty", "")
        host = getattr(session, "host", "")
        text = self.prefix(
            f"SESSION [high] unexpected_ssh_session\n"
            f"user={user} tty={tty} from={host or '?'}\n"
            f"Learn window ended - new login not in allowlist."
        )
        rows: list[list[dict]] = []
        if tty:
            tkick = self.tokens.issue("kick_tty", {"tty": tty, "user": user, "host": host})
            rows.append([_btn(f"Kick {tty}", f"ask|{tkick}")])
        if host:
            tban = self.tokens.issue("ban", {"ip": host, "ttl": 3600})
            rows.append([_btn("Ban IP 1h", f"ask|{tban}")])
        tign = self.tokens.issue("ignore", {"ip": host or ""})
        rows.append([_btn("Ignore alert", f"do|{tign}")])
        self.client.send_message(text, reply_markup=_markup(rows))

    def send_perimeter_alert(self, alert: Alert, recon=None) -> None:
        if not self.client.configured:
            return
        from sysspectogram.viz.panels import format_perimeter_alert, perimeter_pattern

        pat = perimeter_pattern(alert.rule_id)
        if not self._tg_allowed(
            rule_id=str(alert.rule_id),
            severity=str(alert.severity or "medium"),
            pattern=pat,
        ):
            return
        self._alert_count_day += 1
        self._digest_counts[alert.rule_id] = self._digest_counts.get(alert.rule_id, 0) + 1
        recon_txt = None
        if recon is not None:
            recon_txt = recon.summary_text()
            if recon_txt.startswith(f"[{self.host_id}]"):
                recon_txt = "\n".join(recon_txt.splitlines()[1:])
        text = format_perimeter_alert(
            host_id=self.host_id,
            severity=alert.severity,
            rule_id=alert.rule_id,
            message=alert.message,
            explain=explain_perimeter(alert, lang=self.lang),
            pattern=pat,
            recon_summary=recon_txt,
        )
        self.client.send_message(text, reply_markup=self.alert_keyboard(alert))

    def send_agent_alert(self, alert, png: bytes | None = None) -> None:
        if not self.client.configured:
            return
        rid = getattr(alert, "rule_id", "agent")
        sev = getattr(alert, "severity", "medium")
        if not self._tg_allowed(rule_id=str(rid), severity=str(sev or "medium")):
            return
        self._alert_count_day += 1
        self._digest_counts[rid] = self._digest_counts.get(rid, 0) + 1
        msg = getattr(alert, "message", "")
        pid = getattr(alert, "pid", None)
        ppid = getattr(alert, "ppid", None)
        comm = getattr(alert, "comm", None)
        path = getattr(alert, "path", None)
        live_comm = read_proc_comm(int(pid)) if pid and int(pid) > 1 else None
        info = describe(str(rid), str(msg), lang=self.lang)  # type: ignore[arg-type]
        if self.lang == "ru":
            sev_tag = {
                "critical": "КРИТИЧНО",
                "high": "ВАЖНО",
                "medium": "ВНИМАНИЕ",
                "low": "ИНФО",
            }.get(str(sev), str(sev).upper())
            what_l, detail_l, do_l, proc_l, obj_l, unattr, dry_l = (
                "Что произошло",
                "Детали",
                "Что делать",
                "Процесс",
                "Объект",
                "Процесс не определён: ядро не сопоставило событие с программой.",
                "Режим: только наблюдение, ничего не завершается автоматически.",
            )
        else:
            sev_tag = {
                "critical": "CRITICAL",
                "high": "HIGH",
                "medium": "NOTICE",
                "low": "INFO",
            }.get(str(sev), str(sev).upper())
            what_l, detail_l, do_l, proc_l, obj_l, unattr, dry_l = (
                "What happened",
                "Details",
                "What to do",
                "Process",
                "Object",
                "Process unknown: the kernel did not map the event to a program.",
                "Mode: observe only — nothing is stopped automatically.",
            )
        lines = [
            self.prefix(f"{sev_tag}: {info.title}"),
            f"{what_l}: {info.what}",
        ]
        if msg and str(msg) != info.what:
            lines.append(f"{detail_l}: {msg}")
        extras = getattr(alert, "extras", None) or {}
        if not isinstance(extras, dict):
            extras = {}
        # Kill-attempt: show SIGKILL-style name and sender parent explicitly.
        if str(rid) == "agent_kirk_agent_kill_attempt":
            sig_name = extras.get("signal_name") or ""
            if not sig_name and isinstance(msg, str) and "SIG" in msg:
                for tok in str(msg).replace("(", " ").replace(")", " ").split():
                    if tok.startswith("SIG"):
                        sig_name = tok
                        break
            parent_comm = extras.get("parent_comm") or ""
            parent_pid = extras.get("parent_pid")
            if self.lang == "ru":
                if sig_name:
                    lines.append(f"Сигнал: {sig_name}")
                if parent_comm or parent_pid:
                    lines.append(
                        f"Родитель отправителя: {parent_comm or '?'} pid={parent_pid or '?'}"
                    )
            else:
                if sig_name:
                    lines.append(f"Signal: {sig_name}")
                if parent_comm or parent_pid:
                    lines.append(
                        f"Sender parent: {parent_comm or '?'} pid={parent_pid or '?'}"
                    )
        meta = []
        if comm:
            meta.append(f"comm={comm}")
        if live_comm and live_comm != comm:
            meta.append(f"live_comm={live_comm}")
        if pid:
            meta.append(f"pid={pid}")
        if ppid:
            meta.append(f"ppid={ppid}")
        if path:
            meta.append(f"path={path}")
        if meta:
            label = proc_l if (pid or comm) else obj_l
            lines.append(f"{label}: " + " | ".join(meta))
        if pid is not None and is_unattributed(int(pid)):
            lines.append(unattr)
        lines.append(f"{do_l}: {info.action}")
        if self.dry_run:
            lines.append(dry_l)
        rows: list[list[dict]] = []
        use_comm = live_comm or (str(comm) if comm else None)
        if pid and int(pid) > 1 and live_comm is not None:
            payload = {
                "pid": int(pid),
                "expect_comm": live_comm,
                "comm": use_comm or live_comm,
                "path": str(path or ""),
                "rule": rid,
            }
            tkill = self.tokens.issue("kill", payload)
            label = f"Kill {live_comm}({pid})"
            rows.append([_btn(label[:40], f"ask|{tkill}")])
        elif pid and int(pid) > 1:
            lines.append("(pid gone - Kill unavailable)")
        fb = self._proc_feedback_row(
            pid=int(pid) if pid else None,
            comm=use_comm,
            path=str(path) if path else None,
            rule_id=rid,
        )
        if fb:
            rows.append(fb)
        else:
            tign = self.tokens.issue(
                "ignore", {"pid": int(pid) if pid else 0, "rule": rid}
            )
            rows.append([_btn("Ignore alert", f"do|{tign}")])
        try:
            event_ts = float(getattr(alert, "ts", None) or time.time())
        except (TypeError, ValueError, OverflowError):
            event_ts = time.time()
        event_payload = {
            "event_id": str(getattr(alert, "event_id", "") or "")[:96],
            "pid": int(pid) if pid and str(pid).isdigit() else 0,
            "ts": event_ts,
            "rule": str(rid)[:64],
            "severity": str(sev)[:24],
            "message": str(msg or "")[:300],
            "comm": str(live_comm or comm or "")[:64],
            "path": str(path or "")[:200],
            "score": extras.get("agent_score"),
        }
        rows.append(
            [
                _btn("Explain", f"view|{self.tokens.issue('agent_explain', event_payload)}"),
                _btn("Agent log", f"view|{self.tokens.issue('agent_log', event_payload)}"),
                _btn("System journal", f"view|{self.tokens.issue('journal_pid', event_payload)}"),
            ]
        )
        text = "\n".join(lines)
        if png:
            self.client.send_photo_bytes(png, caption=text[:900], reply_markup=_markup(rows))
        else:
            self.client.send_message(text, reply_markup=_markup(rows))

    def _agent_context_text(self, action: str, payload: dict[str, Any]) -> str:
        from sysspectogram.telegram_logs import (
            format_record,
            journal_for_pid,
            related_agent_records,
        )

        try:
            pid = int(payload.get("pid") or 0)
        except (TypeError, ValueError, OverflowError):
            pid = 0
        try:
            event_ts = float(payload.get("ts") or 0)
        except (TypeError, ValueError, OverflowError):
            event_ts = 0.0
        if action == "journal_pid":
            return journal_for_pid(pid, event_ts)
        if action == "agent_log":
            path = self.log_paths.get("agent")
            if path is None:
                return "No agent log path is configured."
            rows = related_agent_records(
                path,
                event_id=str(payload.get("event_id") or ""),
                pid=pid,
                event_ts=event_ts,
            )
            if not rows:
                return "No matching agent JSONL records found for this event. Use /logs agent to inspect recent entries."
            return "Agent event log (matched by event ID or PID/time):\n" + "\n".join(
                format_record(row) for row in rows
            )

        rule = str(payload.get("rule") or "agent")[:64]
        message = str(payload.get("message") or "")[:300]
        info = describe(rule, message, lang="en")  # type: ignore[arg-type]
        lines = [
            "Agent event analysis",
            f"Rule: {rule} | severity: {payload.get('severity') or 'unknown'}",
            f"Process: {' '.join(str(payload.get('comm') or 'unknown').split())[:64]} | PID: {pid or 'unknown'}",
            f"Path: {' '.join(str(payload.get('path') or 'unknown').split())[:200]}",
            f"What it means: {info.what}",
            f"Recommended check: {info.action}",
        ]
        if payload.get("score") is not None:
            lines.append(f"Agent score: {payload.get('score')}")
        if Path(str(payload.get("path") or "")).name.startswith("etilqs_"):
            lines.append(
                "Context: etilqs_ is a common SQLite temporary-file prefix. This can be normal for Python applications using SQLite; verify the process and parent before acting."
            )
        return "\n".join(lines)

    def send_host_alert(
        self,
        *,
        score: float,
        threshold: float,
        top_procs: list[dict],
        explain_kwargs: dict | None = None,
        png_bytes: bytes | None = None,
        caption_override: str | None = None,
        pattern: str | None = None,
    ) -> None:
        if not self.client.configured:
            return
        from sysspectogram.viz.panels import detect_host_pattern, format_host_alert_caption

        expl = explain_host_anomaly(top_procs=top_procs, lang=self.lang, **(explain_kwargs or {}))
        kw = {k: v for k, v in (explain_kwargs or {}).items() if k != "top_features"}
        pat = pattern or detect_host_pattern(top_procs=top_procs, **kw)
        if not self._tg_allowed(rule_id="host_anomaly", severity="high", pattern=pat):
            return
        if caption_override:
            text = caption_override
        else:
            text = format_host_alert_caption(
                host_id=self.host_id,
                score=score,
                threshold=threshold,
                pattern=pat,
                explain=expl,
                top_procs=top_procs,
                top_features=(explain_kwargs or {}).get("top_features"),
            )
        rows = []
        for p in top_procs[:3]:
            pid = int(p.get("pid") or 0)
            name = str(p.get("name") or "")
            if pid > 1:
                expect = read_proc_comm(pid) or name
                payload: dict[str, Any] = {
                    "pid": pid,
                    "comm": expect,
                    "name": name,
                    "rule": "host_anomaly",
                }
                if expect:
                    payload["expect_comm"] = expect
                tok = self.tokens.issue("kill", payload)
                rows.append([_btn(f"Kill {name}({pid})", f"ask|{tok}")])
                fb = self._proc_feedback_row(
                    pid=pid,
                    comm=expect or name,
                    name=name,
                    rule_id="host_anomaly",
                )
                if fb:
                    rows.append(fb)
        if not any("Ignore" in (b.get("text") or "") for r in rows for b in r):
            rows.append([_btn("Ignore alert", f"do|{self.tokens.issue('ignore', {})}")])
        # Explicit false-positive for host ML (top features already in caption).
        tfp = self.tokens.issue(
            "host_fp",
            {
                "score": float(score),
                "pattern": str(pat or ""),
                "top_features": (explain_kwargs or {}).get("top_features") or [],
            },
        )
        rows.append([_btn("False positive / ложное", f"do|{tfp}")])
        markup = _markup(rows) if rows else None
        if png_bytes:
            self.client.send_photo_bytes(png_bytes, caption=text[:900], reply_markup=markup)
        else:
            self.client.send_message(text, reply_markup=markup)

    def _confirm_markup(self, token: str, double: bool = False) -> dict:
        label = "YES LOCKDOWN" if double else "YES"
        return _markup([[_btn(label, f"yes|{token}"), _btn("NO", f"no|{token}")]])

    def _menu_markup(self) -> dict:
        rows = [
            [_btn("Status", "menu|status"), _btn("Audit", "menu|audit"), _btn("Charts", "menu|charts")],
            [_btn("Panel", "menu|panel"), _btn("Score", "menu|score"), _btn("Ports", "menu|ports")],
            [_btn("Bans", "menu|bans"), _btn("Digest", "menu|digest"), _btn("Notify", "menu|notify")],
            [_btn("Logs", "menu|logs"), _btn("Analytics", "menu|analytics"), _btn("Agent", "menu|agent")],
            [_btn("Help", "menu|help")],
        ]
        if self.webapp_url:
            rows.insert(
                0,
                [{"text": "Open Dashboard", "web_app": {"url": self.webapp_url}}],
            )
        return _markup(rows)

    def _notify_markup(self) -> dict:
        from sysspectogram.telegram_notify_prefs import NOTIFY_GROUPS

        rows: list[list[dict]] = [
            [
                _btn(
                    f"{'ON' if self.notify_prefs.enabled else 'OFF'} master",
                    "notify|master",
                )
            ]
        ]
        for gid, meta in NOTIFY_GROUPS.items():
            on = self.notify_prefs.groups.get(gid, True)
            label = meta.get("label_ru") if self.lang == "ru" else meta.get("label")
            mark = "✓" if on else "✗"
            rows.append([_btn(f"{mark} {label}"[:60], f"notify|g|{gid}")])
        rows.append(
            [
                _btn("sev≥low", "notify|sev|low"),
                _btn("sev≥med", "notify|sev|medium"),
                _btn("sev≥high", "notify|sev|high"),
            ]
        )
        rows.append([_btn("IDs list", "notify|ids")])
        return _markup(rows)

    def _notify_text(self, *, detail: bool = False) -> str:
        return "\n".join(self.notify_prefs.summary_lines(lang=self.lang, detail=detail))

    def _agent_settings_markup(self) -> dict:
        return _markup([[_btn("− 0.05", "agent|adjust|-1"), _btn("+ 0.05", "agent|adjust|1")]])

    def _cmd_agent(self, chat_id: str) -> None:
        self.client.send_message(
            self.prefix(self.agent_settings.render()),
            chat_id=chat_id,
            reply_markup=self._agent_settings_markup(),
        )

    def _cmd_logs(self, args: list[str], chat_id: str) -> None:
        from sysspectogram.telegram_logs import format_recent_records

        source = args[0].lower() if args else "agent"
        if source not in {"agent", "perimeter", "alerts"}:
            self.client.send_message(self.prefix("Usage: /logs [agent|perimeter|alerts] [1..20]"), chat_id=chat_id)
            return
        count = 10
        if len(args) > 1:
            try:
                count = int(args[1])
            except ValueError:
                count = 0
        if not 1 <= count <= 20:
            self.client.send_message(self.prefix("Record count must be between 1 and 20."), chat_id=chat_id)
            return
        path = self.log_paths.get(source)
        result = format_recent_records(path, limit=count) if path else "No log path is configured for this source."
        self.client.send_message(self.prefix(f"{source.title()} log:\n{result}"), chat_id=chat_id)

    def _cmd_analytics(self, args: list[str], chat_id: str) -> None:
        from sysspectogram.telegram_logs import summarize_logs

        hours = 24
        if args:
            try:
                hours = int(args[0])
            except ValueError:
                hours = 0
        if not 1 <= hours <= 168:
            self.client.send_message(self.prefix("Usage: /analytics [hours: 1..168]"), chat_id=chat_id)
            return
        now = time.time()
        report = summarize_logs(self.log_paths, since_ts=now - hours * 3600, now_ts=now)
        self.client.send_message(self.prefix(f"Log analytics · last {hours}h\n{report}"), chat_id=chat_id)

    def handle_command(
        self,
        text: str,
        chat_id: str,
        *,
        chat_type: str | None = None,
        from_user_id: Any = None,
    ) -> None:
        if not self.allowed_chat(chat_id, chat_type=chat_type, from_user_id=from_user_id):
            return
        parts = text.strip().split()
        if not parts:
            return
        cmd = parts[0].split("@")[0].lower()
        args = parts[1:]

        # Always allow unlock / lock / ping while pairing
        if cmd == "/unlock":
            if not args:
                self.client.send_message(
                    self.prefix(
                        "usage: /unlock <code> — from Control Center / state/unlock.code "
                        "(letters+digits, ~5 min on host)"
                    ),
                    chat_id=chat_id,
                )
                return
            if self.try_unlock(args[0]):
                if self.unlock_ttl_sec and self.unlock_ttl_sec > 0:
                    mins = int(self.unlock_ttl_sec // 60)
                    ttl_msg = f"{mins}m TTL"
                else:
                    ttl_msg = "session stays open until /lock"
                self.client.send_message(
                    self.prefix(f"control plane UNLOCKED ({ttl_msg})."),
                    chat_id=chat_id,
                )
            else:
                nfail = self.unlock.fail_count
                hint = "bad or expired unlock code"
                if nfail >= 8:
                    hint = "too many failed unlocks — wait / check console for a new code"
                elif nfail >= 5:
                    hint = "bad code — new code is shown in the Control Center"
                self.client.send_message(self.prefix(hint), chat_id=chat_id)
            return
        if cmd == "/lock":
            if self.require_console_unlock:
                code = self.lock_session()
                self.client.send_message(
                    self.prefix("control plane LOCKED. New code is shown in the Control Center."),
                    chat_id=chat_id,
                )
                # code only on console — reprint via attribute for guard logger
                _ = code
            else:
                self.client.send_message(self.prefix("console unlock disabled in config"), chat_id=chat_id)
            return
        if cmd == "/ping":
            state = "unlocked" if self.session_unlocked() else "LOCKED"
            self.client.send_message(self.prefix(f"pong ({state})"), chat_id=chat_id)
            return

        if not self.session_unlocked():
            from sysspectogram.unlock_help import locked_playbook

            self.client.send_message(
                self.prefix(locked_playbook(host_id=self.host_id, lang=self.lang)),
                chat_id=chat_id,
            )
            return

        try:
            if cmd in {"/help", "/start"}:
                self.client.send_message(self.prefix(HELP_TEXT), chat_id=chat_id, reply_markup=self._menu_markup())
            elif cmd == "/menu":
                self.client.send_message(self.prefix("quick menu"), chat_id=chat_id, reply_markup=self._menu_markup())
            elif cmd == "/version":
                from sysspectogram import __version__

                self.client.send_message(
                    self.prefix(f"sysspectogram {__version__}\nmodel={self.model_dir or 'none'}\ndry_run={self.dry_run}"),
                    chat_id=chat_id,
                )
            elif cmd == "/recipes":
                self.client.send_message(self.prefix(RECIPES_TEXT), chat_id=chat_id)
            elif cmd == "/status":
                self.client.send_message(self.prefix(self._status_text()), chat_id=chat_id)
            elif cmd == "/dashboard":
                if not self.webapp_url:
                    self.client.send_message(
                        self.prefix(
                            "WEBAPP_URL not set. Run a HTTPS tunnel to the local web UI "
                            "and put the URL in .env (see docs/WEBAPP.md)."
                        ),
                        chat_id=chat_id,
                    )
                else:
                    self.client.send_message(
                        self.prefix("Live dashboard (Mini App):"),
                        chat_id=chat_id,
                        reply_markup={
                            "inline_keyboard": [
                                [{"text": "Open Dashboard", "web_app": {"url": self.webapp_url}}]
                            ]
                        },
                    )
            elif cmd == "/audit":
                self._cmd_audit(chat_id)
            elif cmd == "/processes":
                self._cmd_processes(chat_id)
            elif cmd == "/ports":
                self._cmd_ports(chat_id)
            elif cmd == "/rootkit":
                self._cmd_rootkit(chat_id)
            elif cmd == "/panel":
                self._cmd_panel(chat_id)
            elif cmd == "/charts":
                self._cmd_charts(args, chat_id)
            elif cmd == "/score":
                self._cmd_score(chat_id)
            elif cmd == "/last":
                n = int(args[0]) if args and args[0].isdigit() else 5
                self.client.send_message(self.prefix(self._last_text(n)), chat_id=chat_id)
            elif cmd == "/bans":
                self.client.send_message(
                    self.prefix(self._bans_text()),
                    chat_id=chat_id,
                    reply_markup=self._bans_markup(),
                )
            elif cmd == "/digest":
                self.client.send_message(self.prefix(self._digest_text()), chat_id=chat_id)
            elif cmd == "/logs":
                self._cmd_logs(args, chat_id)
            elif cmd == "/analytics":
                self._cmd_analytics(args, chat_id)
            elif cmd == "/agent":
                self._cmd_agent(chat_id)
            elif cmd == "/labels":
                self.client.send_message(self.prefix(self._labels_text()), chat_id=chat_id)
            elif cmd.startswith("/label-del") or cmd == "/label-del":
                if not self.session_unlocked():
                    self.client.send_message(self.prefix("LOCKED — /unlock first"), chat_id=chat_id)
                elif not args:
                    self.client.send_message(self.prefix("usage: /label-del <id|pattern>"), chat_id=chat_id)
                elif self.feedback is None or not hasattr(self.feedback, "delete"):
                    self.client.send_message(self.prefix("no label store"), chat_id=chat_id)
                else:
                    ok = self.feedback.delete(args[0])
                    self.client.send_message(
                        self.prefix("deleted" if ok else "not found"), chat_id=chat_id
                    )
            elif cmd == "/quiet":
                on = (args[0].lower() == "on") if args else True
                if self.watcher:
                    self.watcher.state.quiet = on
                    self.watcher.persist()
                self.client.send_message(self.prefix(f"quiet={'on' if on else 'off'}"), chat_id=chat_id)
            elif cmd == "/notify":
                self._cmd_notify(args, chat_id)
            elif cmd == "/lockdown":
                tok = self.tokens.issue("lockdown", {})
                self.client.send_message(
                    self.prefix("Confirm LOCKDOWN?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok, double=True),
                )
            elif cmd == "/kirk_release":
                tok = self.tokens.issue("kirk_release", {})
                self.client.send_message(
                    self.prefix("Confirm kirk_release (drop inet ss_kirk)?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok),
                )
            elif cmd == "/allow" and args:
                ip = args[0]
                tok = self.tokens.issue("allow", {"ip": ip})
                self.client.send_message(
                    self.prefix(f"Confirm allowlist {ip}?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok),
                )
            elif cmd == "/mute" and args:
                ip = args[0]
                dur = float(args[1]) if len(args) > 1 else 3600.0
                tok = self.tokens.issue("mute", {"ip": ip, "ttl": dur})
                self.client.send_message(
                    self.prefix(f"Confirm mute {ip} for {dur}s?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok),
                )
            elif cmd == "/ban" and args:
                ip = args[0]
                ttl: float | None = 3600.0
                permanent = False
                if len(args) > 1:
                    if args[1] in {"perm", "permanent", "0"}:
                        ttl = None
                        permanent = True
                    else:
                        ttl = float(args[1])
                tok = self.tokens.issue("ban", {"ip": ip, "ttl": ttl, "permanent": permanent})
                ttl_label = "permanent" if permanent else f"{ttl}s"
                self.client.send_message(
                    self.prefix(f"Confirm ban {ip} ({ttl_label})?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok),
                )
            elif cmd == "/unban" and args:
                tok = self.tokens.issue("unban", {"ip": args[0]})
                self.client.send_message(
                    self.prefix(f"Confirm unban {args[0]}?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok),
                )
            elif cmd == "/kill" and args:
                pid = int(args[0])
                expect = read_proc_comm(pid)
                payload: dict[str, Any] = {"pid": pid}
                if expect:
                    payload["expect_comm"] = expect
                tok = self.tokens.issue("kill", payload)
                hint = f" ({expect})" if expect else ""
                self.client.send_message(
                    self.prefix(f"Confirm kill pid {args[0]}{hint}?"),
                    chat_id=chat_id,
                    reply_markup=self._confirm_markup(tok),
                )
            elif cmd == "/recon" and args:
                self.client.send_message(self.prefix(f"recon {args[0]}…"), chat_id=chat_id)
                report = run_full_recon(
                    args[0],
                    include_nmap=self.include_nmap,
                    lab_targets=self.lab_nmap_targets,
                    require_lab_for_nmap=True,
                )
                save_report(report, self.recon_dir / "recon.jsonl")
                self.client.send_message(self.prefix(report.summary_text(self.host_id)), chat_id=chat_id)
            elif cmd == "/labnmap" and args:
                self._cmd_labnmap(args[0], chat_id)
            elif cmd == "/report":
                self._send_report(chat_id)
            elif cmd == "/simulate" and args:
                if not self.allow_destructive_sims:
                    self.client.send_message(
                        self.prefix(
                            "simulate disabled (set telegram.allow_destructive_sims: true for lab)"
                        ),
                        chat_id=chat_id,
                    )
                else:
                    kind = args[0].lower()
                    dur = float(args[1]) if len(args) > 1 else 30.0
                    dur = min(max(dur, 5.0), 120.0)
                    tok = self.tokens.issue("simulate", {"kind": kind, "duration": dur})
                    self.client.send_message(
                        self.prefix(f"Confirm local simulate {kind} for {dur}s?"),
                        chat_id=chat_id,
                        reply_markup=self._confirm_markup(tok),
                    )
            elif cmd == "/collect":
                if not self.allow_destructive_sims:
                    self.client.send_message(
                        self.prefix(
                            "collect via TG disabled (set telegram.allow_destructive_sims: true for lab)"
                        ),
                        chat_id=chat_id,
                    )
                else:
                    dur = float(args[0]) if args else 60.0
                    dur = min(max(dur, 10.0), 180.0)
                    tok = self.tokens.issue("collect", {"duration": dur})
                    self.client.send_message(
                        self.prefix(f"Confirm collect metrics {dur}s → reports/tg_collect.csv?"),
                        chat_id=chat_id,
                        reply_markup=self._confirm_markup(tok),
                    )
            elif cmd == "/analyze" and args:
                self._cmd_analyze(args[0], chat_id)
            elif cmd in {"/train", "/build-dataset", "/build_dataset", "/monitor", "/guard", "/watch-perimeter"}:
                self.client.send_message(
                    self.prefix(
                        f"{cmd} is long-running — use host terminal.\n"
                        f"See /recipes for recommended flags."
                    ),
                    chat_id=chat_id,
                )
            else:
                self.client.send_message(self.prefix("unknown; /help or /menu"), chat_id=chat_id)
        except Exception as exc:
            self.client.send_message(self.prefix(f"error: {exc}"), chat_id=chat_id)

    def handle_callback(self, cq: dict) -> None:
        chat = (cq.get("message") or {}).get("chat") or {}
        chat_id = str(chat.get("id", ""))
        from_user = cq.get("from") or {}
        if not self.allowed_chat(
            chat_id,
            chat_type=str(chat.get("type") or ""),
            from_user_id=from_user.get("id"),
        ):
            self.client.answer_callback(cq.get("id", ""), "unauthorized")
            return
        data = cq.get("data") or ""
        cq_id = cq.get("id", "")
        if not self.session_unlocked():
            from sysspectogram.unlock_help import locked_playbook

            if data.startswith(("ask|", "ask2|", "yes|", "do|", "view|", "agent|")):
                self.client.answer_callback(cq_id, "locked")
                self.client.send_message(
                    self.prefix(locked_playbook(host_id=self.host_id, lang=self.lang)),
                    chat_id=chat_id,
                )
                return
            if data.startswith("menu|"):
                self.client.answer_callback(cq_id, "locked")
                self.client.send_message(
                    self.prefix(locked_playbook(host_id=self.host_id, lang=self.lang)),
                    chat_id=chat_id,
                )
                return
        if data.startswith("menu|"):
            key = data.split("|", 1)[1]
            self.client.answer_callback(cq_id, key)
            mapping = {
                "status": "/status",
                "audit": "/audit",
                "charts": "/charts all snap",
                "panel": "/panel",
                "score": "/score",
                "ports": "/ports",
                "bans": "/bans",
                "digest": "/digest",
                "notify": "/notify",
                "logs": "/logs",
                "analytics": "/analytics",
                "agent": "/agent",
                "recipes": "/recipes",
                "help": "/help",
            }
            if key in mapping:
                self.handle_command(
                    mapping[key],
                    chat_id,
                    chat_type=str(chat.get("type") or ""),
                    from_user_id=from_user.get("id"),
                )
            return
        if data.startswith("agent|"):
            parts = data.split("|")
            if len(parts) != 3 or parts[1] != "adjust" or parts[2] not in {"-1", "1"}:
                self.client.answer_callback(cq_id, "invalid control")
                return
            try:
                threshold = self.agent_settings.adjust(int(parts[2]))
            except (OSError, ValueError) as exc:
                self.client.answer_callback(cq_id, "save failed")
                self.client.send_message(self.prefix(f"Could not save agent threshold: {exc}"), chat_id=chat_id)
                return
            self.client.answer_callback(cq_id, f"threshold {threshold:.2f}")
            self.client.send_message(self.prefix(self.agent_settings.render()), chat_id=chat_id, reply_markup=self._agent_settings_markup())
            return
        if data.startswith("view|"):
            token = data.split("|", 1)[1]
            consumed = self.tokens.consume(token)
            if consumed is None:
                self.client.answer_callback(cq_id, "expired")
                return
            action, payload = consumed
            if action not in {"agent_explain", "agent_log", "journal_pid"}:
                self.client.answer_callback(cq_id, "invalid action")
                return
            self.client.answer_callback(cq_id, "loading")
            try:
                body = self._agent_context_text(action, payload)
            except Exception as exc:
                body = f"Could not load event context: {type(exc).__name__}: {exc}"
            self.client.send_message(self.prefix(body), chat_id=chat_id)
            return
        if data.startswith("notify|"):
            self._handle_notify_callback(cq_id, data, chat_id)
            return
        if data.startswith("ask|") or data.startswith("ask2|"):
            double = data.startswith("ask2|")
            token = data.split("|", 1)[1]
            peeked = self.tokens.peek(token)
            if peeked is None:
                self.client.answer_callback(cq_id, "expired")
                return
            action, payload = peeked
            self.client.answer_callback(cq_id, "confirm?")
            if action == "ban":
                ttl = payload.get("ttl")
                ttl_label = "permanent" if payload.get("permanent") else f"{ttl}s"
                confirmation = f"Confirm ban {payload.get('ip')} ({ttl_label})?"
            else:
                confirmation = f"Confirm {action} {json.dumps(payload)[:200]}?"
            self.client.send_message(
                self.prefix(confirmation),
                chat_id=chat_id,
                reply_markup=self._confirm_markup(token, double=double),
            )
            return
        if data.startswith("no|"):
            self.client.answer_callback(cq_id, "cancelled")
            self.client.send_message(self.prefix("cancelled"), chat_id=chat_id)
            return
        if data.startswith("yes|") or data.startswith("do|"):
            token = data.split("|", 1)[1]
            consumed = self.tokens.consume(token)
            if consumed is None:
                self.client.answer_callback(cq_id, "expired/used")
                return
            action, payload = consumed
            # Double-confirm for isolate / lockdown when not dry_run
            if (
                action in ("lockdown", "kirk_isolate")
                and not self.dry_run
                and not payload.get("_confirmed")
                and data.startswith("ask|") is False
            ):
                pass  # handled via ask| path already
            result = self._run_action(action, payload)
            failed = any(
                tok in result.lower() for tok in ("refused", "failed", "nft required")
            )
            if not failed:
                self._note_weak_label(action, payload)
            if self.audit is not None:
                try:
                    self.audit.record(
                        action,
                        dry_run=self.dry_run,
                        ok=not failed and "error" not in result.lower(),
                        detail=result[:300],
                        payload=payload,
                        host_id=self.host_id,
                    )
                except Exception:
                    pass
            self.client.answer_callback(cq_id, "failed" if failed else "ok")
            self.client.send_message(self.prefix(result), chat_id=chat_id)
            if action == "kill" and "skip" not in result.lower() and "refusing" not in result.lower():
                try:
                    self._offer_anomaly_after(chat_id, payload)
                except Exception:
                    pass
            return
        if data.startswith("unban|"):
            token = data.split("|", 1)[1]
            peeked = self.tokens.peek(token)
            if peeked is None:
                self.client.answer_callback(cq_id, "expired")
                return
            self.client.answer_callback(cq_id, "confirm unban?")
            self.client.send_message(
                self.prefix("Confirm unban?"),
                chat_id=chat_id,
                reply_markup=self._confirm_markup(token),
            )
            return
        self.client.answer_callback(cq_id, "noop")

    def _run_action(self, action: str, payload: dict) -> str:
        if action == "ban":
            ban_kwargs = {
                "ttl_sec": payload.get("ttl"),
                "dry_run": self.dry_run,
                "allow_active_ssh": True,
            }
            if payload.get("permanent") is True:
                ban_kwargs["permanent"] = True
            return self.nft.ban_ip(str(payload.get("ip")), **ban_kwargs)
        if action == "unban":
            return self.nft.unban_ip(str(payload.get("ip")), dry_run=self.dry_run)
        if action == "shield":
            from sysspectogram.response.actions import _strict_port

            try:
                port = _strict_port(payload.get("port"))
            except ValueError:
                return f"shield refused: invalid port {payload.get('port')!r}"
            return self.nft.shield_port(
                port, float(payload.get("ttl") or 3600), dry_run=self.dry_run
            )
        if action == "kill":
            pid = int(payload.get("pid") or 0)
            expect = payload.get("expect_comm")
            return kill_pid(pid, dry_run=self.dry_run, expect_comm=expect)
        if action in ("ignore_proc", "baseline_proc", "anomaly_proc", "widen_proc"):
            if self.feedback is None:
                return "feedback store not configured"
            if action == "widen_proc":
                kind = str(payload.get("kind") or "baseline")
                if kind not in ("ignore", "baseline", "anomaly"):
                    kind = "baseline"
                created = self.feedback.add_from_alert(
                    kind,  # type: ignore[arg-type]
                    comm=str(payload.get("comm") or "") or None,
                    path=str(payload.get("path") or "") or None,
                    name=str(payload.get("name") or "") or None,
                    rule_id=str(payload.get("rule") or ""),
                    note="widen",
                    widen="both",
                    source="tg-widen",
                )
                return f"widened {kind}: {[c.pattern for c in created]}"
            kind = {
                "ignore_proc": "ignore",
                "baseline_proc": "baseline",
                "anomaly_proc": "anomaly",
            }[action]
            widen = self.widen_rules
            created = []
            if hasattr(self.feedback, "add_from_alert"):
                created = self.feedback.add_from_alert(
                    kind,  # type: ignore[arg-type]
                    comm=str(payload.get("comm") or "") or None,
                    path=str(payload.get("path") or "") or None,
                    name=str(payload.get("name") or "") or None,
                    rule_id=str(payload.get("rule") or ""),
                    note=kind,
                    widen=widen,
                    source="tg",
                )
                entry = created[0] if created else None
            else:
                entry = self.feedback.remember(
                    kind,  # type: ignore[arg-type]
                    comm=str(payload.get("comm") or "") or None,
                    path=str(payload.get("path") or "") or None,
                    name=str(payload.get("name") or "") or None,
                    rule_id=str(payload.get("rule") or ""),
                    note=kind,
                )
            if entry is None:
                return "no process identity to remember"
            extra = ""
            if self.learner is not None and kind in ("baseline", "anomaly"):
                try:
                    info = self.learner.record(
                        "baseline" if kind == "baseline" else "anomaly",
                        window=self.last_host_window,
                        columns=self.last_host_columns,
                        score=self.last_host_score,
                        process_key=getattr(entry, "key", entry.pattern),
                        note=kind,
                    )
                    extra = (
                        f" sample+bias={info.get('threshold_bias')} "
                        f"counts={info.get('counts')}"
                    )
                except Exception as exc:
                    extra = f" learn_err={exc}"
            if kind == "baseline" and self.last_host_window is not None:
                try:
                    from sysspectogram.ml.feedback_suppress import mark_normal

                    # scaler=None matches guard should_suppress(matrix, scaler=None)
                    mark_normal(self.last_host_window, scaler=None)
                    extra = (extra or "") + " fp-suppress=on"
                except (OSError, ValueError, ImportError, TypeError) as exc:
                    extra = (extra or "") + f" fp-suppress_err={exc}"
            rules_s = ",".join(f"{c.match}:{c.pattern}" for c in created) if created else entry.key
            # optional IF refit (debounced) — sole model-refit path; suppress has no queue
            if_extra = ""
            if self.if_refit and kind in ("baseline", "anomaly") and self.model_dir:
                if_extra = self._maybe_refit_if()
            return f"rule {rules_s} ({kind}){extra}{if_extra}"
        if action == "kick_tty":
            from sysspectogram.session_watch import kick_tty

            return kick_tty(str(payload.get("tty") or ""), dry_run=self.dry_run)
        if action == "allow":
            ip = str(payload.get("ip"))
            if self.watcher:
                self.watcher.engine.allowlist.add(ip)
                self.watcher.state.allow(ip)
                self.watcher.persist()
            return f"allowlisted {ip}"
        if action == "mute":
            ip = str(payload.get("ip"))
            ttl = float(payload.get("ttl") or 3600)
            if self.watcher:
                self.watcher.state.mute(ip, ttl)
                self.watcher.persist()
            return f"muted {ip} {ttl}s"
        if action == "recon":
            ip = str(payload.get("ip"))
            report = run_full_recon(
                ip,
                include_nmap=self.include_nmap,
                lab_targets=self.lab_nmap_targets,
                require_lab_for_nmap=True,
            )
            save_report(report, self.recon_dir / "recon.jsonl")
            return report.summary_text(self.host_id)
        if action == "ignore":
            ip = str(payload.get("ip") or "")
            if ip and self.watcher:
                self.watcher.state.mute(ip, 3600.0)
                self.watcher.persist()
                return f"ignored alert / muted {ip} 1h"
            if self.feedback is not None:
                rid = str(payload.get("rule") or "")
                entry = self.feedback.remember(
                    "ignore",
                    comm=str(payload.get("comm") or "") or None,
                    path=str(payload.get("path") or "") or None,
                    name=str(payload.get("name") or "") or None,
                    rule_id=rid,
                )
                if entry is not None:
                    if entry.match == "rule_id":
                        return f"muted rule {entry.pattern}"
                    return f"ignored process {entry.key}"
            return "ignored"
        if action == "host_fp":
            from sysspectogram.feed_tail import record_false_positive

            out = record_false_positive(label="host_fp", source="telegram")
            tops = payload.get("top_features") or []
            tip = ""
            if isinstance(tops, list) and tops:
                names = ", ".join(str(t.get("feature") or t) for t in tops[:3] if t)
                tip = f" top={names}"
            return f"recorded false positive{tip} (n={out.get('n')})"
        if action == "report":
            self._send_report(self.client.chat_id)
            return "report sent"
        if action == "lockdown":
            if self.watcher:
                allows = list(getattr(self.nft, "never_ban_cidrs", None) or [])
                return self.watcher.apply_lockdown(
                    dry_run=self.dry_run, allow_cidrs=allows
                )
            allows = list(getattr(self.nft, "never_ban_cidrs", None) or [])
            return self.nft.apply_lockdown(dry_run=self.dry_run, allow_cidrs=allows)
        if action == "kirk_release":
            msg = self.nft.kirk_release(dry_run=self.dry_run)
            if self.kirk_status is not None:
                self.kirk_status["isolated"] = False
            return msg
        if action == "simulate":
            if not self.allow_destructive_sims:
                return "simulate disabled (allow_destructive_sims=false)"
            return self._start_simulate(str(payload.get("kind")), float(payload.get("duration") or 30))
        if action == "collect":
            if not self.allow_destructive_sims:
                return "collect disabled (allow_destructive_sims=false)"
            return self._start_collect(float(payload.get("duration") or 60))
        return f"unknown action {action}"

    def _note_weak_label(self, action: str, payload: dict) -> None:
        mapped = {
            "ban": "ban",
            "kill": "kill",
            "isolate": "isolate",
            "kirk_isolate": "isolate",
            "lockdown": "isolate",
            "mute": "mute",
            "allow": "allow",
            "host_fp": "host_fp",
            "ignore": "ignore",
        }.get(action)
        if mapped is None:
            return
        try:
            from sysspectogram.config import resolve_runtime_path
            from sysspectogram.ml.feature_events import (
                FeatureEvent,
                append_feature_event,
                weak_label_from_decision,
            )

            label = weak_label_from_decision(mapped)
            if label is None:
                return
            # Rate-limit + audit: max ~1 label / 2s / action bucket (authenticated TG only).
            now = time.time()
            bucket = f"{mapped}:{payload.get('ip') or payload.get('rule') or ''}"
            last = getattr(self, "_weak_label_at", None)
            if not isinstance(last, dict):
                last = {}
                self._weak_label_at = last
            if now - float(last.get(bucket) or 0.0) < 2.0:
                return
            last[bucket] = now
            if len(last) > 256:
                for k in list(last.keys())[:64]:
                    last.pop(k, None)
            raw = (self.config.get("ml") or {}).get("feature_events") or "reports/feature_events.jsonl"
            audit_raw = (self.config.get("ml") or {}).get("weak_label_audit") or "reports/weak_label_audit.jsonl"
            rule = str(payload.get("rule") or payload.get("rule_id") or action)
            if action == "host_fp":
                rule = str(payload.get("rule") or payload.get("rule_id") or "host_anomaly")
            scores: dict[str, float] = {"weak_label": float(label)}
            if payload.get("score") is not None:
                try:
                    scores["host_score"] = float(payload.get("score"))
                except (TypeError, ValueError):
                    pass
            ppid = int(payload.get("ppid") or 0)
            event = FeatureEvent(
                rule_id=rule,
                severity=str(payload.get("severity") or ""),
                exe=str(payload.get("path") or payload.get("exe") or ""),
                ppid=ppid,
                scores=scores,
                ts=now,
                extras={
                    "action": action,
                    "weak_label": label,
                    "ip": payload.get("ip"),
                    "source": "telegram",
                },
            )
            append_feature_event(resolve_runtime_path(str(raw)), event)
            audit_path = resolve_runtime_path(str(audit_raw))
            audit_path.parent.mkdir(parents=True, exist_ok=True)
            with audit_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "ts": now,
                            "action": action,
                            "mapped": mapped,
                            "rule_id": rule,
                            "weak_label": label,
                            "ip": payload.get("ip"),
                            "chat_id": getattr(self.client, "chat_id", None),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        except Exception:
            return

    def _status_ml_phase(self) -> str:
        try:
            from sysspectogram.config import resolve_runtime_path
            from sysspectogram.ml.model_promote import read_ml_phase

            raw = (self.config.get("ml") or {}).get("phase_path") or "state/ml_phase.json"
            return read_ml_phase(resolve_runtime_path(str(raw)))
        except Exception:
            return "off"

    def _start_simulate(self, kind: str, duration: float) -> str:
        if self._busy:
            return "busy: another job running"
        kind = kind.lower()
        if kind not in {"cpu", "mem", "disk", "net", "gpu"}:
            return f"bad kind {kind}"
        duration = min(max(duration, 5.0), 120.0)

        def job() -> None:
            self._busy = True
            try:
                from sysspectogram.simulate.loads import (
                    burn_cpu,
                    burn_gpu,
                    flood_local_net,
                    pressure_memory,
                    thrash_disk,
                )

                if kind == "cpu":
                    burn_cpu(duration, workers=4)
                elif kind == "mem":
                    pressure_memory(duration, megabytes=2048)
                elif kind == "disk":
                    thrash_disk(duration, block_mb=16)
                elif kind == "net":
                    flood_local_net(duration, connections_per_sec=80)
                else:
                    burn_gpu(duration, size=2048)
                self.client.send_message(self.prefix(f"simulate {kind} done ({duration}s)"))
            except Exception as exc:
                self.client.send_message(self.prefix(f"simulate failed: {exc}"))
            finally:
                self._busy = False

        threading.Thread(target=job, daemon=True).start()
        return f"started simulate {kind} for {duration}s (local only)"

    def _start_collect(self, duration: float) -> str:
        if self._busy:
            return "busy: another job running"
        duration = min(max(duration, 10.0), 180.0)
        out = self.project_root / "reports" / "tg_collect.csv"

        def job() -> None:
            self._busy = True
            try:
                from sysspectogram.collect.daemon import CollectDaemon
                from sysspectogram.collect.metrics import MetricsCollector

                col = MetricsCollector()
                n = CollectDaemon(col, csv_path=out).run(duration_sec=duration)
                self.client.send_message(self.prefix(f"collect done: {n} rows → {out}"))
            except Exception as exc:
                self.client.send_message(self.prefix(f"collect failed: {exc}"))
            finally:
                self._busy = False

        threading.Thread(target=job, daemon=True).start()
        return f"started collect {duration}s → {out}"

    def _cmd_notify(self, args: list[str], chat_id: str) -> None:
        from sysspectogram.telegram_notify_prefs import NOTIFY_GROUPS

        if not args:
            self.client.send_message(
                self.prefix(self._notify_text()),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        head = args[0].lower()
        if head in ("list", "show", "status"):
            self.client.send_message(
                self.prefix(self._notify_text()),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        if head in ("ids", "id", "rules", "catalog"):
            self.client.send_message(
                self.prefix(self._notify_text(detail=True)),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        if head in ("on", "off"):
            self.notify_prefs.set_master(head == "on")
            self.client.send_message(
                self.prefix(self._notify_text()),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        if head in ("sev", "severity", "min") and len(args) >= 2:
            try:
                self.notify_prefs.set_min_severity(args[1])
            except ValueError:
                self.client.send_message(
                    self.prefix("usage: /notify sev low|medium|high|critical"),
                    chat_id=chat_id,
                )
                return
            self.client.send_message(
                self.prefix(self._notify_text()),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        if head in ("group", "g") and len(args) >= 3:
            gid = args[1]
            on = args[2].lower() in ("on", "1", "true", "yes")
            if gid not in NOTIFY_GROUPS:
                self.client.send_message(
                    self.prefix(f"unknown group; choose: {', '.join(NOTIFY_GROUPS)}"),
                    chat_id=chat_id,
                )
                return
            self.notify_prefs.set_group(gid, on)
            self.client.send_message(
                self.prefix(self._notify_text()),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        if head == "rule" and len(args) >= 3:
            rid = args[1]
            on = args[2].lower() in ("on", "1", "true", "yes")
            self.notify_prefs.set_rule(rid, on)
            self.client.send_message(
                self.prefix(self._notify_text()),
                chat_id=chat_id,
                reply_markup=self._notify_markup(),
            )
            return
        self.client.send_message(
            self.prefix(
                "usage:\n"
                "/notify\n"
                "/notify ids\n"
                "/notify on|off\n"
                "/notify group <id> on|off\n"
                "/notify rule <rule_id> on|off\n"
                "/notify sev low|medium|high|critical"
            ),
            chat_id=chat_id,
        )

    def _handle_notify_callback(self, cq_id: str, data: str, chat_id: str) -> None:
        from sysspectogram.telegram_notify_prefs import NOTIFY_GROUPS

        parts = data.split("|")
        try:
            if len(parts) >= 2 and parts[1] == "ids":
                self.client.answer_callback(cq_id, "ids")
                self.client.send_message(
                    self.prefix(self._notify_text(detail=True)),
                    chat_id=chat_id,
                    reply_markup=self._notify_markup(),
                )
                return
            if len(parts) >= 2 and parts[1] == "master":
                self.notify_prefs.set_master(not self.notify_prefs.enabled)
            elif len(parts) >= 3 and parts[1] == "g":
                gid = parts[2]
                if gid in NOTIFY_GROUPS:
                    cur = self.notify_prefs.groups.get(gid, True)
                    self.notify_prefs.set_group(gid, not cur)
            elif len(parts) >= 3 and parts[1] == "sev":
                self.notify_prefs.set_min_severity(parts[2])
            else:
                self.client.answer_callback(cq_id, "noop")
                return
        except Exception as exc:
            self.client.answer_callback(cq_id, f"err:{exc}"[:40])
            return
        self.client.answer_callback(cq_id, "ok")
        self.client.send_message(
            self.prefix(self._notify_text()),
            chat_id=chat_id,
            reply_markup=self._notify_markup(),
        )

    def _cmd_audit(self, chat_id: str) -> None:
        from sysspectogram.audit.ports import list_listening_and_established
        from sysspectogram.audit.processes import list_top_processes, suspicious_heuristics
        from sysspectogram.audit.rootkit import rootkit_heuristics
        from sysspectogram.viz.panels import format_audit_message

        ports = list_listening_and_established()
        downgrade = bool(
            ((self.config or {}).get("audit") or {}).get("deleted_exe_downgrade_on_upgrade", True)
        )
        text = format_audit_message(
            host_id=self.host_id,
            rootkit=rootkit_heuristics(downgrade_on_upgrade=downgrade),
            top_procs=list_top_processes(8),
            suspicious=suspicious_heuristics(),
            listen_count=ports.get("listen_count") if isinstance(ports, dict) else None,
        )
        self.client.send_message(text, chat_id=chat_id)

    def _cmd_processes(self, chat_id: str) -> None:
        from sysspectogram.audit.processes import list_top_processes

        tops = list_top_processes(12)
        lines = ["top processes:"]
        for p in tops:
            lines.append(
                f"• {p.get('name')} pid={p.get('pid')} "
                f"cpu={p.get('cpu_percent')}% mem={p.get('memory_percent')}%"
            )
        self.client.send_message(self.prefix("\n".join(lines)), chat_id=chat_id)

    def _cmd_ports(self, chat_id: str) -> None:
        from sysspectogram.audit.ports import list_listening_and_established

        ports = list_listening_and_established()
        listen = ports.get("listen") or ports.get("listening") or []
        est = ports.get("established") or []
        lines = [
            f"listen={ports.get('listen_count', len(listen))} "
            f"established={ports.get('established_count', len(est))}",
        ]
        for row in list(listen)[:20]:
            lines.append(f"L {row}")
        for row in list(est)[:15]:
            lines.append(f"E {row}")
        self.client.send_message(self.prefix("\n".join(lines)[:3800]), chat_id=chat_id)

    def _cmd_rootkit(self, chat_id: str) -> None:
        from sysspectogram.audit.rootkit import rootkit_heuristics
        from sysspectogram.kirk_trust import probe_kirk_trust

        downgrade = bool(
            ((self.config or {}).get("audit") or {}).get("deleted_exe_downgrade_on_upgrade", True)
        )
        findings = rootkit_heuristics(downgrade_on_upgrade=downgrade)
        report = probe_kirk_trust()
        lines = [
            f"kirk.trust={report.trust} ima={report.ima_present} "
            f"meas={report.ima_measurements} sb={report.secure_boot} tpm={report.tpm_present}",
            f"note: without Secure Boot/IMA this is best-effort, not integrity proof",
            f"VMI out-of-band: deferred to v1.0 (docs/VMI.md)",
        ]
        if not findings:
            lines.append("rootkit heuristics: clean")
        else:
            lines.append(f"rootkit findings: {len(findings)}")
            for f in findings[:20]:
                lines.append(str(f))
        self.client.send_message(self.prefix("\n".join(lines)[:3800]), chat_id=chat_id)

    def _cmd_charts(self, args: list[str], chat_id: str) -> None:
        """App-like charts: `/charts [cpu|mem|net|gpu|disk|disk_r|swap|all] [snap|15]`."""
        from sysspectogram.config import state_root
        from sysspectogram.viz.tg_charts import (
            ALL_KEYS,
            SERIES,
            build_chart_pngs,
            build_rolling_gif,
            live_sample_series,
            load_series_from_store,
        )

        which = "all"
        mode = "snap"
        for a in args:
            al = a.lower()
            if al in SERIES or al in {"all", "core"}:
                which = al
            elif al in {"snap", "now", "png"}:
                mode = "snap"
            elif al in {"15", "gif", "anim"} or al.isdigit():
                mode = "15" if al in {"15", "gif", "anim"} else al

        seconds = 60.0 if mode == "snap" else float(mode if mode.isdigit() else 15)
        self.client.send_message(
            self.prefix(f"charts {which} ({'GIF ' + str(int(seconds)) + 's' if mode != 'snap' else 'snapshot'})…"),
            chat_id=chat_id,
        )

        def job() -> None:
            try:
                store = state_root() / "state" / "timeseries.sqlite"
                series = load_series_from_store(store, seconds=max(seconds, 15.0)) if store.is_file() else {}
                if not any(series.get(k) for k in ALL_KEYS):
                    series = live_sample_series(seconds=min(seconds, 15.0), interval=1.0)
                if mode == "snap":
                    for label, png in build_chart_pngs(series, which=which, host_id=self.host_id):
                        self.client.send_photo_bytes(
                            png,
                            caption=self.prefix(f"{label} · snapshot")[:900],
                            chat_id=chat_id,
                        )
                    if which == "all":
                        for key in ALL_KEYS:
                            if not series.get(key):
                                continue
                            for _lab, png in build_chart_pngs(series, which=key, host_id=self.host_id):
                                self.client.send_photo_bytes(
                                    png,
                                    caption=self.prefix(f"{key}")[:900],
                                    chat_id=chat_id,
                                )
                else:
                    gif = build_rolling_gif(
                        series, which=which, host_id=self.host_id, window=min(12, max(4, int(seconds // 2)))
                    )
                    if gif:
                        self.client.send_animation_bytes(
                            gif,
                            caption=self.prefix(f"{which} · last ~{int(seconds)}s")[:900],
                            chat_id=chat_id,
                        )
                    else:
                        for _lab, png in build_chart_pngs(series, which=which, host_id=self.host_id):
                            self.client.send_photo_bytes(
                                png,
                                caption=self.prefix(f"{which} · GIF unavailable, snapshot")[:900],
                                chat_id=chat_id,
                            )
            except Exception as exc:
                self.client.send_message(self.prefix(f"charts failed: {exc}"), chat_id=chat_id)

        threading.Thread(target=job, daemon=True).start()

    def _cmd_panel(self, chat_id: str) -> None:
        import numpy as np

        from sysspectogram.collect.metrics import MetricsCollector
        from sysspectogram.viz.panels import ProcessCpuTracker, render_alert_panel

        self.client.send_message(self.prefix("building panel (~8s)…"), chat_id=chat_id)
        col = MetricsCollector()
        rows = []
        timestamps = []
        track = ProcessCpuTracker(maxlen=30, top_k=8)
        track.warm()
        for _ in range(12):
            row = col.sample()
            rows.append(row)
            try:
                timestamps.append(float(row.get("timestamp") or time.time()))
            except (TypeError, ValueError):
                timestamps.append(time.time())
            track.sample()
            time.sleep(0.4)
        columns = [c for c in col.columns if c != "timestamp"]
        mat = np.array([[float(r.get(c, 0.0)) for c in columns] for r in rows], dtype=np.float32)
        pm, labels, process_timestamps = track.matrix_snapshot_for_window(None, None)
        png = render_alert_panel(
            metric_window=mat,
            metric_columns=columns,
            proc_matrix=pm,
            proc_labels=labels,
            title=f"[{self.host_id}] live panel",
            metric_timestamps=timestamps,
            process_timestamps=process_timestamps,
        )
        if png:
            self.client.send_photo_bytes(png, caption=self.prefix("live metrics + top PID heat")[:900])
        else:
            self.client.send_message(self.prefix("panel render failed"), chat_id=chat_id)

    def _cmd_score(self, chat_id: str) -> None:
        if not self.model_dir or not Path(self.model_dir).exists():
            self.client.send_message(self.prefix("no model; start guard with --model"), chat_id=chat_id)
            return
        self.client.send_message(self.prefix("scoring ~65s window…"), chat_id=chat_id)

        def job() -> None:
            try:
                from collections import deque


                from sysspectogram.collect.daemon import CollectDaemon
                from sysspectogram.collect.metrics import MetricsCollector
                from sysspectogram.ml.infer import load_inferencer
                from sysspectogram.preprocess.window import rows_to_matrix
                from sysspectogram.viz.panels import ProcessCpuTracker, detect_host_pattern, render_alert_panel

                infer = load_inferencer(
                    Path(self.model_dir),
                    runtime="onnx" if (Path(self.model_dir) / "cnn.onnx").exists() else "torch_ml",
                    supply_chain=self.supply_chain,
                )
                columns = infer.columns
                buf: deque = deque(maxlen=infer.window_size)
                timestamps: deque[float] = deque(maxlen=infer.window_size)
                track = ProcessCpuTracker(maxlen=infer.window_size, top_k=8)
                track.warm()
                collector = MetricsCollector()
                daemon = CollectDaemon(collector, interval_sec=1.0)

                def on_sample(row: dict) -> None:
                    track.sample()
                    buf.append({c: float(row.get(c, 0.0)) for c in columns})
                    try:
                        timestamps.append(float(row.get("timestamp") or time.time()))
                    except (TypeError, ValueError):
                        timestamps.append(time.time())

                daemon.run(duration_sec=float(infer.window_size + 2), on_sample=on_sample)
                if len(buf) < infer.window_size:
                    self.client.send_message(self.prefix("score failed: short buffer"))
                    return
                matrix = rows_to_matrix(list(buf), columns)
                pred = infer.predict_window(matrix)
                means = matrix.mean(axis=0)
                col_map = {c: float(means[i]) for i, c in enumerate(columns)}
                pat = detect_host_pattern(
                    cpu=col_map.get("cpu_percent"),
                    mem=col_map.get("mem_percent"),
                    gpu=col_map.get("gpu_util_percent"),
                )
                pm, labels, process_timestamps = track.matrix_snapshot_for_window(None, None)
                png = render_alert_panel(
                    metric_window=matrix,
                    metric_columns=columns,
                    proc_matrix=pm,
                    proc_labels=labels,
                    title=f"[{self.host_id}] score",
                    score=pred.score,
                    metric_timestamps=list(timestamps),
                    process_timestamps=process_timestamps,
                )
                text = (
                    f"score={pred.score:.3f} thr={pred.threshold:.3f} "
                    f"anomaly={pred.is_anomaly}\n"
                    f"cnn={pred.cnn_prob:.3f} iforest={pred.iforest_score:.3f}\n"
                    f"pattern: {pat}"
                )
                if png:
                    self.client.send_photo_bytes(png, caption=self.prefix(text)[:900])
                else:
                    self.client.send_message(self.prefix(text))
            except Exception as exc:
                self.client.send_message(self.prefix(f"score failed: {exc}"))

        threading.Thread(target=job, daemon=True).start()

    def _cmd_analyze(self, csv_rel: str, chat_id: str) -> None:
        if not self.model_dir:
            self.client.send_message(self.prefix("no model on guard"), chat_id=chat_id)
            return
        # Only under project_root/data (L-03) — refuse absolute paths and escapes.
        data_root = (self.project_root / "data").resolve()
        raw = Path(csv_rel)
        if raw.is_absolute() or ".." in raw.parts:
            self.client.send_message(
                self.prefix("analyze: path must be relative under data/"),
                chat_id=chat_id,
            )
            return
        path = (data_root / raw).resolve()
        try:
            path.relative_to(data_root)
        except ValueError:
            self.client.send_message(self.prefix("analyze: path escapes data/"), chat_id=chat_id)
            return
        if not path.exists():
            self.client.send_message(self.prefix(f"csv not found: {path}"), chat_id=chat_id)
            return
        self.client.send_message(self.prefix(f"analyze {path.name}…"), chat_id=chat_id)

        def job() -> None:
            try:
                from sysspectogram.runtime_analyze import run_analyze

                out = self.project_root / "reports" / "tg_analyze.json"
                run_analyze(csv_path=path, artifacts_dir=Path(self.model_dir), out_path=out)
                self.client.send_document(out, caption=self.prefix("analyze result"), chat_id=chat_id)
            except Exception as exc:
                self.client.send_message(self.prefix(f"analyze failed: {exc}"), chat_id=chat_id)

        threading.Thread(target=job, daemon=True).start()

    def _cmd_labnmap(self, target: str, chat_id: str) -> None:
        self.client.send_message(self.prefix(f"lab-nmap {target}…"), chat_id=chat_id)

        def job() -> None:
            try:
                from sysspectogram.lab_nmap import main as lab_main
                import io
                from contextlib import redirect_stdout

                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = lab_main([target, "--lab"])
                out = buf.getvalue()[-1500:] or f"exit={code}"
                self.client.send_message(self.prefix(f"lab-nmap exit={code}\n{out}"), chat_id=chat_id)
            except Exception as exc:
                self.client.send_message(self.prefix(f"lab-nmap failed: {exc}"), chat_id=chat_id)

        threading.Thread(target=job, daemon=True).start()

    def _status_text(self) -> str:
        uptime = int(time.time() - self._started)
        listens = sorted(listening_ports(snapshot_connections()))[:30]
        last = None
        if self.watcher and self.watcher.state.last_alerts:
            a = self.watcher.state.last_alerts[0]
            last = f"{a.rule_id} {a.ip} {a.message[:80]}"
        quiet = self.watcher.state.quiet if self.watcher else False
        lockdown = getattr(self.watcher.state, "lockdown", False) if self.watcher else False
        kt = self.kirk_status.get("trust", "best-effort")
        kr = self.kirk_status.get("report") or {}
        isolated = self.kirk_status.get("isolated", False)
        return (
            f"uptime_s={uptime} quiet={quiet} lockdown={lockdown} dry_run={self.dry_run} busy={self._busy}\n"
            f"response.mode={self.response_mode} model={self.model_dir or 'none'} ml_phase={self._status_ml_phase()}\n"
            f"kirk.trust={kt} ima={kr.get('ima_present')} sb={kr.get('secure_boot')} "
            f"tpm={kr.get('tpm_present')} isolated={isolated}\n"
            f"last_alert={last or 'none'}\n"
            f"listen_ports={listens}\n"
            f"allowlist={sorted(self.watcher.engine.allowlist)[:20] if self.watcher else []}"
        )

    def _last_text(self, n: int) -> str:
        if not self.watcher or not self.watcher.state.last_alerts:
            return "no alerts"
        lines = []
        for a in list(self.watcher.state.last_alerts)[:n]:
            lines.append(f"{a.severity} {a.rule_id} ip={a.ip} {a.message}")
        return "\n".join(lines)

    def _bans_text(self) -> str:
        bans = self.nft.list_bans()
        if not bans:
            return "no active bans tracked"
        return "\n".join(f"{b.ip} exp={b.expires}" for b in bans)

    def _bans_markup(self) -> dict | None:
        bans = self.nft.list_bans()
        if not bans:
            return None
        rows = []
        for b in bans[:10]:
            tok = self.tokens.issue("unban", {"ip": b.ip})
            rows.append([_btn(f"Unban {b.ip}", f"ask|{tok}")])
        return _markup(rows)

    def _digest_text(self) -> str:
        items = sorted(self._digest_counts.items(), key=lambda x: -x[1])
        lines = [f"alerts_today={self._alert_count_day}", f"response_mode={self.response_mode}"]
        if self.kirk_status:
            lines.append(
                f"kirk_trust={self.kirk_status.get('trust')} "
                f"isolated={self.kirk_status.get('isolated')}"
            )
        if self.learner is not None:
            try:
                lines.append(
                    f"feedback_bias={self.learner.threshold_bias():+.3f} "
                    f"counts={self.learner.counts()}"
                )
            except Exception:
                pass
        if self.feedback is not None and hasattr(self.feedback, "list_rules"):
            try:
                lines.append(f"process_labels={len(self.feedback.list_rules())}")
            except Exception:
                pass
        if self.last_if_refit:
            lines.append(
                f"last_if_refit={self.last_if_refit.get('elapsed_sec')}s "
                f"n={self.last_if_refit.get('n_normal')}"
            )
        if not items:
            lines.append("digest empty")
        else:
            for rid, c in items[:15]:
                lines.append(f"{rid}: {c}")
        return "\n".join(lines)

    def _maybe_refit_if(self) -> str:
        if self._if_refit_lock or not self.model_dir or self.learner is None:
            return ""
        try:
            counts = self.learner.counts()
            n_b = int(counts.get("baseline") or 0)
            n_a = int(counts.get("anomaly") or 0)
            if n_b < 2 or n_a < 2 or (n_b + n_a) < 4:
                return ""
            self._if_refit_lock = True
            from sysspectogram.feedback_iforest import refit_host_iforest

            info = refit_host_iforest(
                Path(self.model_dir),
                Path(self.learner.root),
            )
            self.last_if_refit = info
            return f" | IF refit ok ({info.get('elapsed_sec')}s, n={info.get('n_normal')}) CNN unchanged"
        except Exception as exc:
            return f" | IF refit skip: {exc}"
        finally:
            self._if_refit_lock = False

    def _labels_text(self) -> str:
        if self.feedback is None or not hasattr(self.feedback, "list_rules"):
            return "no process label store"
        rules = self.feedback.list_rules()
        if not rules:
            return "no process labels yet — use As normal / As anomaly"
        lines = [f"labels={len(rules)}"]
        for r in rules[:40]:
            lines.append(f"{r.id[:8]} {r.label:8} {r.match:14} {r.pattern}")
        if len(rules) > 40:
            lines.append(f"… +{len(rules) - 40}")
        return "\n".join(lines)

    def _send_report(self, chat_id: str) -> None:
        path = self.report_path
        if path is None or not Path(path).exists():
            cand = self.recon_dir / "recon.jsonl"
            if cand.exists():
                path = cand
            else:
                self.client.send_message(self.prefix("no report file"), chat_id=chat_id)
                return
        self.client.send_document(Path(path), caption=self.prefix("report"), chat_id=chat_id)

    def poll_once(self, timeout: int = 2) -> bool:
        """Poll Telegram once. Returns False when the API call failed (for backoff)."""
        if not self.client.configured:
            return True
        payload: dict = {"timeout": timeout}
        if self._offset is not None:
            payload["offset"] = self._offset
        res = self.client._post("getUpdates", payload, timeout=timeout + 10)
        if not res.get("ok"):
            return False
        updates = list(res.get("result") or [])
        for upd in updates:
            self._offset = int(upd["update_id"]) + 1
            if "message" in upd:
                msg = upd["message"]
                chat = msg.get("chat") or {}
                chat_id = str(chat.get("id", ""))
                text = msg.get("text") or ""
                if text.startswith("/"):
                    try:
                        self.handle_command(
                            text,
                            chat_id,
                            chat_type=str(chat.get("type") or ""),
                            from_user_id=(msg.get("from") or {}).get("id"),
                        )
                    except Exception as exc:
                        self.client.send_message(self.prefix(f"cmd error: {exc}"), chat_id=chat_id)
            if "callback_query" in upd:
                try:
                    self.handle_callback(upd["callback_query"])
                except Exception as exc:
                    self.client.answer_callback(
                        upd["callback_query"].get("id", ""), f"err:{exc}"[:180]
                    )
        return True
