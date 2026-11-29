from __future__ import annotations

import atexit
import fcntl
import math
import os
import signal
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

import numpy as np
from rich.console import Console

from sysspectogram.audit.processes import list_top_processes
from sysspectogram.audit.report import append_jsonl
from sysspectogram.collect.daemon import CollectDaemon
from sysspectogram.collect.metrics import MetricsCollector
from sysspectogram.collect.shadow import MetricsShadow, record_python_sample
from sysspectogram.config import ROOT, state_root
from sysspectogram.explain.templates import explain_host_anomaly
from sysspectogram.ml.calibration import CalibrationState, detect_drift, feature_attribution
from sysspectogram.ml.infer import load_inferencer
from sysspectogram.notify import notify
from sysspectogram.notify_telegram import TelegramClient
from sysspectogram.perimeter.watcher import PerimeterWatcher
from sysspectogram.preprocess.window import rows_to_matrix
from sysspectogram.net_ip import validate_v6_brute_prefix
from sysspectogram.response.actions import NftBackend
from sysspectogram.response.tokens import TokenStore
from sysspectogram.telegram_bot import TelegramBot, parse_allowed_user_ids
from sysspectogram.alert_text import describe, is_unattributed
from sysspectogram.console_unlock import ConsoleUnlock
from sysspectogram.control_socket import ControlSocketServer, make_handler
from sysspectogram.integrations.webhook import post_webhook
from sysspectogram.agent_bridge import AgentSocketListener
from sysspectogram.kirk_trust import ima_watch_new_lines, probe_kirk_trust
from sysspectogram.risk import apply_kirk_override
from sysspectogram.web.actions import WebControllers
from sysspectogram.web.bus import GLOBAL_BUS, LiveAlert
from sysspectogram.web.server import start_web_server
from sysspectogram.viz.panels import (
    ProcessCpuTracker,
    detect_host_pattern,
    format_host_alert_caption,
    render_alert_panel,
)

console = Console()


def _guard_interrupt(signum, frame):  # noqa: ARG001
    """SIGINT/SIGTERM: same path as Ctrl-C (stop Event is set in run_guard finally)."""
    raise KeyboardInterrupt


def wait_stop(stop: threading.Event, timeout: float) -> bool:
    """Wait up to ``timeout`` seconds, waking at least once a second so SIGINT is not stuck."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    while not stop.is_set():
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        threading.Event.wait(stop, min(1.0, left))
    return True


def _ebpf_path_benign(path: str) -> bool:
    """Desktop / toolchain noise that must not spam Telegram."""
    if not path:
        return True
    if path.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/")):
        return True
    markers = (
        "/.venv/",
        "/venv/",
        "/go/bin/",
        "/.local/bin/",
        "/.cargo/bin/",
        "/.mount_",
        "/tmp/.mount_",
    )
    return any(m in path for m in markers)


def _agent_alert_warrants_telegram(rule_id: str, score: float, threshold: float) -> bool:
    """Keep routine telemetry quiet while retaining score-elevated notifications."""
    quiet_unless_hot = {
        "agent_path_watch",
        "agent_ebpf_execve",
        "agent_ebpf_openat",
        "agent_ebpf",
        "agent_ebpf_connect",
        "agent_network_snapshot",
        "agent_connect_burst",
    }
    return rule_id not in quiet_unless_hot or score >= threshold


def _agent_alert_mirror_record(alert) -> dict:
    """Keep correlation identity and attribution when mirroring agent JSONL."""
    return {
        "schema": "sysspectogram.agent.v1",
        "kind": str(getattr(alert, "kind", "agent") or "agent"),
        "type": "agent",
        "rule_id": str(alert.rule_id),
        "severity": str(alert.severity),
        "message": str(alert.message),
        "host_id": str(getattr(alert, "host_id", "") or ""),
        "ts": float(alert.ts),
        "pid": alert.pid,
        "ppid": alert.ppid,
        "boot_id": alert.boot_id,
        "process_start_time_ticks": alert.process_start_time_ticks,
        "comm": alert.comm,
        "path": alert.path,
        "event_id": alert.event_id,
        "source": alert.source,
        "source_quality": alert.source_quality,
        "timestamp_source": alert.timestamp_source,
        "extras": dict(alert.extras or {}),
    }


def _agent_metrics_history_args(agent_cfg: dict, advertised_help: str) -> list[str]:
    """Pass the optional history flag only when a non-default value is supported."""
    if not bool(agent_cfg.get("metrics", True)):
        return []
    try:
        history = int(agent_cfg.get("metrics_history", 60))
    except (TypeError, ValueError, OverflowError):
        history = 60
    if history == 60 or "--metrics-history" not in advertised_help:
        return []
    return ["--metrics-history", str(history)]


def _agent_metrics_history_support(bin_path: str | Path) -> str:
    """Return agent help text, or empty when the optional capability probe fails."""
    try:
        proc = subprocess.run(
            [str(bin_path), "--help"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def _agent_network_sensor_args(network_cfg: dict, advertised_help: str) -> list[str]:
    """Pass network sensor flags only to agents that advertise both options."""
    if not isinstance(network_cfg, dict) or not bool(network_cfg.get("enabled", False)):
        return []
    if not all(
        option in advertised_help
        for option in ("--network-sensor", "--network-interval-sec")
    ):
        return []
    try:
        interval = int(network_cfg.get("interval_sec", 15))
    except (TypeError, ValueError, OverflowError):
        interval = 15
    interval = max(1, min(interval, 3600))
    return ["--network-sensor", "--network-interval-sec", str(interval)]


def _benign_sudo_sudoers(comm: str | None, path: str | None) -> bool:
    c = (comm or "").rsplit("/", 1)[-1].lower()
    p = path or ""
    if c not in ("sudo", "sudoedit", "su"):
        return False
    return p == "/etc/sudoers" or p.startswith("/etc/sudoers.d/") or "/etc/sudoers" in p


def _resolve(path: str | Path) -> Path:
    """Resolve relative paths. Runtime dirs follow SYSSPECTOGRAM_HOME via state_root()."""
    from sysspectogram.config import resolve_runtime_path

    return resolve_runtime_path(path)


def _write_private(path: Path, text: str) -> None:
    """Write a secret readable by the owner only (0600)."""
    from sysspectogram.secret_file import write_secret_file

    write_secret_file(path, text if text.endswith("\n") else text + "\n")


def _drop_file(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _event_snapshot(ts: float | None, title: str, score: float | None = None) -> bytes | None:
    """Metrics spectrogram for the 2 minutes before an event (None if no data)."""
    if not ts:
        return None
    try:
        from sysspectogram.config import state_root
        from sysspectogram.timeseries.store import TimeseriesStore
        from sysspectogram.viz.snapshot import render_window

        store = TimeseriesStore(state_root() / "state" / "timeseries.sqlite")
        try:
            return render_window(store, float(ts) - 120.0, float(ts) + 60.0, title=title, score=score)
        finally:
            store.close()
    except Exception:
        return None


def _clear_guard_pidfile(pid: int) -> None:
    """Drop state/guard.pid on a clean stop, so the agent does not raise guard_down.

    A crash leaves the pidfile behind on purpose: that is the case the agent must report.
    """
    gp = _resolve("state/guard.pid")
    try:
        if gp.read_text(encoding="utf-8").strip() == str(pid):
            gp.unlink()
    except OSError:
        pass


def _running_agent_pid(pidfile: Path) -> int | None:
    """PID from the agent pidfile if that process is alive and really is the agent."""
    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace")
    except (OSError, ValueError):
        return None
    return pid if "sysspectogram-agent" in cmdline else None


def _root_watch_python_should_poll(agent_on: bool, agent_pid: int | None) -> bool:
    """True when the Python poller must run this cycle (agent missing or disabled)."""
    if not agent_on:
        return True
    return agent_pid is None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _running_guard_pid(pidfile: Path) -> int | None:
    """PID from state/guard.pid if that process is still a live guard."""
    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if pid <= 0 or pid == os.getpid() or not _pid_alive(pid):
        return None
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace")
    except OSError:
        return None
    if "sysspectogram" in cmdline and "guard" in cmdline:
        return pid
    return None


def _acquire_guard_lock() -> object | None:
    """Exclusive flock so only one guard owns the agent socket / Telegram.

    Returns an open file object that must stay alive for the process lifetime,
    or None if another guard already holds the lock.
    """
    lock_path = _resolve("state/guard.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        other = _running_guard_pid(_resolve("state/guard.pid"))
        fh.close()
        console.print(
            f"[red]guard[/] another instance is already running"
            + (f" (pid {other})" if other else "")
            + " — refuse to start a second one (would steal the agent socket and spam Telegram)"
        )
        return None
    fh.seek(0)
    fh.truncate()
    fh.write(f"{os.getpid()}\n")
    fh.flush()

    def _release() -> None:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            fh.close()
        except OSError:
            pass

    atexit.register(_release)
    return fh


def _heatmap_png_bytes(window: np.ndarray) -> bytes | None:
    """Legacy single-panel fallback (prefer render_alert_panel)."""
    try:
        import cv2

        img = np.clip(window, 0.0, 1.0)
        img_u8 = (img * 255.0).astype(np.uint8)
        h, w = img_u8.shape
        vis = cv2.resize(img_u8, (w * 8, h * 4), interpolation=cv2.INTER_NEAREST)
        ok, buf = cv2.imencode(".png", vis)
        if not ok:
            return None
        return bytes(buf)
    except Exception:
        return None


def run_guard(
    *,
    artifacts_dir: Path | None,
    config: dict,
    telegram: bool = False,
    dry_run_actions: bool = False,
    duration_sec: float | None = None,
    jsonl_out: Path | None = None,
    enable_web: bool = False,
) -> None:
    # Container metrics are cgroup-scoped - warn early.
    if Path("/.dockerenv").exists():
        console.print(
            "[yellow]WARNING[/] running inside Docker: host CPU/mem/net may not match bare metal. "
            "Prefer native install for monitor/guard."
        )

    host_cfg = config.get("host", {})
    per_cfg = config.get("perimeter", {})
    agent_cfg = dict(config.get("agent") or {})
    from sysspectogram.telegram_agent_settings import AgentTelegramSettings

    agent_telegram_settings = AgentTelegramSettings.load(
        _resolve("state/agent_runtime.json"),
        float(agent_cfg.get("score_threshold", 0.65)),
    )
    mon_cfg = config.get("monitor", {})
    col_cfg = config.get("collector", {})
    tg_cfg = config.get("telegram", {})
    ui_lang = str((config.get("ui") or {}).get("lang") or "en").strip().lower()
    if ui_lang not in ("en", "ru"):
        ui_lang = "en"
    notify_lang = ui_lang  # type: ignore[assignment]
    recon_cfg = config.get("recon", {})
    web_cfg = config.get("web") or {}
    ens_cfg = config.get("ensemble") or {}
    host_weight = float(ens_cfg.get("host_weight", 0.6))
    agent_weight = float(ens_cfg.get("agent_weight", 0.4))
    load_name = str(config.get("load_profile") or "lite")
    risk_state: dict[str, float] = {"agent": 0.0}
    from sysspectogram.timeseries.rates import AlertRateMeter

    rate_meter = AlertRateMeter()
    agent_half_life_sec = float(
        (config.get("agent") or {}).get("score_half_life_sec", 60.0)
    )
    console.print(f"[cyan]load_profile[/] {load_name} (lite=small VPS, full=large VDS)")
    gc_cfg = dict(config.get("guard_core") or {})
    ml_cfg_top = dict(config.get("ml") or {})
    from sysspectogram.guard_core_bridge import (
        append_shadow_diff,
        find_bin,
        run_once_metrics,
        shadow_compare_metrics,
    )
    from sysspectogram.ml.rule_thresholds import RuleThresholdStore

    gc_shadow = bool(gc_cfg.get("shadow", False))
    gc_use_metrics = bool(gc_cfg.get("use_for_metrics", False))
    gc_bin = find_bin(gc_cfg.get("bin"))
    gc_bin_sha = gc_cfg.get("bin_sha256")
    gc_expect_sha = str(gc_bin_sha).strip() if gc_bin_sha else None
    gc_shadow_path = _resolve(gc_cfg.get("shadow_path") or "reports/guard_core_shadow.jsonl")
    try:
        gc_shadow_iv = float(gc_cfg.get("shadow_interval_sec") or 30.0)
    except (TypeError, ValueError):
        gc_shadow_iv = 30.0
    if gc_shadow_iv < 5.0:
        gc_shadow_iv = 30.0
    try:
        gc_metrics_iv = float(gc_cfg.get("metrics_interval_sec") or 5.0)
    except (TypeError, ValueError):
        gc_metrics_iv = 5.0
    if gc_metrics_iv < 1.0:
        gc_metrics_iv = 5.0
    _gc_shadow_at = {"t": 0.0}
    _gc_metrics_at = {"t": 0.0, "cache": None}
    if gc_shadow or gc_use_metrics:
        console.print(
            f"[cyan]guard-core[/] bin={gc_bin or 'missing'} "
            f"shadow={gc_shadow} use_for_metrics={gc_use_metrics} "
            f"sha_pin={'yes' if gc_expect_sha else 'no'}"
        )
    rule_thresholds = RuleThresholdStore(
        _resolve(ml_cfg_top.get("thresholds_path") or "state/rule_thresholds.json"),
        enabled=bool(ml_cfg_top.get("adaptive_thresholds", True)),
    )

    def _apply_guard_core(row: dict) -> dict:
        rust = None
        now_m = time.monotonic()
        want_shadow = gc_shadow and (now_m - float(_gc_shadow_at["t"]) >= gc_shadow_iv)
        want_refresh = gc_use_metrics and (
            now_m - float(_gc_metrics_at["t"]) >= gc_metrics_iv
            or _gc_metrics_at["cache"] is None
        )
        if want_shadow or want_refresh:
            try:
                rust = run_once_metrics(gc_bin, expect_sha256=gc_expect_sha)
            except Exception:
                rust = None
            if want_refresh and rust is not None:
                _gc_metrics_at["t"] = now_m
                _gc_metrics_at["cache"] = rust
        if want_shadow:
            _gc_shadow_at["t"] = now_m
            try:
                if rust is None:
                    append_shadow_diff(
                        gc_shadow_path,
                        {
                            "ts": time.time(),
                            "error": "guard-core metrics unavailable",
                            "bin": str(gc_bin) if gc_bin else None,
                        },
                    )
                else:
                    append_shadow_diff(gc_shadow_path, shadow_compare_metrics(row, rust))
            except Exception as exc:
                console.print(f"[yellow]guard-core shadow[/] {exc}")
        cached = _gc_metrics_at.get("cache") if isinstance(_gc_metrics_at.get("cache"), dict) else None
        if gc_use_metrics and cached:
            merged = dict(row)
            merged["cpu_percent"] = cached.get("cpu_percent")
            merged["mem_percent"] = cached.get("mem_percent")
            return merged
        return row

    import os
    webapp_url = (
        os.environ.get("WEBAPP_URL")
        or os.environ.get("SYSPECTOGRAM_WEB_URL")
        or web_cfg.get("public_url")
    )

    host_id = host_cfg.get("id") or socket.gethostname()
    state_path = _resolve(per_cfg.get("state_path", "state/perimeter.json"))
    # One guard only: multiple instances steal the AF_UNIX agent socket and flood agent_down.
    _guard_lock = _acquire_guard_lock()
    if _guard_lock is None:
        raise SystemExit(2)
    # Agent self-protect: publish guard pid for Rust twin watch
    try:
        gp = _resolve("state/guard.pid")
        gp.parent.mkdir(parents=True, exist_ok=True)
        gp.write_text(f"{os.getpid()}\n", encoding="utf-8")
    except OSError:
        pass
    denylist_paths = [_resolve(p) for p in per_cfg.get("denylist_paths", [])]
    suspicious_domains = set(per_cfg.get("suspicious_domains") or [])

    client = TelegramClient(
        token=tg_cfg.get("bot_token") or None,
        chat_id=tg_cfg.get("chat_id") or None,
        api_proxy=tg_cfg.get("api_proxy") or None,
    )
    if not tg_cfg.get("token_secret"):
        console.print(
            "[yellow]WARNING[/] telegram.token_secret / TELEGRAM_TOKEN_SECRET unset - "
            "ephemeral HMAC secret for this process only"
        )
    tokens = TokenStore(secret=tg_cfg.get("token_secret"))
    resp_cfg_early = dict(config.get("response") or {})
    from sysspectogram.response.actions import policy_from_config

    try:
        ssh_port, https_egress = policy_from_config(config)
    except ValueError as exc:
        console.print(f"[red]config refused[/] {exc}")
        raise SystemExit(2) from exc
    nft = NftBackend(
        never_ban_cidrs=[str(x) for x in (resp_cfg_early.get("never_ban_cidrs") or [])],
        ssh_port=ssh_port,
        https_egress_cidrs=https_egress,
        allow_private_bans=bool(resp_cfg_early.get("allow_private_bans", False)),
    )
    try:
        nft.reconcile_kirk_from_disk()
    except Exception as exc:
        console.print(f"[yellow]kirk deadline reconcile[/] {exc}")

    kirk_cfg = dict(config.get("kirk") or {})
    kirk_enabled = bool(kirk_cfg.get("enabled", False))
    kirk_auto_isolate = bool(kirk_cfg.get("auto_isolate", False))
    kirk_auto_isolate_host_risk = bool(kirk_cfg.get("auto_isolate_host_risk", False))
    from sysspectogram.confirm_streak import ConfirmStreak

    kirk_confirm = ConfirmStreak(
        need=int(kirk_cfg.get("confirm_streak", 2)),
        ttl_sec=float(kirk_cfg.get("confirm_ttl_sec", 180)),
    )
    kirk_host_risk_threshold = float(kirk_cfg.get("host_risk_threshold", 0.99))
    kirk_allow_cidrs = list(kirk_cfg.get("allow_ssh_cidrs") or [])
    kirk_isolate_ttl = float(kirk_cfg.get("isolate_ttl_sec", 3600))
    kirk_status: dict = {"trust": "best-effort", "report": None, "isolated": False}
    from sysspectogram.alerts import AlertFanout

    alert_fanout = AlertFanout.from_config(config)
    if kirk_enabled:
        trust_mode = str(kirk_cfg.get("trust") or "auto").strip().lower()
        allowed_labels = {"best-effort", "measured", "auto"}
        if trust_mode in ("auto", "measured"):
            report = probe_kirk_trust(require_tpm=bool(kirk_cfg.get("require_tpm", False)))
            kirk_status["report"] = report.to_dict()
            if trust_mode == "auto":
                kirk_status["trust"] = report.trust
            else:
                kirk_status["trust"] = report.trust  # measured only if probe agrees
                if report.trust != "measured":
                    console.print(
                        "[yellow]kirk[/] trust requested measured but probe says best-effort "
                        f"({'; '.join(report.details[:3])})"
                    )
            console.print(
                f"[cyan]kirk trust[/] {kirk_status['trust']} "
                f"ima={report.ima_present} meas={report.ima_measurements} "
                f"sb={report.secure_boot} tpm={report.tpm_present}"
            )
            try:
                GLOBAL_BUS.set_kirk(
                    trust=str(kirk_status["trust"]),
                    isolated=False,
                    details=list(report.details or [])[:6],
                )
            except Exception:
                pass
        elif trust_mode in allowed_labels:
            kirk_status["trust"] = trust_mode
            console.print(f"[cyan]kirk trust[/] {kirk_status['trust']} (forced)")
        else:
            # reject out-of-band / trash labels until VMI ships
            kirk_status["trust"] = "best-effort"
            console.print(
                f"[yellow]kirk[/] unknown trust={trust_mode!r} -> best-effort "
                "(out-of-band needs a separate trust domain; see docs/VMI.md)"
            )
        if kirk_cfg.get("vmi"):
            console.print(
                f"[cyan]kirk.vmi[/] on backend={kirk_cfg.get('vmi_backend', 'mock')} "
                "read-only cross-check (docs/VMI.md)"
            )

    from sysspectogram.process_labels import ProcessLabelStore
    from sysspectogram.feedback_learn import FeedbackLearner
    from sysspectogram.agent_auth import ensure_secret
    from sysspectogram.response_audit import ResponseAudit
    from sysspectogram.host_probe import recommend, save_probe

    feedback = ProcessLabelStore(_resolve("state/process_labels.json"))
    # also migrate legacy path if present
    legacy_fb = _resolve("state/operator_feedback.json")
    if legacy_fb.exists() and not feedback.list_rules():
        from sysspectogram.process_labels import ProcessLabelStore as _PLS

        tmp = _PLS(legacy_fb)
        for r in tmp.list_rules():
            feedback.add_rule(r)
    learner = FeedbackLearner(_resolve("artifacts/feedback"))
    audit = ResponseAudit(_resolve("reports/response_audit.jsonl"))
    hmac_secret = ensure_secret(_resolve("state/agent_hmac.secret"))
    bot_holder: dict[str, TelegramBot | None] = {"bot": None}
    fb_cfg = config.get("feedback") or {}
    widen_rules = fb_cfg.get("widen_rules", "comm_prefix")
    if_refit_enabled = bool(fb_cfg.get("if_refit", False))
    try:
        save_probe(_resolve("state/host_probe.json"), recommend())
    except Exception:
        pass


    siem_cfg = config.get("siem") or {}
    lab_cfg = config.get("lab") or {}
    resp_cfg = config.get("response") or {}
    resp_mode = str(resp_cfg.get("mode") or "observe").strip().lower()
    never_ban = set(str(x) for x in (resp_cfg.get("never_ban_cidrs") or []))
    auto_ban_cfg = dict(per_cfg.get("auto_ban") or {})
    flow_auto_ban = bool((config.get("flow") or {}).get("auto_ban", False))
    from sysspectogram.response.autoban_policy import derive_auto_ban_rules

    # Derive auto_ban (+ kirk isolate) from response.mode.
    # flow_syn_burst / flow_port_scan stay alerts unless flow.auto_ban (spoofable SYN_RECV).
    if resp_mode == "observe":
        auto_ban_cfg["enabled"] = False
    elif resp_mode in ("shield", "enforce", "soft", "aggressive"):
        auto_ban_cfg["enabled"] = True
    elif resp_mode == "isolate":
        auto_ban_cfg["enabled"] = True
        kirk_auto_isolate = True
        if not kirk_enabled:
            kirk_enabled = True
            console.print("[cyan]response.mode=isolate[/] enabling kirk for auto-isolate")
    auto_ban_rules: set[str] = derive_auto_ban_rules(
        resp_mode, auto_ban_cfg, flow_auto_ban=flow_auto_ban
    )
    auto_ban_ttl = float(auto_ban_cfg.get("ttl_sec", 3600))
    console.print(
        f"[cyan]response.mode[/] {resp_mode} auto_ban_rules={sorted(auto_ban_rules) or '-'} "
        f"kirk_auto_isolate={kirk_auto_isolate}"
    )
    if resp_mode not in ("observe", "notify", "") and not never_ban:
        console.print(
            "[yellow]never_ban empty[/] under soft+/shield — "
            "run: python -m sysspectogram home seed-never-ban "
            "(or set response.never_ban_cidrs) before auto-ban/lockdown"
        )

    def on_alert(alert, recon):
        rid = str(getattr(alert, "rule_id", "") or "alert")
        sev = str(getattr(alert, "severity", "medium") or "medium")
        try:
            rule_thresholds.record_hit(rid, severity=sev)
            sev = rule_thresholds.effective_severity_adjust(rid, sev)
            alert.severity = sev
        except Exception:
            pass
        try:
            rate_meter.note(
                severity=sev,
                perimeter=True,
                ts=float(getattr(alert, "ts", None) or time.time()),
            )
        except Exception:
            pass
        plain = describe(rid, str(getattr(alert, "message", "") or ""), lang=notify_lang)  # type: ignore[arg-type]
        GLOBAL_BUS.push_alert(
            LiveAlert(
                ts=getattr(alert, "ts", None) or __import__("time").time(),
                severity=sev,
                title=plain.title,
                body=f"{plain.what}\n{plain.action}",
                kind="perimeter",
                rule_id=rid,
                extras={"ip": getattr(alert, "ip", None), "port": getattr(alert, "port", None)},
            )
        )
        bot = bot_holder["bot"]
        if bot is not None:
            bot.send_perimeter_alert(alert, recon)
        try:
            from sysspectogram.response.auto_kill import auto_kill_from_alert

            kill_msg = auto_kill_from_alert(
                alert,
                auto_ban_enabled=bool(auto_ban_cfg.get("enabled")),
                dry_run=bool(dry_run_actions),
            )
            if kill_msg:
                console.print(f"[red]{kill_msg}[/]")
                if bot is not None:
                    bot.client.send_message(bot.prefix(kill_msg))
        except Exception as exc:
            console.print(f"[yellow]perimeter auto_kill failed[/] {exc}")
        webhook = siem_cfg.get("webhook_url")
        if webhook:
            post_webhook(
                webhook,
                {
                    "host_id": host_id,
                    "type": "perimeter",
                    "rule_id": alert.rule_id,
                    "severity": alert.severity,
                    "message": alert.message,
                    "ip": alert.ip,
                    "port": alert.port,
                },
                secret=siem_cfg.get("webhook_secret"),
            )

    def on_auto_ban(alert):
        if not alert.ip:
            return
        from ipaddress import ip_network, ip_address

        try:
            from sysspectogram.net_ip import parse_ban_target

            target = parse_ban_target(
                alert.ip, allow_private=bool(resp_cfg.get("allow_private_bans", False))
            )
            if "/" in target:
                ban_net = ip_network(target, strict=False)
                for cidr in never_ban:
                    try:
                        if ban_net.overlaps(ip_network(cidr, strict=False)):
                            console.print(f"[yellow]never_ban[/] skip {alert.ip} ({cidr})")
                            return
                    except ValueError:
                        continue
            else:
                addr = ip_address(target)
                for cidr in never_ban:
                    try:
                        if addr in ip_network(cidr, strict=False):
                            console.print(f"[yellow]never_ban[/] skip {alert.ip} ({cidr})")
                            return
                    except ValueError:
                        continue
        except ValueError as exc:
            detail = str(exc)
            if "private" in detail.lower() or "cgnat" in detail.lower() or "ula" in detail.lower():
                console.print(f"[yellow]auto_ban skip[/] refuse private {alert.ip!r}")
            else:
                console.print(f"[yellow]auto_ban skip[/] invalid ip={alert.ip!r}")
            return
        ttl = auto_ban_ttl
        # OSINT 2.0: scale ban TTL by recon_score when present on extras / recent dossier
        score = None
        try:
            score = float((alert.extras or {}).get("recon_score"))
        except (TypeError, ValueError):
            score = None
        if score is None:
            try:
                from sysspectogram.osint.score import load_recent_hits

                for row in load_recent_hits(_resolve("reports/recon/recon_dossier.jsonl"), window_sec=900):
                    if row.get("ip") == alert.ip:
                        score = float(row.get("recon_score") or 0)
                        break
            except Exception:
                pass
        if score is not None:
            # 0.0 -> 0.5x ttl, 1.0 -> 3x ttl
            ttl = max(300.0, auto_ban_ttl * (0.5 + 2.5 * min(1.0, max(0.0, score))))
        # fail2ban-style repeated-offender multiplier — skip while still in the set
        already_banned = False
        try:
            listed = nft.list_bans() if hasattr(nft, "list_bans") else []
            already_banned = any(str(getattr(b, "ip", b)) == str(alert.ip) for b in (listed or []))
        except Exception:
            already_banned = False
        if not already_banned:
            try:
                from sysspectogram.response.actions import DEFAULT_MAX_BAN_TTL_SEC
                from sysspectogram.response.ban_increment import next_ttl

                incr_on = bool(resp_cfg.get("ban_increment", True))
                max_ttl = float(resp_cfg.get("max_ban_ttl_sec", DEFAULT_MAX_BAN_TTL_SEC))
                ttl = next_ttl(
                    str(alert.ip),
                    base_ttl=ttl,
                    max_ban_ttl_sec=max_ttl,
                    enabled=incr_on,
                )
            except Exception:
                pass
        msg = nft.ban_ip(alert.ip, ttl_sec=ttl, dry_run=dry_run_actions)
        from sysspectogram.response.actions import classify_ban_message

        ban_res = classify_ban_message(msg, ip=str(alert.ip))
        if ban_res.ok:
            console.print(f"[red]auto-ban[/] {msg} (ttl={ttl:.0f}s score={score})")
            tg_line = f"AUTO-BAN {msg}"
        elif ban_res.skipped:
            console.print(f"[yellow]auto-ban skip[/] {msg}")
            tg_line = f"BAN SKIPPED ({msg})"
        else:
            console.print(f"[red]auto-ban FAILED[/] {msg} (ttl={ttl:.0f}s score={score})")
            tg_line = f"BAN FAILED {alert.ip}: {msg}"
        if bot_holder["bot"] is not None:
            try:
                bot_holder["bot"].client.send_message(bot_holder["bot"].prefix(tg_line))
            except Exception:
                pass

    watcher = PerimeterWatcher(
        host_id=host_id,
        fail_threshold=int(per_cfg.get("fail_threshold", 8)),
        fail_window_sec=float(per_cfg.get("fail_window_sec", 60)),
        v6_brute_prefix=validate_v6_brute_prefix(per_cfg.get("v6_brute_prefix", 0)),
        scan_unique_ips=(
            int(per_cfg["scan_unique_ips"]) if "scan_unique_ips" in per_cfg else None
        ),
        scan_unique_ports=(
            int(per_cfg["scan_unique_ports"]) if "scan_unique_ports" in per_cfg else None
        ),
        scan_window_sec=float(per_cfg.get("scan_window_sec", 60)),
        public_ports=(
            [int(p) for p in per_cfg.get("public_ports")]
            if per_cfg.get("public_ports") is not None
            else None
        ),
        denylist_paths=denylist_paths,
        suspicious_domains=suspicious_domains,
        state_path=state_path,
        jsonl_out=_resolve(jsonl_out or per_cfg.get("jsonl_out", "reports/perimeter.jsonl")),
        recon_dir=_resolve(recon_cfg.get("dir", "reports/recon")),
        recon_cooldown_sec=float(recon_cfg.get("cooldown_sec", 900)),
        auto_recon=bool(recon_cfg.get("auto", False)),
        include_nmap=bool(recon_cfg.get("nmap", False)),
        lab_nmap_targets=list(lab_cfg.get("nmap_targets") or ["127.0.0.1", "::1"]),
        passive_dns_url=recon_cfg.get("passive_dns_url"),
        poll_sec=float(per_cfg.get("poll_sec", 2.0)),
        alert_new_egress=bool(per_cfg.get("alert_new_egress", False)),
        on_alert=on_alert,
        on_auto_ban=on_auto_ban if auto_ban_rules else None,
        nft=nft,
        auto_ban_rules=auto_ban_rules,
        auto_ban_ttl_sec=auto_ban_ttl,
        dry_run=bool(dry_run_actions),
    )

    # Live swap: guard-core serve owns RuleEngine + decide_risk when enabled.
    gc_use_rules = bool(gc_cfg.get("use_for_rules", True))
    gc_use_risk = bool(gc_cfg.get("use_for_risk", True))
    gc_sock = _resolve(gc_cfg.get("socket") or "state/guard-core.sock")
    _gc_serve_proc = None
    if gc_use_rules or gc_use_risk:
        try:
            from sysspectogram.guard_core_client import (
                GuardCoreClient,
                RemoteRuleEngine,
                ensure_guard_core_serve,
                set_risk_client,
            )

            _gc_serve_proc = ensure_guard_core_serve(gc_sock, bin_path=gc_bin)
            # brief wait for bind
            for _ in range(20):
                if Path(gc_sock).is_socket():
                    break
                time.sleep(0.05)
            gc_client = GuardCoreClient(gc_sock)
            if gc_client.available():
                console.print(f"[cyan]guard-core serve[/] {gc_sock}")
                if gc_use_risk:
                    set_risk_client(gc_client)
                if gc_use_rules:
                    py_engine = watcher.engine
                    remote = RemoteRuleEngine(gc_client, fallback=py_engine)
                    remote.allowlist = set(getattr(py_engine, "allowlist", set()) or set())
                    remote.set_public_ports(set(getattr(py_engine, "public_ports", {80, 443}) or {80, 443}))
                    remote.set_listening_ports(set(getattr(py_engine, "listening_ports", set()) or set()))
                    remote.fail_threshold = int(getattr(py_engine, "fail_threshold", 8))
                    remote.scan_unique_ports = int(getattr(py_engine, "scan_unique_ports", 10))
                    gc_client.configure_rules(
                        fail_threshold=remote.fail_threshold,
                        scan_unique_ports=remote.scan_unique_ports,
                        public_ports=sorted(remote.public_ports),
                        listening_ports=sorted(remote.listening_ports),
                        allowlist=sorted(remote.allowlist),
                    )
                    watcher.engine = remote
                    console.print("[cyan]guard-core[/] RuleEngine live (Rust); Python fallback on socket error")
            else:
                console.print(f"[yellow]guard-core serve unavailable[/] {gc_sock} — Python rules/risk")
        except Exception as exc:
            console.print(f"[yellow]guard-core live swap[/] {exc}")

    bot = None

    unlock_file = _resolve("state/unlock.code")

    def _print_unlock(code: str | None) -> None:
        # The code never goes to the log or to Telegram: it is written 0600 to state/unlock.code,
        # shown in the Control Center on request, and removed once the pairing succeeds.
        if code is None:
            _drop_file(unlock_file)
            console.print("[green]telegram unlocked[/] - pairing code used and removed")
            return
        _write_private(unlock_file, code)
        console.print("")
        console.print(
            "[bold red]TELEGRAM UNLOCK CODE[/] saved to state/unlock.code "
            "(Control Center: Overview -> Show code)"
        )
        console.print("[dim]Stolen bot token alone cannot control the host without this code.[/]")
        console.print("")

    # Shared unlock for Telegram + Mini App + control socket (CC)
    want_unlock = bool(tg_cfg.get("require_console_unlock", True))
    web_on = bool(enable_web or web_cfg.get("enabled"))
    want_telegram = bool(telegram or tg_cfg.get("enabled"))
    tg_on = bool(want_telegram and client.configured)
    has_bot_creds = bool(tg_cfg.get("bot_token") and tg_cfg.get("chat_id"))
    unlock_enabled = want_unlock and (
        tg_on or web_on or bool(webapp_url) or has_bot_creds
    )
    unlock_gate = ConsoleUnlock(
        enabled=unlock_enabled,
        ttl_sec=float(tg_cfg.get("unlock_ttl_sec", 0)),
        code_ttl_sec=float(tg_cfg.get("unlock_code_ttl_sec", 300)),
        code_len=int(tg_cfg.get("unlock_code_len", 10)),
        on_code=_print_unlock,
        persist_path=_resolve("state/control.unlocked")
        if float(tg_cfg.get("unlock_ttl_sec", 0)) <= 0
        else None,
    )
    if unlock_gate.enabled and unlock_gate.pending_code:
        _print_unlock(unlock_gate.pending_code)

    if want_telegram and client.configured:
        alert_log_path = _resolve("reports/alerts.jsonl")
        for sink in (config.get("alerts") or {}).get("sinks") or ():
            if isinstance(sink, dict) and str(sink.get("type") or "") == "file":
                alert_log_path = _resolve(sink.get("path") or "reports/alerts.jsonl")
                break
        bot = TelegramBot(
            client,
            watcher=watcher,
            nft=nft,
            tokens=tokens,
            host_id=host_id,
            dry_run=dry_run_actions,
            config=config,
            recon_dir=_resolve(recon_cfg.get("dir", "reports/recon")),
            report_path=_resolve(per_cfg.get("jsonl_out", "reports/perimeter.jsonl")),
            model_dir=artifacts_dir,
            project_root=ROOT,
            allow_destructive_sims=bool(tg_cfg.get("allow_destructive_sims", False)),
            lab_nmap_targets=list(lab_cfg.get("nmap_targets") or ["127.0.0.1", "::1"]),
            include_nmap=bool(recon_cfg.get("nmap", False)),
            webapp_url=webapp_url,
            unlock=unlock_gate,
            kirk_status=kirk_status,
            response_mode=resp_mode,
            feedback=feedback,
            learner=learner,
            audit=audit,
            widen_rules=widen_rules,
            if_refit=if_refit_enabled,
            supply_chain=config.get("supply_chain") or {},
            lang=notify_lang,
            allowed_user_ids=parse_allowed_user_ids(tg_cfg),
            tg_cfg=tg_cfg,
            agent_settings=agent_telegram_settings,
            log_paths={
                "agent": _resolve(agent_cfg.get("jsonl") or "reports/agent.jsonl"),
                "perimeter": _resolve(per_cfg.get("jsonl_out") or "reports/perimeter.jsonl"),
                "alerts": alert_log_path,
            },
        )
        if unlock_gate.enabled:
            try:
                # One language only; skip if we already announced this process start.
                announce = _resolve("state/unlock.tg_announced")
                already = False
                try:
                    if announce.is_file():
                        raw = announce.read_text(encoding="utf-8").strip()
                        # Same pending code → do not spam Telegram on restart loops.
                        already = raw == str(unlock_gate.pending_code or "")
                except OSError:
                    already = False
                if not already:
                    if notify_lang == "ru":
                        locked_msg = (
                            "Управление заблокировано после запуска.\n"
                            "Откройте Control Center → Показать код, затем отправьте боту:\n"
                            "/unlock КОД"
                        )
                    else:
                        locked_msg = (
                            "Control is locked after guard start.\n"
                            "Open Control Center → Show code, then send the bot:\n"
                            "/unlock CODE"
                        )
                    client.send_message(bot.prefix(locked_msg))
                    try:
                        _write_private(announce, str(unlock_gate.pending_code or ""))
                    except OSError:
                        pass
            except Exception:
                pass
        bot_holder["bot"] = bot
        console.print(f"[green]telegram enabled[/] lang={notify_lang}")
    elif want_telegram:
        console.print("[yellow]telegram requested but TELEGRAM_BOT_TOKEN/CHAT_ID missing[/]")

    stop = threading.Event()

    prom_cfg = config.get("prometheus") or {}
    prom_enabled = bool(prom_cfg.get("enabled"))
    if prom_enabled:
        try:
            from sysspectogram.metrics_prom import GLOBAL_PROM, start_prom_server

            ph = str(prom_cfg.get("host") or "127.0.0.1")
            pp = int(prom_cfg.get("port") or 9108)
            start_prom_server(ph, pp)
            GLOBAL_PROM.set_gauge(
                "sysspectogram_prom_up",
                1.0,
                help_text="Prometheus exporter started",
                labels={"host": host_id},
            )
            console.print(f"[cyan]prometheus[/] http://{ph}:{pp}/metrics")
        except Exception as exc:
            console.print(f"[yellow]prometheus start failed[/] {exc}")
            prom_enabled = False

    httpd = None
    control_srv = None
    GLOBAL_BUS.set_host(host_id, 0.5, model_loaded=bool(artifacts_dir))
    controllers = WebControllers(
        bus=GLOBAL_BUS,
        nft=nft,
        watcher=watcher,
        dry_run=dry_run_actions,
        lab_nmap_targets=list(lab_cfg.get("nmap_targets") or ["127.0.0.1", "::1"]),
        include_nmap=bool(recon_cfg.get("nmap", False)),
        recon_dir=_resolve(recon_cfg.get("dir", "reports/recon")),
        unlock_ok=unlock_gate.unlocked if unlock_gate.enabled else None,
        feedback=feedback,
    )
    control_path = _resolve("state/control.sock")
    try:
        control_srv = ControlSocketServer(
            control_path,
            handler=make_handler(
                controllers,
                unlock_gate=unlock_gate if unlock_gate.enabled else None,
            ),
        )
        control_srv.start()
        console.print(f"[bold]control socket[/] {control_path}")
    except Exception as exc:
        console.print(f"[yellow]control socket[/] {exc}")
        control_srv = None
    if enable_web or bool(web_cfg.get("enabled")):
        bind = str(web_cfg.get("host") or "127.0.0.1")
        port = int(web_cfg.get("port") or 8765)
        httpd = start_web_server(
            GLOBAL_BUS,
            host=bind,
            port=port,
            bot_token=tg_cfg.get("bot_token"),
            allowed_chat_id=tg_cfg.get("chat_id"),
            allowed_user_ids=parse_allowed_user_ids(tg_cfg),
            public_url=webapp_url,
            controllers=controllers,
            unlock=unlock_gate if unlock_gate.enabled else None,
        )
        console.print(f"[bold]web dashboard[/] http://{bind}:{port}/")
        if webapp_url:
            console.print(f"[cyan]Mini App URL[/] {webapp_url}")
            try:
                res = client.set_chat_menu_button_webapp("Dashboard", webapp_url)
                if res.get("ok"):
                    console.print("[green]Telegram menu button -> Dashboard[/]")
            except Exception as exc:
                console.print(f"[yellow]menu button[/] {exc}")

    def perimeter_loop():
        t0 = time.monotonic()
        while not stop.is_set():
            try:
                from sysspectogram.response.mode_rollback import maybe_rollback_mode

                if maybe_rollback_mode(watcher=watcher, nft=nft):
                    console.print(
                        "[yellow]mode rollback[/] response.mode reverted to observe "
                        "(deadline passed; run: home confirm-mode before next switch)"
                    )
                watcher.tick()
            except Exception as exc:
                console.print(f"[yellow]perimeter tick[/] {exc}")
            if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                break
            wait_stop(stop, watcher.poll_sec)
        watcher.persist()

    def telegram_loop():
        if bot is None:
            return
        t0 = time.monotonic()
        health_h = float(tg_cfg.get("health_ping_hours") or 0)
        health_period = health_h * 3600.0 if health_h > 0 else 0.0
        last_health = time.monotonic()
        fail_streak = 0
        while not stop.is_set():
            try:
                ok = bot.poll_once(timeout=2)
                if ok:
                    fail_streak = 0
                else:
                    fail_streak += 1
                    backoff = min(60.0, 2.0 * (2 ** min(fail_streak - 1, 5)))
                    console.print(f"[yellow]tg poll[/] API not ok; backoff {backoff:.0f}s")
                    wait_stop(stop, backoff)
                    continue
            except Exception as exc:
                fail_streak += 1
                backoff = min(60.0, 2.0 * (2 ** min(fail_streak - 1, 5)))
                console.print(f"[yellow]tg poll[/] {exc}; backoff {backoff:.0f}s")
                wait_stop(stop, backoff)
                continue
            if health_period > 0 and (time.monotonic() - last_health) >= health_period:
                last_health = time.monotonic()
                try:
                    bot.client.send_message(bot.prefix(bot._status_text()))
                except Exception as exc:
                    console.print(f"[yellow]health ping[/] {exc}")
            if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                break
            try:
                nft.list_bans()
                if kirk_status.get("isolated") and getattr(nft, "_kirk_expires", None) is None:
                    kirk_status["isolated"] = False
                    try:
                        GLOBAL_BUS.set_kirk(isolated=False)
                    except Exception:
                        pass
            except Exception:
                pass

    def _open_timeseries():
        """Open the SQLite timeseries store (feeds the Control Center Live tab)."""
        ts_cfg = config.get("timeseries") or {}
        if not bool(ts_cfg.get("enabled", True)):
            return None
        from sysspectogram.timeseries.store import TimeseriesStore

        ts_rel = Path(str(ts_cfg.get("path") or "state/timeseries.sqlite"))
        ts_path = ts_rel if ts_rel.is_absolute() else state_root() / ts_rel
        console.print(f"timeseries -> {ts_path}")
        return TimeseriesStore(ts_path)

    def host_loop():
        web_on = enable_web or bool(web_cfg.get("enabled"))
        runtime = str(config.get("runtime") or "onnx").strip().lower()
        # Prefer ONNX when artifacts exist; without artifacts always keep metrics-only path
        # (do not early-return for onnx/torch — that would kill host timeseries on headless VPS).
        if runtime == "notorch" or artifacts_dir is None or not artifacts_dir.exists():
            if runtime == "notorch":
                console.print("[cyan]runtime=notorch[/] host CNN off - perimeter + agent risk only")
            elif artifacts_dir is None or not artifacts_dir.exists():
                console.print(
                    f"[yellow]no model artifacts; runtime={runtime} → metrics-only "
                    "(perimeter + agent; install cnn.onnx for host ML)[/]"
                )
            if artifacts_dir is None or not artifacts_dir.exists() or runtime == "notorch":
                # metrics-only feed for the live web UI + agent fuse
                collector = MetricsCollector(
                    max_cores=int(col_cfg.get("max_cores", 16)),
                    socket_sample_every=int(col_cfg.get("socket_sample_every", 5)),
                )
                daemon = CollectDaemon(collector, interval_sec=1.0, buffer_size=None)
                mon_cfg_local = config.get("monitor") or {}
                try:
                    interval_sec = float(mon_cfg_local.get("interval_sec", 5))
                    if not math.isfinite(interval_sec) or interval_sec <= 0:
                        raise ValueError(interval_sec)
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        f"monitor.interval_sec invalid ({mon_cfg_local.get('interval_sec')!r}): {exc}"
                    ) from exc
                last_print = 0.0
                # notorch: no host CNN, so host_risk mirrors the fused agent/perimeter risk
                nt_store = _open_timeseries()

                def on_metrics(row: dict) -> None:
                    nonlocal last_print
                    compare_agent_metrics(row)
                    row = _apply_guard_core(row)
                    if stop.is_set():
                        raise KeyboardInterrupt
                    ascore = float(risk_state.get("agent", 0.0))
                    now = time.monotonic()
                    GLOBAL_BUS.push_sample(
                        cpu=float(row.get("cpu_percent") or 0.0),
                        mem=float(row.get("mem_percent") or 0.0),
                        net=float(
                            row.get("net_packets_sent_per_s")
                            or row.get("net_packets_recv_per_s")
                            or 0.0
                        ),
                        agent_score=ascore,
                        risk=ascore,
                        pattern="live metrics",
                        load_profile=load_name,
                    )
                    if nt_store is not None:
                        try:
                            payload = {
                                "cpu_percent": row.get("cpu_percent"),
                                "mem_percent": row.get("mem_percent"),
                                "swap_percent": row.get("swap_percent"),
                                "net_bytes_sent_per_s": row.get("net_bytes_sent_per_s"),
                                "net_bytes_recv_per_s": row.get("net_bytes_recv_per_s"),
                                "disk_read_bytes_per_s": row.get("disk_read_bytes_per_s"),
                                "disk_write_bytes_per_s": row.get("disk_write_bytes_per_s"),
                                "gpu_util_percent": row.get("gpu_util_percent"),
                                "gpu_mem_percent": row.get("gpu_mem_percent"),
                                "agent_score": ascore,
                                "host_risk": ascore,
                            }
                            payload.update(rate_meter.snapshot(time.time()))
                            nt_store.write_many(payload)
                            nt_store.flush()
                            nt_store.maybe_rollup()
                        except Exception as exc:
                            console.print(f"[yellow]timeseries write[/] {exc}")
                    if now - last_print >= interval_sec:
                        last_print = now
                        console.print(f"host ok risk={ascore:.3f} host=0.000 agent={ascore:.3f} (notorch)")

                try:
                    daemon.run(duration_sec=duration_sec, on_sample=on_metrics)
                except KeyboardInterrupt:
                    return
                return
        try:
            infer = load_inferencer(
                artifacts_dir,
                runtime=runtime,
                supply_chain=config.get("supply_chain") or {},
            )
        except Exception as exc:
            console.print(
                f"[yellow]host ML unavailable[/] {exc} — falling back to metrics-only"
            )
            # Same path as missing artifacts: keep timeseries + agent fuse alive.
            collector = MetricsCollector(
                max_cores=int(col_cfg.get("max_cores", 16)),
                socket_sample_every=int(col_cfg.get("socket_sample_every", 5)),
            )
            daemon = CollectDaemon(collector, interval_sec=1.0, buffer_size=None)
            mon_cfg_local = config.get("monitor") or {}
            try:
                interval_sec = float(mon_cfg_local.get("interval_sec", 5))
                if not math.isfinite(interval_sec) or interval_sec <= 0:
                    raise ValueError(interval_sec)
            except (TypeError, ValueError) as exc2:
                raise ValueError(
                    f"monitor.interval_sec invalid ({mon_cfg_local.get('interval_sec')!r}): {exc2}"
                ) from exc2
            last_print = 0.0
            nt_store = _open_timeseries()

            def on_metrics_fb(row: dict) -> None:
                nonlocal last_print
                compare_agent_metrics(row)
                row = _apply_guard_core(row)
                if stop.is_set():
                    raise KeyboardInterrupt
                now = time.time()
                ascore, _ = GLOBAL_BUS.agent_score(now)
                if nt_store is not None:
                    try:
                        fb = {
                            "cpu_percent": row.get("cpu_percent"),
                            "mem_percent": row.get("mem_percent"),
                            "swap_percent": row.get("swap_percent"),
                            "net_bytes_sent_per_s": row.get("net_bytes_sent_per_s"),
                            "net_bytes_recv_per_s": row.get("net_bytes_recv_per_s"),
                            "disk_read_bytes_per_s": row.get("disk_read_bytes_per_s"),
                            "disk_write_bytes_per_s": row.get("disk_write_bytes_per_s"),
                            "gpu_util_percent": row.get("gpu_util_percent"),
                            "gpu_mem_percent": row.get("gpu_mem_percent"),
                            "agent_score": ascore,
                            "host_risk": ascore,
                        }
                        fb.update(rate_meter.snapshot(time.time()))
                        nt_store.write_many(fb)
                        nt_store.flush()
                        nt_store.maybe_rollup()
                    except Exception as wexc:
                        console.print(f"[yellow]timeseries write[/] {wexc}")
                if now - last_print >= interval_sec:
                    last_print = now
                    console.print(
                        f"host ok risk={ascore:.3f} host=0.000 agent={ascore:.3f} (ml-fallback)"
                    )

            try:
                daemon.run(duration_sec=duration_sec, on_sample=on_metrics_fb)
            except KeyboardInterrupt:
                return
            return
        columns = infer.columns
        collector = MetricsCollector(
            max_cores=int(col_cfg.get("max_cores", 16)),
            socket_sample_every=int(col_cfg.get("socket_sample_every", 5)),
        )
        buf: deque = deque(maxlen=infer.window_size)
        daemon = CollectDaemon(collector, interval_sec=1.0, buffer_size=None)
        try:
            interval_sec = float(mon_cfg.get("interval_sec", 5))
            if not math.isfinite(interval_sec) or interval_sec <= 0:
                raise ValueError(interval_sec)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"monitor.interval_sec invalid ({mon_cfg.get('interval_sec')!r}): {exc}"
            ) from exc
        cooldown_sec = float(mon_cfg.get("cooldown_sec", 60))
        top_n = int(mon_cfg.get("top_processes", 3))
        last_alert = 0.0
        last_infer = 0.0
        last_drift_notify = 0.0
        cal_path = _resolve("state/calibration.json")
        calib = CalibrationState.load(cal_path)
        recent_scores: list[float] = []
        # Experimental host MAD baseline + drift refit share one persisted object.
        host_baseline = None
        drift_ctl = None
        try:
            from sysspectogram.ml.drift_refit import DriftRefitController
            from sysspectogram.ml.host_baseline import HostBaseline

            ml_cfg = config.get("ml") or {}
            days = float(ml_cfg.get("baseline_days", 3) or 3)
            host_baseline = HostBaseline(
                baseline_sec=max(86400.0, days * 86400.0),
                threshold_quantile=float(ml_cfg.get("threshold_quantile", 0.999) or 0.999),
            )
            drift_ctl = DriftRefitController(
                baseline=host_baseline,
                refit_cooldown_sec=float(ml_cfg.get("drift_refit_cooldown_sec", 3600) or 3600),
            )
        except Exception as exc:
            console.print(f"[yellow]host baseline / drift-refit unavailable[/] {exc}")
        # ~120s of process CPU for alert spectrograms (lite: shorter ring).
        _lite = str((config.get("load_profile") or "")).lower() == "lite"
        proc_track = ProcessCpuTracker(maxlen=24 if _lite else 120, top_k=8)
        proc_track.warm()
        buf_timestamps: deque[float] = deque(maxlen=infer.window_size)
        try:
            from sysspectogram.viz.snapshot import set_alert_proc_tracker

            set_alert_proc_tracker(proc_track)
        except Exception:
            pass
        console.print(
            f"[bold]guard host-ml[/] window={infer.window_size} thr={infer.threshold:.3f}"
        )
        ts_store = _open_timeseries()
        ts_metrics = (
            "cpu_percent",
            "mem_percent",
            "swap_percent",
            "net_bytes_sent_per_s",
            "net_bytes_recv_per_s",
            "disk_read_bytes_per_s",
            "disk_write_bytes_per_s",
            "gpu_util_percent",
            "gpu_mem_percent",
        )

        def on_sample(row: dict) -> None:
            nonlocal last_alert, last_infer, last_drift_notify
            compare_agent_metrics(row)
            row = _apply_guard_core(row)
            if stop.is_set():
                raise KeyboardInterrupt
            if ts_store is not None:
                try:
                    ts_store.write_many({m: row.get(m) for m in ts_metrics})
                    ts_store.flush()
                    ts_store.maybe_rollup()
                except Exception as exc:
                    console.print(f"[yellow]timeseries write[/] {exc}")
            try:
                proc_track.sample()
            except Exception:
                pass
            slim = {c: float(row.get(c, 0.0)) for c in columns}
            buf.append(slim)
            try:
                buf_timestamps.append(float(row.get("timestamp") or time.time()))
            except (TypeError, ValueError):
                buf_timestamps.append(time.time())
            GLOBAL_BUS.push_sample(
                cpu=float(row.get("cpu_percent") or 0.0),
                mem=float(row.get("mem_percent") or 0.0),
                net=float(
                    row.get("net_packets_sent_per_s")
                    or row.get("net_packets_recv_per_s")
                    or 0.0
                ),
            )
            now = time.monotonic()
            if len(buf) < infer.window_size:
                return
            if now - last_infer < interval_sec:
                return
            last_infer = now
            # refresh process table each infer tick
            try:
                GLOBAL_BUS.set_processes(list_top_processes(limit=max(top_n, 8)))
            except Exception:
                pass
            matrix = rows_to_matrix(list(buf), columns)
            pred = infer.predict_window(matrix)
            host_score = float(pred.score)
            try:
                tops_peek = list_top_processes(limit=3)
            except Exception:
                tops_peek = []
            for p in tops_peek:
                host_score = feedback.adjust_score(
                    host_score,
                    name=str(p.get("name") or ""),
                    comm=str(p.get("name") or ""),
                )
                if feedback.is_ignored(name=str(p.get("name") or "")):
                    host_score = min(host_score, pred.threshold * 0.5)
            recent_scores.append(host_score)
            if len(recent_scores) > 60:
                del recent_scores[:30]
            if not pred.is_anomaly and len(recent_scores) >= 10:
                calib.update(recent_scores[-10:])
                calib.save(cal_path)
            from sysspectogram.risk import decide_risk

            ascore = float(risk_state.get("agent", 0.0))
            agent_ts = risk_state.get("agent_ts")
            agent_age = (time.time() - float(agent_ts)) if agent_ts is not None else None
            risk_thr = ens_cfg.get("risk_threshold")
            if risk_thr is None:
                risk_thr = pred.threshold
            else:
                risk_thr = float(risk_thr)
            risk_thr = learner.apply_bias(float(risk_thr))
            host_thr = learner.apply_bias(float(pred.threshold))
            # Score MAD baseline without mutating samples (never observe() here).
            baseline_view = None
            if host_baseline is not None:
                try:
                    baseline_view = host_baseline.score(host_score)
                except (OSError, ValueError, TypeError) as exc:
                    console.print(f"[yellow]host-baseline warn[/] {exc}")
                    baseline_view = None
            baseline_z = None
            baseline_alert = None
            if isinstance(baseline_view, dict) and baseline_view.get("ready"):
                bz = baseline_view.get("z")
                baseline_z = float(bz) if bz is not None else None
                baseline_alert = bool(baseline_view.get("alert"))
            decision = decide_risk(
                host_score,
                ascore if agent_weight > 0 else None,
                agent_age,
                host_threshold=host_thr,
                risk_threshold=risk_thr,
                host_weight=host_weight,
                agent_weight=agent_weight,
                agent_half_life_sec=agent_half_life_sec,
                baseline_z=baseline_z,
                baseline_alert=baseline_alert,
            )
            risk = decision.risk
            if ts_store is not None:
                try:
                    payload = {
                        "host_score": host_score,
                        "host_risk": risk,
                        "agent_score": ascore,
                        "threshold": risk_thr,
                        "ml_raw_score": float(pred.score),
                    }
                    if baseline_z is not None:
                        payload["baseline_z"] = float(baseline_z)
                    payload.update(rate_meter.snapshot(time.time()))
                    ts_store.write_many(payload)
                except Exception as exc:
                    console.print(f"[yellow]timeseries write[/] {exc}")
            is_anom = decision.is_anomaly
            if is_anom:
                try:
                    from sysspectogram.ml.feature_events import FeatureEvent, append_feature_event

                    append_feature_event(
                        state_root() / "reports" / "feature_events.jsonl",
                        FeatureEvent(
                            rule_id="host_anomaly",
                            severity="high",
                            exe="",
                            ppid=0,
                            scores={
                                "host_score": float(host_score),
                                "host_risk": float(risk),
                                "ml_raw_score": float(pred.score),
                                "agent_score": float(ascore),
                            },
                            ts=time.time(),
                            extras={"baseline_z": baseline_z},
                        ),
                    )
                except Exception:
                    pass
            # Drift refit observes after the alert decision; never emit as HOST ALERT.
            if drift_ctl is not None:
                try:
                    dres = drift_ctl.observe(host_score, alerted=bool(is_anom))
                    if dres.get("refit") and dres.get("message"):
                        console.print(f"[yellow]drift-refit[/] {dres['message']}")
                except (OSError, ValueError, TypeError) as exc:
                    console.print(f"[yellow]drift-refit warn[/] {exc}")
            status = "ANOMALY" if is_anom else "ok"
            bl_note = ""
            if baseline_z is not None:
                bl_note = (
                    f" baseline_z={baseline_z:.2f}"
                    f" promoted={bool(decision.baseline_promoted)}"
                )
            console.print(
                f"host {status} risk={risk:.3f} host={host_score:.3f} agent={ascore:.3f} "
                f"cnn={pred.cnn_prob:.3f} iforest={pred.iforest_score:.3f}{bl_note}"
            )
            GLOBAL_BUS.set_host(host_id, float(risk_thr), model_loaded=True)
            GLOBAL_BUS.push_sample(
                cpu=float(row.get("cpu_percent") or 0.0),
                mem=float(row.get("mem_percent") or 0.0),
                net=float(
                    row.get("net_packets_sent_per_s")
                    or row.get("net_packets_recv_per_s")
                    or 0.0
                ),
                score=host_score,
                cnn=pred.cnn_prob,
                iforest=pred.iforest_score,
                agent_score=ascore,
                risk=risk,
                is_anomaly=is_anom,
                load_profile=load_name,
            )
            from sysspectogram.ml.calibration import suggested_threshold_hint

            if detect_drift(calib, recent_scores[-20:]):
                hint = suggested_threshold_hint(calib, recent_scores[-20:], infer.threshold)
                if now - last_drift_notify >= max(cooldown_sec * 5, 300.0):
                    last_drift_notify = now
                    msg = "[yellow]drift suspected vs host calibration baseline[/]"
                    if hint is not None:
                        msg += f" - consider threshold~{hint} (current={infer.threshold:.3f})"
                    console.print(msg)
                    if bot is not None and hint is not None:
                        try:
                            bot.client.send_message(
                                bot.prefix(
                                    f"DRIFT: scores shifted; suggested threshold~{hint} "
                                    f"(current={infer.threshold:.3f})"
                                )
                            )
                        except Exception:
                            pass
            if prom_enabled:
                try:
                    from sysspectogram.metrics_prom import GLOBAL_PROM

                    GLOBAL_PROM.set_gauge(
                        "sysspectogram_host_score",
                        float(host_score),
                        help_text="Latest host ML fused score",
                    )
                    GLOBAL_PROM.set_gauge(
                        "sysspectogram_host_risk",
                        float(risk),
                        help_text="Latest fused host risk",
                    )
                    GLOBAL_PROM.set_gauge(
                        "sysspectogram_agent_score",
                        float(ascore),
                        help_text="Latest agent score",
                    )
                    GLOBAL_PROM.set_gauge(
                        "sysspectogram_host_anomaly",
                        1.0 if is_anom else 0.0,
                        help_text="1 when last window is anomalous",
                    )
                except Exception:
                    pass
            if not is_anom:
                if bot is not None:
                    try:
                        bot.last_host_window = matrix
                        bot.last_host_columns = list(columns)
                        bot.last_host_score = float(host_score)
                    except Exception:
                        pass
                return
            if now - last_alert < cooldown_sec:
                return
            last_alert = now
            try:
                rate_meter.note(severity="high", perimeter=False, ts=time.time())
            except Exception:
                pass
            if prom_enabled:
                try:
                    from sysspectogram.metrics_prom import GLOBAL_PROM

                    GLOBAL_PROM.inc_counter(
                        "sysspectogram_host_alerts_total",
                        help_text="Host ML alerts emitted",
                    )
                except Exception:
                    pass
            if bot is not None:
                try:
                    bot.last_host_window = matrix
                    bot.last_host_columns = list(columns)
                    bot.last_host_score = float(host_score)
                except Exception:
                    pass
            tops = list_top_processes(limit=max(top_n, 5))
            means = matrix.mean(axis=0)
            col_map = {c: float(means[i]) for i, c in enumerate(columns)}
            # FP suppress after operator «this is normal» (scaler=None must match mark_normal)
            try:
                from sysspectogram.ml.feedback_suppress import should_suppress

                if should_suppress(matrix, scaler=None):
                    try:
                        rule_thresholds.record_fp("host_anomaly")
                    except Exception:
                        pass
                    return
            except (OSError, ValueError, ImportError, TypeError) as exc:
                console.print(f"[yellow]fp-suppress warn[/] {exc}")
            feats = feature_attribution(matrix, columns, top_k=3)
            plain = None
            try:
                from sysspectogram.ml.explain import model_based_explain, plain_ml_line

                plain = plain_ml_line(matrix, columns, lang=str(notify_lang))
                try:
                    model_plain = model_based_explain(
                        infer,
                        matrix,
                        columns,
                        lang=str(notify_lang),
                    )
                    if model_plain:
                        plain = model_plain
                except Exception:
                    pass
                feats = plain.get("top_features") or feats
            except (OSError, ValueError, ImportError, TypeError) as exc:
                console.print(f"[yellow]ml-explain warn[/] {exc}")
                plain = None
            expl_kw = {
                "cpu": col_map.get("cpu_percent"),
                "mem": col_map.get("mem_percent"),
                "swap": col_map.get("swap_percent"),
                "gpu": col_map.get("gpu_util_percent"),
                "disk_write": col_map.get("disk_write_bytes_per_s") or col_map.get("disk_write_bytes"),
                "top_features": feats,
            }
            pattern = detect_host_pattern(top_procs=tops, **{k: v for k, v in expl_kw.items() if k != "top_features"})
            body = explain_host_anomaly(top_procs=tops, **expl_kw)
            if plain and plain.get("sentence"):
                body = f"{body}\n{plain['sentence']}"
            body = f"{body}\nrisk={risk:.2f} host={host_score:.2f} agent={ascore:.2f}"
            if baseline_z is not None:
                body = (
                    f"{body} baseline_z={baseline_z:.2f}"
                    f" promoted={bool(decision.baseline_promoted)}"
                )
            console.print(f"[red bold]HOST ALERT[/] pattern={pattern}\n{body}")
            host_sev = "high"
            try:
                rule_thresholds.record_hit("host_anomaly", severity="high")
                host_sev = rule_thresholds.effective_severity_adjust("host_anomaly", "high")
            except Exception:
                pass
            host_plain = describe("host_anomaly", lang=notify_lang)  # type: ignore[arg-type]
            GLOBAL_BUS.push_alert(
                LiveAlert(
                    ts=__import__("time").time(),
                    severity=host_sev,
                    title=host_plain.title,
                    body=f"{host_plain.what}\n{body}\n{host_plain.action}",
                    kind="host",
                    score=risk,
                    rule_id="host_anomaly",
                    extras={
                        "host_score": pred.score,
                        "agent_score": ascore,
                        "risk": risk,
                        "pattern": pattern,
                        "baseline_z": baseline_z,
                        "baseline_promoted": bool(decision.baseline_promoted),
                    },
                )
            )
            notify("SysSpectogram host anomaly", body)
            webhook = (config.get("siem") or {}).get("webhook_url")
            if webhook:
                post_webhook(
                    webhook,
                    {
                        "host_id": host_id,
                        "type": "host_anomaly",
                        "score": pred.score,
                        "pattern": pattern,
                        "body": body,
                    },
                    secret=siem_cfg.get("webhook_secret"),
                )
            if jsonl_out is not None:
                append_jsonl(
                    jsonl_out,
                    {
                        "type": "host_anomaly",
                        "host_id": host_id,
                        "score": pred.score,
                        "threshold": pred.threshold,
                        "pattern": pattern,
                        "top_processes": tops,
                        "top_features": feats,
                    },
                )
            alert_fanout.emit(
                {
                    "type": "host_anomaly",
                    "host_id": host_id,
                    "score": pred.score,
                    "threshold": pred.threshold,
                    "pattern": pattern,
                    "top_processes": tops,
                    "top_features": feats,
                }
            )
            if (
                kirk_enabled
                and kirk_auto_isolate
                and kirk_auto_isolate_host_risk
                and not kirk_status.get("isolated")
                and float(pred.score) >= kirk_host_risk_threshold
            ):
                if not kirk_allow_cidrs:
                    console.print(
                        "[red]kirk host-risk isolate skipped[/] - set kirk.allow_ssh_cidrs first"
                    )
                else:
                    try:
                        msg_iso = nft.kirk_isolate(
                            allow_cidrs=kirk_allow_cidrs,
                            ttl_sec=kirk_isolate_ttl,
                            dry_run=dry_run_actions,
                        )
                        if "refused" not in msg_iso and "failed" not in msg_iso:
                            kirk_status["isolated"] = not dry_run_actions
                            console.print(f"[red]kirk isolate (host risk)[/] {msg_iso}")
                            alert_fanout.emit(
                                {
                                    "type": "kirk_auto_isolate",
                                    "reason": "host_risk",
                                    "score": pred.score,
                                    "threshold": kirk_host_risk_threshold,
                                    "message": msg_iso,
                                }
                            )
                    except Exception as exc:
                        console.print(f"[yellow]kirk host-risk isolate failed[/] {exc}")
            if bot is not None:
                proc_mat, proc_labels, proc_timestamps = proc_track.matrix_snapshot_for_window(
                    None, None, top_k=8
                )

                def _render_png() -> bytes | None:
                    from sysspectogram.viz.render_cache import render_debounced

                    def _do() -> bytes | None:
                        out = render_alert_panel(
                            metric_window=matrix,
                            metric_columns=columns,
                            proc_matrix=proc_mat,
                            proc_labels=proc_labels,
                            title=f"[{host_id}] metrics",
                            score=pred.score,
                            metric_timestamps=list(buf_timestamps),
                            process_timestamps=proc_timestamps,
                        )
                        if out is None:
                            try:
                                vis = np.clip(
                                    matrix / (matrix.max() + 1e-6), 0, 1
                                ).astype(np.float32)
                                return _heatmap_png_bytes(vis)
                            except Exception:
                                return None
                        return out

                    return render_debounced(
                        f"host:{host_id}:{round(float(pred.score), 3)}",
                        _do,
                    )

                png = _render_png()
                caption = format_host_alert_caption(
                    host_id=host_id,
                    score=host_score,
                    threshold=pred.threshold,
                    pattern=pattern,
                    explain=body,
                    top_procs=tops,
                    top_features=feats,
                )
                bot.send_host_alert(
                    score=host_score,
                    threshold=pred.threshold,
                    top_procs=tops,
                    explain_kwargs=expl_kw,
                    png_bytes=png,
                    caption_override=caption,
                    pattern=pattern,
                )
                # Auto-kill top PID only when malware-like, or shield+miner pattern
                try:
                    from sysspectogram.response.auto_kill import looks_malware, try_auto_kill

                    if tops and bool(auto_ban_cfg.get("enabled")):
                        top0 = tops[0]
                        name = str(top0.get("name") or "")
                        minerish = "miner" in str(pattern).lower()
                        if looks_malware(name, None) or minerish:
                            km = try_auto_kill(
                                int(top0.get("pid") or 0),
                                expect_comm=name or None,
                                dry_run=bool(dry_run_actions),
                                reason="host_anomaly",
                            )
                            if km:
                                console.print(f"[red]{km}[/]")
                                bot.client.send_message(bot.prefix(km))
                except Exception as exc:
                    console.print(f"[yellow]host auto_kill failed[/] {exc}")

        try:
            if duration_sec is not None:
                daemon.run(duration_sec=duration_sec, on_sample=on_sample)
            else:
                daemon.run(duration_sec=None, on_sample=on_sample)
        except KeyboardInterrupt:
            return

    console.print(f"[bold]guard[/] host={host_id} telegram={bot is not None}")

    def _host_loop_safe() -> None:
        try:
            host_loop()
        except Exception as exc:
            console.print(f"[bold red]guard host-ml CRASHED[/] {exc}")
            try:
                fail = _resolve("state/host_ml.failed")
                fail.parent.mkdir(parents=True, exist_ok=True)
                fail.write_text(f"{time.time()}\n{exc}\n", encoding="utf-8")
            except Exception:
                pass
            try:
                from sysspectogram.web.bus import LiveAlert

                GLOBAL_BUS.push_alert(
                    LiveAlert(
                        ts=time.time(),
                        severity="critical",
                        title="HOST-ML CRASHED",
                        body=str(exc)[:500],
                        kind="health",
                        rule_id="host_ml_crash",
                    )
                )
            except Exception:
                pass

    threads = [
        threading.Thread(target=perimeter_loop, name="perimeter", daemon=True),
        threading.Thread(target=telegram_loop, name="telegram", daemon=True),
        threading.Thread(target=_host_loop_safe, name="host-ml", daemon=True),
    ]

    honeypot = None
    hp_cfg = config.get("honeypot") or {}
    if hp_cfg.get("enabled"):
        from sysspectogram.perimeter.honeypot import HoneypotListener
        from sysspectogram.perimeter.rules import Alert as PAlert

        honeypot = HoneypotListener(port=int(hp_cfg.get("port", 2222)))
        honeypot.start()
        console.print(f"[cyan]honeypot[/] :{honeypot.port}")

        def honeypot_loop():
            seen = 0
            t0 = time.monotonic()
            while not stop.is_set():
                if len(honeypot.hits) > seen:
                    for hit in honeypot.hits[seen:]:
                        a = PAlert(
                            rule_id="honeypot_hit",
                            severity="high",
                            message=f"Honeypot connect from {hit.remote} to :{hit.port}",
                            ip=hit.remote,
                            port=hit.port,
                        )
                        watcher.emit(a)
                    seen = len(honeypot.hits)
                if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                    break
                wait_stop(stop, 1.0)

        threads.append(threading.Thread(target=honeypot_loop, name="honeypot", daemon=True))

    canary = None
    canary_cfg = config.get("canary") or {}
    if canary_cfg.get("enabled"):
        from sysspectogram.perimeter.canary import CanaryBank
        from sysspectogram.perimeter.rules import Alert as PAlert

        ports = list(canary_cfg.get("ports") or [3377, 4488, 5599])
        canary = CanaryBank(ports=ports, bind=str(canary_cfg.get("bind", "0.0.0.0")))
        bound = canary.start()
        console.print(f"[cyan]canary[/] ports={bound}")

        def canary_loop():
            seen = 0
            t0 = time.monotonic()
            while not stop.is_set():
                if len(canary.hits) > seen:
                    for hit in canary.hits[seen:]:
                        a = PAlert(
                            rule_id="canary_hit",
                            severity="critical",
                            message=f"Canary touch from {hit.remote} to :{hit.port}",
                            ip=hit.remote,
                            port=hit.port,
                            extras={"recon_score": 1.0, "canary": True},
                        )
                        watcher.emit(a)
                    seen = len(canary.hits)
                if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                    break
                wait_stop(stop, 1.0)

        threads.append(threading.Thread(target=canary_loop, name="canary", daemon=True))

    # OSINT Tor exit list background refresh
    if bool((config.get("osint") or {}).get("tor_refresh", True)):
        def tor_refresh_loop():
            from sysspectogram.osint.cache import tor_exit_refresh

            while not stop.is_set():
                try:
                    n = tor_exit_refresh()
                    if n:
                        console.print(f"[cyan]osint[/] tor exits cached={n}")
                except Exception as exc:
                    console.print(f"[yellow]osint tor[/] {exc}")
                wait_stop(stop, float((config.get("osint") or {}).get("tor_refresh_sec", 21600)))

        threads.append(threading.Thread(target=tor_refresh_loop, name="tor-refresh", daemon=True))

    flow_cfg = config.get("flow") or {}
    if bool(flow_cfg.get("enabled")):
        from sysspectogram.flow import FlowWatcher
        from sysspectogram.perimeter.rules import Alert as PAlert

        flow = FlowWatcher(
            window_sec=float(flow_cfg.get("window_sec", 30)),
            syn_threshold=int(flow_cfg.get("syn_threshold", 80)),
            unique_port_threshold=int(flow_cfg.get("unique_port_threshold", 40)),
            per_ip_syn_threshold=int(flow_cfg.get("per_ip_syn_threshold", 40)),
            backend=str(flow_cfg.get("backend") or ("netview" if load_name == "full" else "proc")),
        )
        console.print(
            f"[cyan]flow[/] backend={flow.backend} window={flow.window_sec}s "
            f"syn>={flow.syn_threshold} ports>={flow.unique_port_threshold}"
        )

        def flow_loop():
            t0 = time.monotonic()
            last_emit: dict[str, float] = {}
            while not stop.is_set():
                try:
                    for a in flow.poll():
                        key = f"{a.get('rule_id')}:{a.get('ip')}"
                        now = time.time()
                        if now - last_emit.get(key, 0) < 60:
                            continue
                        last_emit[key] = now
                        watcher.emit(
                            PAlert(
                                rule_id=str(a["rule_id"]),
                                severity=str(a.get("severity", "high")),
                                message=str(a["message"]),
                                ip=a.get("ip"),
                            )
                        )
                except Exception as exc:
                    console.print(f"[yellow]flow[/] {exc}")
                if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                    break
                wait_stop(stop, 2.0)

        threads.append(threading.Thread(target=flow_loop, name="flow", daemon=True))

    agent_listener = None
    agent_proc = None
    agent_cfg = config.get("agent") or {}
    metrics_shadow = MetricsShadow() if agent_cfg.get("metrics_shadow") else None
    agent_metrics_enabled = bool(agent_cfg.get("enabled", False)) and bool(
        agent_cfg.get("metrics", True)
    )
    agent_runtime = {
        "received": 0,
        "invalid": 0,
        "rate_limited": 0,
        "last_sample_ts": None,
        "previous_sample_ts": None,
        "sample_interval_ms": None,
        "callback_ms": None,
    }

    def update_agent_runtime() -> None:
        if metrics_shadow is None:
            shadow = {
                "matches": 0,
                "comparable": 0,
                "incomplete": 0,
                "expired": 0,
                "dropped": 0,
                "pending": 0,
                "restarts": 0,
                "invalid": 0,
            }
        else:
            shadow = {
                "matches": metrics_shadow.match_count,
                "comparable": metrics_shadow.comparable_pairs,
                "incomplete": metrics_shadow.incomplete_pairs,
                "expired": metrics_shadow.expired_python + metrics_shadow.expired_agent,
                "dropped": metrics_shadow.dropped_python + metrics_shadow.dropped_agent,
                "pending": metrics_shadow.pending_python + metrics_shadow.pending_agent,
                "restarts": metrics_shadow.agent_restarts,
                "invalid": metrics_shadow.invalid_samples,
            }
        stale_after = max(3.0, float(agent_cfg.get("metrics_ms", 1000)) / 1000.0 * 3.0)
        GLOBAL_BUS.set_agent_runtime(
            enabled=agent_metrics_enabled,
            last_sample_ts=agent_runtime["last_sample_ts"],
            received=agent_runtime["received"],
            invalid=agent_runtime["invalid"],
            rate_limited=agent_runtime["rate_limited"],
            shadow_enabled=metrics_shadow is not None,
            sample_interval_ms=agent_runtime["sample_interval_ms"],
            callback_ms=agent_runtime["callback_ms"],
            shadow=shadow,
            stale_after_seconds=stale_after,
        )
        if prom_enabled:
            try:
                from sysspectogram.metrics_prom import GLOBAL_PROM

                now = time.time()
                last_sample = agent_runtime["last_sample_ts"]
                age = max(0.0, now - last_sample) if last_sample is not None else 0.0
                labels = {"host": host_id}
                values = {
                    "sysspectogram_agent_metrics_up": float(
                        agent_metrics_enabled and last_sample is not None and age <= stale_after
                    ),
                    "sysspectogram_agent_metrics_age_seconds": age,
                    "sysspectogram_agent_metrics_received": float(agent_runtime["received"]),
                    "sysspectogram_agent_metrics_invalid": float(agent_runtime["invalid"]),
                    "sysspectogram_agent_metrics_rate_limited": float(agent_runtime["rate_limited"]),
                    "sysspectogram_agent_metrics_interval_ms": float(agent_runtime["sample_interval_ms"] or 0.0),
                    "sysspectogram_agent_metrics_callback_ms": float(agent_runtime["callback_ms"] or 0.0),
                    "sysspectogram_agent_shadow_matches": float(shadow["matches"]),
                    "sysspectogram_agent_shadow_comparable": float(shadow["comparable"]),
                    "sysspectogram_agent_shadow_incomplete": float(shadow["incomplete"]),
                    "sysspectogram_agent_shadow_expired": float(shadow["expired"]),
                    "sysspectogram_agent_shadow_dropped": float(shadow["dropped"]),
                    "sysspectogram_agent_shadow_pending": float(shadow["pending"]),
                    "sysspectogram_agent_shadow_restarts": float(shadow["restarts"]),
                    "sysspectogram_agent_shadow_invalid": float(shadow["invalid"]),
                }
                for name, value in values.items():
                    GLOBAL_PROM.set_gauge(name, value, labels=labels)
            except Exception:
                pass

    update_agent_runtime()

    def compare_agent_metrics(row: dict) -> None:
        record_python_sample(metrics_shadow, row, report_metrics_shadow_match)
        update_agent_runtime()

    def report_metrics_shadow_match(matched: dict) -> None:
        count = metrics_shadow.match_count if metrics_shadow is not None else 0
        if count and count % 10 == 0:
            deltas = matched.get("deltas", {})
            feature_errors = ",".join(
                f"{name}:{float(delta):+.3g}" for name, delta in deltas.items()
            ) or "none"
            skipped = ",".join(matched.get("skipped_features", ())) or "none"
            console.print(
                "[dim]agent metrics shadow[/] "
                f"matched={count} comparable={metrics_shadow.comparable_pairs} "
                f"incomplete={metrics_shadow.incomplete_pairs} "
                f"skew={matched.get('skew_seconds', float('nan')):+.3f}s "
                f"cpu_delta={deltas.get('cpu_percent', float('nan')):+.2f} "
                f"mem_delta={deltas.get('mem_percent', float('nan')):+.2f} "
                f"net_tx_delta={deltas.get('net_bytes_sent_per_s', float('nan')):+.1f}B/s "
                f"feature_deltas={feature_errors} skipped={skipped} "
                f"field_counts={metrics_shadow.compared_fields} "
                f"skip_counts={metrics_shadow.skipped_feature_counts} "
                f"pending={metrics_shadow.pending_python}/{metrics_shadow.pending_agent} "
                f"expired={metrics_shadow.expired_python}/{metrics_shadow.expired_agent} "
                f"evicted={metrics_shadow.dropped_python}/{metrics_shadow.dropped_agent} "
                f"invalid={metrics_shadow.invalid_samples} restarts={metrics_shadow.agent_restarts}"
            )

    fim_cfg_early = dict(agent_cfg.get("fim") or {})
    fim_confirm = ConfirmStreak(
        need=int(fim_cfg_early.get("confirm_streak", 2)),
        ttl_sec=float(fim_cfg_early.get("confirm_ttl_sec", 300)),
    )
    if agent_cfg.get("enabled"):
        from sysspectogram.agent_score import (
            AgentEventMatrix,
            AgentFeatureWindow,
            AgentIsolationScorer,
        )

        agent_feat = AgentFeatureWindow(window_sec=float(agent_cfg.get("score_window_sec", 120)))
        agent_scorer = AgentIsolationScorer(
            _resolve(agent_cfg["iforest"]) if agent_cfg.get("iforest") else None,
            supply_chain=config.get("supply_chain") or {},
        )
        # Feature layout follows the loaded model (legacy 9 counters or event matrix 2K).
        agent_feature_mode = (
            str(agent_scorer.meta.get("feature_mode", "legacy")) if agent_scorer.model else "legacy"
        )
        agent_mat = AgentEventMatrix(window_sec=int(float(agent_cfg.get("score_window_sec", 120))))
        # Phase 1b (experimental, default off): event spectrogram CNN, see ADR 0002.
        spectro_scorer = None
        spectro_mat = None
        if agent_cfg.get("spectrogram"):
            from sysspectogram.agent_spectro import WINDOW as SPECTRO_WINDOW
            from sysspectogram.agent_spectro import AgentSpectroScorer

            spectro_scorer = AgentSpectroScorer(
                _resolve(agent_cfg.get("spectrogram_model") or "artifacts/agent")
            )
            spectro_mat = AgentEventMatrix(window_sec=SPECTRO_WINDOW)
            if not spectro_scorer.ready:
                console.print("[yellow]agent.spectrogram on but no agent_spectro model - off[/]")
                spectro_scorer = None
        last_agent_seen = {"ts": time.time()}
        agent_heartbeat_sec = float(agent_cfg.get("heartbeat_sec", 180))
        # After auto_start, wait before first "agent down" alert.
        agent_down_grace_until = time.time() + max(120.0, agent_heartbeat_sec)
        agent_down_backoff_sec = float(agent_cfg.get("down_alert_backoff_sec", 1800))  # 30 min
        clean_shutdown_grace = {"until": 0.0}


        raw_sock = agent_cfg.get("socket")
        if not raw_sock:
            runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/sysspectogram-{os.getuid()}"
            Path(runtime).mkdir(parents=True, exist_ok=True)
            raw_sock = str(Path(runtime) / "sysspectogram-agent.sock")
        sock_path = str(raw_sock) if str(raw_sock).startswith("/") else str(_resolve(raw_sock))

        def on_agent_alert(alert) -> None:
            from sysspectogram.perimeter.rules import Alert as PAlert

            if str(alert.rule_id) == "agent_kirk_clean_shutdown":
                if getattr(alert, "hmac_ok", None) is not True:
                    console.print("[yellow]agent[/] clean_shutdown ignored (HMAC required)")
                    return
                last_agent_seen["ts"] = time.time()
                clean_shutdown_grace["until"] = time.time() + 120.0
                console.print("[cyan]agent[/] CLEAN_SHUTDOWN received - Dead-man suppressed 120s")
                GLOBAL_BUS.push_alert(
                    LiveAlert(
                        ts=alert.ts,
                        severity="info",
                        title="AGENT | clean_shutdown",
                        body=str(alert.message),
                        kind="agent",
                        rule_id=alert.rule_id,
                        extras={
                            "event_id": alert.event_id,
                            "source": alert.source,
                            "source_quality": alert.source_quality,
                            "timestamp_source": alert.timestamp_source,
                        },
                    )
                )
                return

            # metrics channel is primary liveness; signed alerts also count
            if getattr(alert, "hmac_ok", None) is True:
                last_agent_seen["ts"] = time.time()

            if feedback.is_ignored(
                comm=getattr(alert, "comm", None),
                path=getattr(alert, "path", None),
            ) or feedback.is_rule_muted(str(alert.rule_id)):
                try:
                    rule_thresholds.record_fp(str(alert.rule_id))
                except Exception:
                    pass
                return

            extras = dict(getattr(alert, "extras", None) or {})
            agent_feat.push(
                str(alert.rule_id),
                risky_comm=bool(extras.get("risky_comm")),
                path=getattr(alert, "path", None),
            )
            agent_mat.push(str(alert.rule_id))
            agent_vec = (
                agent_mat.features() if agent_feature_mode == "matrix" else agent_feat.vector()
            )
            ascore = agent_scorer.score(agent_vec)
            if spectro_scorer is not None and spectro_mat is not None:
                spectro_mat.push(str(alert.rule_id))
                spectro_score = spectro_scorer.score(spectro_mat.matrix())
                extras["agent_spectro"] = round(spectro_score, 3)
                ascore = max(ascore, spectro_score)
            ascore = feedback.adjust_score(
                ascore,
                comm=getattr(alert, "comm", None),
                path=getattr(alert, "path", None),
            )
            raw_thr = (config.get("ensemble") or {}).get("risk_threshold", 0.7)
            risk_thr = float(raw_thr if raw_thr is not None else 0.7)
            ascore = apply_kirk_override(
                ascore,
                rule_id=str(alert.rule_id),
                severity=str(alert.severity),
                risk_threshold=risk_thr,
            )
            risk_state["agent"] = float(ascore)
            risk_state["agent_ts"] = time.time()
            extras["agent_score"] = round(ascore, 3)
            extras["kirk_trust"] = kirk_status.get("trust")
            alert.extras = extras

            # auto_isolate: only allowlisted rule_ids (ignore forged severity=critical alone)
            _AUTO_ISOLATE_RULES = frozenset(
                {
                    "agent_kirk_module_hide",
                    "agent_kirk_symbol_drift",
                    "agent_kirk_ima_mismatch",
                }
            )
            _KIRK_CONFIRM_RULES = frozenset(
                {
                    "agent_kirk_module_hide",
                    "agent_kirk_symbol_drift",
                    "agent_kirk_ima_mismatch",
                    "agent_kirk_pid_hide",
                }
            )
            kirk_confirmed = True
            if str(alert.rule_id) in _KIRK_CONFIRM_RULES:
                kkey = (
                    f"{alert.rule_id}:"
                    f"{getattr(alert, 'path', '') or getattr(alert, 'comm', '') or ''}"
                )
                kirk_confirmed = kirk_confirm.hit(kkey)
                extras["kirk_confirmed"] = bool(kirk_confirmed)
                alert.extras = extras
                if not kirk_confirmed:
                    console.print(
                        f"[dim]kirk confirm pending[/] {alert.rule_id} "
                        f"(need {kirk_confirm.need} in {kirk_confirm.ttl_sec:.0f}s)"
                    )
            if (
                kirk_enabled
                and kirk_auto_isolate
                and kirk_confirmed
                and not kirk_status.get("isolated")
                and str(alert.rule_id) in _AUTO_ISOLATE_RULES
                and str(alert.severity).lower() == "critical"
            ):
                if getattr(alert, "hmac_ok", None) is not True:
                    console.print(
                        f"[red]kirk auto_isolate blocked[/] missing/invalid HMAC for {alert.rule_id}"
                    )
                elif not kirk_allow_cidrs:
                    console.print(
                        "[red]kirk auto_isolate skipped[/] - set kirk.allow_ssh_cidrs first"
                    )
                else:
                    try:
                        msg_iso = nft.kirk_isolate(
                            allow_cidrs=kirk_allow_cidrs,
                            ttl_sec=kirk_isolate_ttl,
                            dry_run=dry_run_actions,
                        )
                        if "refused" in msg_iso or "failed" in msg_iso:
                            console.print(f"[yellow]kirk isolate[/] {msg_iso}")
                        else:
                            kirk_status["isolated"] = not dry_run_actions
                            try:
                                GLOBAL_BUS.set_kirk(isolated=bool(kirk_status["isolated"]))
                            except Exception:
                                pass
                            console.print(f"[red]kirk isolate[/] {msg_iso}")
                            bot = bot_holder["bot"]
                            if bot is not None:
                                try:
                                    bot.client.send_message(
                                        bot.prefix(
                                            f"KIRK [critical] AUTO ISOLATE after {alert.rule_id}: {msg_iso}\n"
                                            f"Release: /kirk_release after /unlock, or SSH: "
                                            f"sysspectogram control action kirk_release "
                                            f"(TTL={kirk_isolate_ttl}s; DNS only to resolvers from "
                                            f"resolv.conf/resolvectl — a stub with no upstream does not resolve; "
                                            f"443 only to kirk.egress_allow_cidrs)"
                                        )
                                    )
                                except Exception:
                                    pass
                    except Exception as exc:
                        console.print(f"[yellow]kirk isolate failed[/] {exc}")

            # Telegram: default quiet. Only push high-signal rules, or when IF is hot.
            current_agent_score_threshold = float(agent_telegram_settings.threshold)
            notify_tg = _agent_alert_warrants_telegram(
                str(alert.rule_id), float(ascore), current_agent_score_threshold
            )
            # FIM: require confirm streak before TG (noise control)
            if str(alert.rule_id).startswith("agent_fim_"):
                fkey = f"{alert.rule_id}:{getattr(alert, 'path', '') or ''}"
                if not fim_confirm.hit(fkey):
                    notify_tg = False
                    console.print(f"[dim]fim confirm pending[/] {alert.rule_id}")
            # kirk: notify hide/drift/ima/down after confirm; module_load has cooldown
            if alert.rule_id.startswith("agent_kirk_"):
                notify_tg = True
                if str(alert.rule_id) in _KIRK_CONFIRM_RULES and not kirk_confirmed:
                    notify_tg = False
                if alert.rule_id in (
                    "agent_kirk_module_load",
                    "agent_kirk_module_delete",
                ):
                    now_m = time.time()
                    last_m = float(kirk_status.get("_last_module_tg") or 0.0)
                    if now_m - last_m < 120.0:
                        notify_tg = False
                    else:
                        kirk_status["_last_module_tg"] = now_m
            path_l = (getattr(alert, "path", None) or "").lower()
            if alert.rule_id.startswith("agent_ebpf") and _ebpf_path_benign(path_l):
                notify_tg = False
            if alert.rule_id == "agent_open_sensitive" and _benign_sudo_sudoers(
                getattr(alert, "comm", None), getattr(alert, "path", None)
            ):
                notify_tg = False

            try:
                sev_now = str(alert.severity)
                rule_thresholds.record_hit(str(alert.rule_id), severity=sev_now)
                alert.severity = rule_thresholds.effective_severity_adjust(
                    str(alert.rule_id), sev_now
                )
            except Exception:
                pass

            body = str(alert.message)
            if ascore >= current_agent_score_threshold and notify_tg:
                body = f"{body}\nagent_score={ascore:.2f} (elevated)"
            if alert.rule_id.startswith("agent_kirk_"):
                body = f"{body}\nkirk.trust={kirk_status.get('trust')}"

            bus_extras = dict(getattr(alert, "extras", None) or {})
            bus_extras.update(
                {
                    "pid": alert.pid,
                    "ppid": alert.ppid,
                    "boot_id": alert.boot_id,
                    "process_start_time_ticks": alert.process_start_time_ticks,
                    "event_id": alert.event_id,
                    "source": alert.source,
                    "source_quality": alert.source_quality,
                    "timestamp_source": alert.timestamp_source,
                    "comm": alert.comm,
                    "path": alert.path,
                    "agent_score": ascore,
                }
            )
            GLOBAL_BUS.push_alert(
                LiveAlert(
                    ts=alert.ts,
                    severity=str(alert.severity),
                    title=f"AGENT | {alert.rule_id}",
                    body=body,
                    kind="agent",
                    rule_id=alert.rule_id,
                    extras=bus_extras,
                )
            )
            pa = PAlert(
                rule_id=alert.rule_id,
                severity=alert.severity,
                message=body,
                extras={
                    **bus_extras,
                    "source": "agent",
                },
            )
            if jsonl_out or per_cfg.get("jsonl_out"):
                try:
                    append_jsonl(
                        _resolve(jsonl_out or per_cfg.get("jsonl_out", "reports/perimeter.jsonl")),
                        _agent_alert_mirror_record(alert),
                    )
                except Exception:
                    pass
            bot = bot_holder["bot"]
            if bot is not None and notify_tg:
                try:
                    if str(alert.rule_id) == "agent_unexpected_root":
                        from types import SimpleNamespace

                        extras_r = getattr(alert, "extras", None) or {}
                        if not isinstance(extras_r, dict):
                            extras_r = {}
                        bot.send_root_alert(
                            SimpleNamespace(
                                pid=int(getattr(alert, "pid", 0) or 0),
                                comm=str(getattr(alert, "comm", "") or ""),
                                exe=str(getattr(alert, "path", "") or ""),
                                cmdline=str(extras_r.get("cmdline") or ""),
                            )
                        )
                    else:
                        alert.message = body
                        if str(alert.rule_id) == "agent_connect_burst" and is_unattributed(
                            getattr(alert, "pid", 0)
                        ):
                            # Unattributed connection bursts are noise on Telegram; they stay in the app log.
                            console.print("[dim]telegram: skipped unattributed connect burst (pid 0)[/]")
                        else:
                            bot.send_agent_alert(
                                alert,
                                png=_event_snapshot(
                                    getattr(alert, "ts", None), f"{alert.rule_id} · {alert.severity}"
                                ),
                            )
                except Exception:
                    pass
            try:
                from sysspectogram.response.auto_kill import auto_kill_from_alert

                kill_msg = auto_kill_from_alert(
                    alert,
                    auto_ban_enabled=bool(auto_ban_cfg.get("enabled")),
                    dry_run=bool(dry_run_actions),
                )
                if kill_msg:
                    console.print(f"[red]{kill_msg}[/]")
                    bot = bot_holder["bot"]
                    if bot is not None:
                        try:
                            bot.client.send_message(bot.prefix(kill_msg))
                        except Exception:
                            pass
            except Exception as exc:
                console.print(f"[yellow]auto_kill failed[/] {exc}")
            webhook = siem_cfg.get("webhook_url")
            if webhook:
                post_webhook(
                    webhook,
                    {
                        "host_id": host_id,
                        "type": "agent",
                        "rule_id": alert.rule_id,
                        "severity": alert.severity,
                        "message": alert.message,
                        "pid": alert.pid,
                        "path": alert.path,
                        "event_id": alert.event_id,
                        "source": alert.source,
                        "source_quality": alert.source_quality,
                        "timestamp_source": alert.timestamp_source,
                    },
                    secret=siem_cfg.get("webhook_secret"),
                )
            _ = pa

        def on_agent_metrics(sample) -> None:
            callback_started = time.perf_counter()
            # Phase 2: feed live web from Rust hot path (ML still uses Python collector).
            received_at = time.time()
            last_agent_seen["ts"] = received_at
            previous = agent_runtime["last_sample_ts"]
            agent_runtime["previous_sample_ts"] = previous
            agent_runtime["last_sample_ts"] = received_at
            agent_runtime["received"] += 1
            if previous is not None:
                agent_runtime["sample_interval_ms"] = max(0.0, (received_at - previous) * 1000.0)
            if metrics_shadow is not None:
                matched = metrics_shadow.add_agent(
                    {
                        "ts": sample.ts,
                        "agent_instance_id": sample.agent_instance_id,
                        "cpu_percent": sample.cpu_percent,
                        "mem_percent": sample.mem_percent,
                        "net_packets_sent_per_s": sample.net_packets_sent_per_s,
                        "net_packets_recv_per_s": sample.net_packets_recv_per_s,
                        "net_bytes_sent_per_s": sample.net_bytes_sent_per_s,
                        "net_bytes_recv_per_s": sample.net_bytes_recv_per_s,
                        "feature_order": sample.feature_order,
                        "host_features": sample.host_features,
                        "unavailable_features": sample.unavailable_features,
                        "skipped_features": sample.skipped_features,
                    }
                )
                if matched is not None:
                    report_metrics_shadow_match(matched)
            try:
                GLOBAL_BUS.push_sample(
                    cpu=float(sample.cpu_percent),
                    mem=float(sample.mem_percent),
                    net=float(sample.net_packets_sent_per_s or sample.net_packets_recv_per_s or 0.0),
                    pattern="agent metrics",
                )
            except Exception:
                pass
            agent_runtime["callback_ms"] = max(
                0.0, (time.perf_counter() - callback_started) * 1000.0
            )
            update_agent_runtime()

        def on_agent_metrics_error(_reason: str) -> None:
            agent_runtime["invalid"] += 1
            update_agent_runtime()

        def on_agent_metrics_drop(_reason: str) -> None:
            agent_runtime["rate_limited"] += 1
            update_agent_runtime()

        def on_agent_alert_error(_reason: str) -> None:
            agent_runtime["invalid"] += 1
            update_agent_runtime()

        vmi_source = None
        vmi_cv_state = None
        vmi_state: dict[str, float] = {"last": 0.0}
        vmi_interval = float(kirk_cfg.get("vmi_interval_sec", 30))
        if kirk_cfg.get("vmi"):
            from sysspectogram.vmi.crossview import CrossViewState
            from sysspectogram.vmi.mock import MockGuestTaskSource

            if str(kirk_cfg.get("vmi_backend", "mock")) == "libvmi":
                from sysspectogram.vmi.libvmi import LibvmiTaskSource

                vmi_source = LibvmiTaskSource(
                    str(kirk_cfg.get("vmi_domain") or ""),
                    profile=_resolve(str(kirk_cfg.get("vmi_profile") or "")),
                    trust=str(kirk_cfg.get("vmi_trust", "lab")),
                )
            else:
                vmi_source = MockGuestTaskSource()
            vmi_cv_state = CrossViewState(confirm=int(kirk_cfg.get("vmi_confirm", 2)))

        def on_agent_pids(pids: set[int]) -> None:
            if vmi_source is None or vmi_cv_state is None:
                return
            now = time.time()
            if now - vmi_state["last"] < vmi_interval:
                return
            vmi_state["last"] = now
            from sysspectogram.vmi import crossview

            try:
                alerts = crossview.check(pids, vmi_source, vmi_cv_state, host_id)
            except Exception as exc:  # fail-open: VMI problems must not stop the guard
                console.print(f"[yellow]vmi check skipped[/] {exc}")
                return
            for a in alerts:
                alert_fanout.emit(a)
                console.print(f"[red]VMI[/] {a['message']} trust={vmi_source.trust}")

        agent_listener = AgentSocketListener(
            sock_path,
            on_alert=on_agent_alert,
            on_pids=on_agent_pids if kirk_cfg.get("vmi") else None,
            on_metrics=on_agent_metrics if bool(agent_cfg.get("metrics", True)) else None,
            on_metrics_error=on_agent_metrics_error,
            on_metrics_drop=on_agent_metrics_drop,
            on_alert_error=on_agent_alert_error,
            cooldown_sec=float(agent_cfg.get("cooldown_sec", 60)),
            max_alerts_per_min=int(agent_cfg.get("max_alerts_per_min", 20)),
            max_network_alerts_per_min=int(agent_cfg.get("max_network_alerts_per_min", 120)),
            require_same_uid=bool(agent_cfg.get("require_same_uid", True)),
            hmac_secret=hmac_secret,
            require_hmac_critical=bool(agent_cfg.get("require_hmac", True)),
        )
        agent_exe_seal: dict[str, str] = {}

        def _on_exe_mismatch(pid: int, exe: str) -> None:
            console.print(f"[red]agent exe mismatch[/] pid={pid} exe={exe}")
            bot = bot_holder["bot"]
            if bot is not None:
                try:
                    from types import SimpleNamespace

                    bot.send_root_alert(
                        SimpleNamespace(
                            pid=pid,
                            comm="agent-swap?",
                            exe=exe,
                            cmdline="agent_exe_mismatch (binary seal failed)",
                        )
                    )
                except Exception:
                    try:
                        bot.client.send_message(
                            bot.prefix(
                                f"KIRK [critical] agent_exe_mismatch\n"
                                f"pid={pid} exe={exe}\n"
                                f"expected={agent_exe_seal.get('path')}"
                            )
                        )
                    except Exception:
                        pass

        agent_listener.on_exe_mismatch = _on_exe_mismatch
        try:
            agent_listener.start()
            console.print(f"[cyan]agent socket[/] listening {sock_path}")
        except OSError as exc:
            console.print(f"[yellow]agent socket[/] {exc}")
            agent_listener = None

        def agent_heartbeat_loop():
            # Persist last TG alert across restarts so we do not re-flood every Start.
            alert_marker = _resolve("state/agent_down_alert.ts")
            try:
                last_alert_sent = float(alert_marker.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                last_alert_sent = 0.0
            agent_pidfile = _resolve(agent_cfg.get("pidfile", "state/agent.pid"))
            while not stop.is_set():
                now = time.time()
                update_agent_runtime()
                if now < float(clean_shutdown_grace.get("until") or 0):
                    wait_stop(stop, 5.0)
                    continue
                if now < agent_down_grace_until:
                    wait_stop(stop, 5.0)
                    continue
                # Process alive ⇒ not "down" even if metrics packets were missed
                # (e.g. socket briefly rebound). Still want metrics eventually.
                alive_pid = _running_agent_pid(agent_pidfile)
                if alive_pid is not None:
                    last_agent_seen["ts"] = now
                    wait_stop(stop, 15.0)
                    continue
                silence = now - last_agent_seen["ts"]
                # First alert after silence threshold; then at most every backoff (30 min).
                min_gap = agent_down_backoff_sec if last_alert_sent else agent_heartbeat_sec
                if silence >= agent_heartbeat_sec and (now - last_alert_sent) >= min_gap:
                    last_alert_sent = now
                    try:
                        alert_marker.parent.mkdir(parents=True, exist_ok=True)
                        alert_marker.write_text(f"{now:.3f}\n", encoding="utf-8")
                    except OSError:
                        pass
                    plain = describe(
                        "agent_kirk_agent_down",
                        f"silence={silence:.0f}s",
                        lang=notify_lang,  # type: ignore[arg-type]
                    )
                    console.print(f"[red]agent_kirk_agent_down[/] silence={silence:.0f}s")
                    try:
                        alert_fanout.emit(
                            {
                                "type": "agent_kirk_agent_down",
                                "host_id": host_id,
                                "silence_sec": silence,
                                "message": plain.what,
                            }
                        )
                    except Exception:
                        pass
                    bot = bot_holder["bot"]
                    if bot is not None:
                        try:
                            body = f"{plain.title}\n{plain.what}\n{plain.action}"
                            bot.client.send_message(bot.prefix(body))
                        except Exception:
                            pass
                wait_stop(stop, 15.0)

        if agent_listener is not None:
            threads.append(
                threading.Thread(target=agent_heartbeat_loop, name="agent-hb", daemon=True)
            )

        def ima_watch_loop():
            if not (kirk_enabled and bool(kirk_cfg.get("ima_watch", True))):
                return
            state_p = _resolve(kirk_cfg.get("ima_state_path", "state/ima_offset.txt"))
            # seed offset so boot history does not flood
            try:
                ima_watch_new_lines(state_p)
            except Exception:
                pass
            while not stop.is_set():
                try:
                    lines = ima_watch_new_lines(state_p)
                except Exception:
                    lines = []
                for ln in lines:
                    low = ln.lower()
                    if "module" not in low and "/lib/modules/" not in low and not low.endswith(".ko"):
                        continue
                    msg = f"IMA new module-related measurement: {ln[:200]}"
                    console.print(f"[magenta]kirk ima[/] {msg}")
                    bot = bot_holder["bot"]
                    if bot is not None:
                        try:
                            bot.client.send_message(
                                bot.prefix(f"KIRK [high] agent_kirk_ima_event\n{msg}\ntrust={kirk_status.get('trust')}")
                            )
                        except Exception:
                            pass
                wait_stop(stop, 30.0)

        if kirk_enabled and bool(kirk_cfg.get("ima_watch", True)):
            threads.append(threading.Thread(target=ima_watch_loop, name="ima-watch", daemon=True))

        # Never start a second agent on the same socket/pidfile (duplicate events + watchdog churn).
        running_agent = (
            _running_agent_pid(_resolve(agent_cfg.get("pidfile") or "state/agent.pid"))
            if agent_cfg.get("auto_start")
            else None
        )
        if running_agent is not None:
            console.print(
                f"[yellow]agent auto_start[/] agent already running pid={running_agent}; "
                "reusing it (not starting a second copy)"
            )
        if agent_cfg.get("auto_start") and agent_listener is not None and running_agent is None:
            import shutil
            import subprocess

            bin_path = agent_cfg.get("binary") or shutil.which("sysspectogram-agent")
            if not bin_path:
                cand = ROOT / "agent" / "target" / "release" / "sysspectogram-agent"
                if cand.exists():
                    bin_path = str(cand)
            if bin_path:
                try:
                    from sysspectogram.trusted_pids import seal_binary

                    agent_exe_seal.update(seal_binary(Path(bin_path)))
                    agent_listener.set_exe_seal(
                        {agent_exe_seal["path"], "/usr/local/sbin/sysspectogram-agent"},
                        agent_exe_seal.get("sha256"),
                    )
                    seal_path = _resolve("state/agent_binary.seal.json")
                    seal_path.parent.mkdir(parents=True, exist_ok=True)
                    seal_path.write_text(
                        __import__("json").dumps(agent_exe_seal, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    console.print(
                        f"[cyan]agent seal[/] {agent_exe_seal['path']} "
                        f"sha256={agent_exe_seal['sha256'][:16]}..."
                    )
                except Exception as exc:
                    console.print(f"[yellow]agent seal[/] {exc}")
                cmd = [
                    str(bin_path),
                    "--socket",
                    sock_path,
                    "--host-id",
                    str(host_id),
                    "--hmac-secret",
                    str(_resolve("state/agent_hmac.secret")),
                    "--pidfile",
                    str(_resolve("state/agent.pid")),
                    "--mode",
                    str(agent_cfg.get("mode", "userspace")),
                    "--poll-ms",
                    str(int(agent_cfg.get("poll_ms", 500))),
                ]
                if agent_cfg.get("metrics", True):
                    cmd.extend(["--metrics-ms", str(int(agent_cfg.get("metrics_ms", 1000)))])
                    try:
                        configured_history = int(agent_cfg.get("metrics_history", 60))
                    except (TypeError, ValueError, OverflowError):
                        configured_history = 60
                    history_help = (
                        _agent_metrics_history_support(bin_path)
                        if configured_history != 60
                        else ""
                    )
                    history_args = _agent_metrics_history_args(agent_cfg, history_help)
                    if history_args:
                        cmd.extend(history_args)
                    elif configured_history != 60:
                        console.print(
                            "[yellow]agent metrics[/] installed agent does not support "
                            "--metrics-history; using its default history"
                        )
                else:
                    cmd.extend(["--metrics-ms", "0"])
                network_cfg = agent_cfg.get("network_sensor") or {}
                if isinstance(network_cfg, dict) and bool(network_cfg.get("enabled", False)):
                    network_help = _agent_metrics_history_support(bin_path)
                    network_args = _agent_network_sensor_args(network_cfg, network_help)
                    if network_args:
                        cmd.extend(network_args)
                    else:
                        console.print(
                            "[yellow]agent network[/] installed agent does not support "
                            "the network sensor flags; sensor remains disabled"
                        )
                if kirk_cfg.get("vmi"):
                    cmd.extend(["--pids-sec", str(int(kirk_cfg.get("vmi_pids_sec", 5)))])
                fim_cfg = agent_cfg.get("fim") or {}
                if bool(fim_cfg.get("enabled")):
                    cmd.append("--fim")
                    cmd.extend(["--fim-interval-sec", str(int(fim_cfg.get("interval_sec", 60)))])
                    cmd.extend(
                        [
                            "--fim-baseline",
                            str(
                                _resolve(
                                    fim_cfg.get("baseline_path", "state/fim-baseline.json")
                                )
                            ),
                        ]
                    )
                jpath = agent_cfg.get("jsonl")
                if jpath:
                    cmd.extend(["--jsonl", str(_resolve(jpath))])
                # Always pass absolute guard/watchdog pidfiles (not only when root_watch is on).
                cmd.extend(
                    [
                        "--guard-pidfile",
                        str(_resolve("state/guard.pid")),
                        "--watchdog-pidfile",
                        str(_resolve("state/watchdog.pid")),
                    ]
                )
                if bool(agent_cfg.get("root_watch", True)):
                    cmd.append("--root-watch")
                    cmd.extend(
                        [
                            "--root-learn-sec",
                            str(int(agent_cfg.get("root_learn_sec", 300))),
                        ]
                    )
                    # Pass root_watch.allow_comms into the Rust agent (exe or comm).
                    rw_cfg = config.get("root_watch") or {}
                    for item in list(rw_cfg.get("allow_comms") or []) + list(
                        agent_cfg.get("root_allow") or []
                    ):
                        s = str(item).strip()
                        if s:
                            cmd.extend(["--root-allow", s])
                else:
                    cmd.append("--no-root-watch")
                wd_cfg = dict(config.get("watchdog") or {})
                if bool(wd_cfg.get("phoenix", True)):
                    cmd.append("--phoenix")
                try:
                    agent_log = _resolve("state/agent.stderr.log")
                    agent_log.parent.mkdir(parents=True, exist_ok=True)
                    log_fh = open(agent_log, "ab", buffering=0)
                    agent_proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=log_fh,
                    )
                    try:
                        log_fh.close()
                    except Exception:
                        pass
                    time.sleep(0.4)
                    rc = agent_proc.poll()
                    if rc is not None:
                        tail = ""
                        try:
                            tail = agent_log.read_bytes()[-800:].decode("utf-8", "replace")
                        except Exception:
                            pass
                        console.print(
                            f"[red]agent auto_start[/] exited rc={rc} — see {agent_log}\n{tail}"
                        )
                        agent_proc = None
                        plain = describe("agent_start_failed", lang=notify_lang)  # type: ignore[arg-type]
                        bot = bot_holder["bot"]
                        if bot is not None:
                            try:
                                bot.client.send_message(
                                    bot.prefix(f"{plain.title}\n{plain.what}\n{plain.action}")
                                )
                            except Exception:
                                pass
                    else:
                        console.print(
                            f"[green]agent auto_start[/] pid={agent_proc.pid} log={agent_log}"
                        )
                        if bool(wd_cfg.get("kernel_protect", False)):
                            try:
                                from sysspectogram.watchdog_kmod import (
                                    kernel_module_present,
                                    register_pid,
                                )

                                if kernel_module_present():
                                    register_pid(int(agent_proc.pid))
                                    console.print("[cyan]watchdog[/] kernel_protect PID registered")
                                else:
                                    console.print(
                                        "[yellow]watchdog[/] kernel_protect enabled but "
                                        "sysspectogram_wd sysfs missing — continuing userspace-only"
                                    )
                            except Exception as exc:
                                console.print(f"[yellow]watchdog kernel_protect[/] {exc}")
                        try:
                            from sysspectogram.trusted_pids import collect_trusted_pids

                            pids = collect_trusted_pids(
                                agent_pidfile=_resolve("state/agent.pid"),
                                watchdog_pidfile=_resolve("state/watchdog.pid"),
                                child_of=int(agent_proc.pid),
                                allowed_exe_paths=set(agent_listener.allowed_exe_paths)
                                or {str(Path(bin_path).resolve())},
                                expected_sha256=agent_exe_seal.get("sha256"),
                            )
                            # Always assign (empty set = drop forgers; never keep stale PIDs).
                            agent_listener.set_allowed_pids(pids if pids else {int(agent_proc.pid)})
                        except Exception:
                            try:
                                agent_listener.set_allowed_pids({int(agent_proc.pid)})
                            except Exception:
                                pass
                except OSError as exc:
                    console.print(f"[yellow]agent auto_start[/] {exc}")
                    plain = describe("agent_start_failed", str(exc), lang=notify_lang)  # type: ignore[arg-type]
                    bot = bot_holder["bot"]
                    if bot is not None:
                        try:
                            bot.client.send_message(
                                bot.prefix(f"{plain.title}\n{plain.what}\n{plain.action}")
                            )
                        except Exception:
                            pass
            else:
                console.print(
                    "[yellow]agent auto_start[/] binary not found - build agent/ "
                    "or put sysspectogram-agent on PATH"
                )
                plain = describe("agent_start_failed", lang=notify_lang)  # type: ignore[arg-type]
                bot = bot_holder["bot"]
                if bot is not None:
                    try:
                        bot.client.send_message(
                            bot.prefix(f"{plain.title}\n{plain.what}\n{plain.action}")
                        )
                    except Exception:
                        pass
        elif agent_listener is not None:
            # external agent (systemd): load prior seal if present
            seal_path = _resolve("state/agent_binary.seal.json")
            if seal_path.exists():
                try:
                    import json as _json

                    agent_exe_seal.update(_json.loads(seal_path.read_text(encoding="utf-8")))
                    agent_listener.set_exe_seal(
                        {
                            agent_exe_seal.get("path", ""),
                            "/usr/local/sbin/sysspectogram-agent",
                        },
                        agent_exe_seal.get("sha256"),
                    )
                except Exception:
                    pass

        def pid_allowlist_loop():
            from sysspectogram.trusted_pids import collect_trusted_pids

            while not stop.is_set():
                if agent_listener is not None:
                    try:
                        extra = set()
                        if agent_proc is not None and agent_proc.poll() is None:
                            extra.add(int(agent_proc.pid))
                        paths = set(agent_listener.allowed_exe_paths) or {
                            "/usr/local/sbin/sysspectogram-agent"
                        }
                        pids = collect_trusted_pids(
                            agent_pidfile=_resolve(
                                agent_cfg.get("pidfile") or "state/agent.pid"
                            ),
                            watchdog_pidfile=_resolve("state/watchdog.pid"),
                            extra=extra,
                            allowed_exe_paths=paths,
                            expected_sha256=agent_exe_seal.get("sha256")
                            or agent_listener.expected_exe_sha256,
                        )
                        # Always refresh — empty means "no trusted sender" (fixes stale PID
                        # after rebuild/seal mismatch that otherwise blocked live metrics).
                        if pids:
                            agent_listener.set_allowed_pids(pids)
                        elif agent_listener.allowed_pids:
                            console.print(
                                "[yellow]agent allowlist[/] empty (dead pidfile or seal "
                                "mismatch) — clearing stale PIDs; reseal after rebuild"
                            )
                            agent_listener.set_allowed_pids(set())
                    except Exception:
                        pass
                wait_stop(stop, 5.0)

        if agent_listener is not None:
            threads.append(
                threading.Thread(target=pid_allowlist_loop, name="pid-allow", daemon=True)
            )

        sess_cfg = config.get("sessions") or {}
        if bool(sess_cfg.get("enabled", True)):
            from sysspectogram.session_watch import SessionWatchState, poll_unexpected, session_key
            from sysspectogram.perimeter.rules import Alert as PAlert

            sess_state = SessionWatchState()
            allow_users = set(str(x) for x in (sess_cfg.get("allow_users") or []))
            allow_cidrs = list(sess_cfg.get("allow_cidrs") or kirk_allow_cidrs or [])

            def session_loop():
                t0 = time.monotonic()
                while not stop.is_set():
                    try:
                        unexpected = poll_unexpected(
                            sess_state,
                            allow_users=allow_users,
                            allow_cidrs=allow_cidrs,
                            learn_sec=float(sess_cfg.get("learn_sec", 120)),
                        )
                        for s in unexpected:
                            key = session_key(s)
                            sess_state.seen.add(key)
                            a = PAlert(
                                rule_id="unexpected_ssh_session",
                                severity="high",
                                message=f"Unexpected login {s.user} on {s.tty} from {s.host or '?'}",
                                ip=s.host if s.host and s.host[0].isdigit() else None,
                                extras={"tty": s.tty, "user": s.user, "host": s.host},
                            )
                            watcher.emit(a)
                            bot = bot_holder["bot"]
                            if bot is not None:
                                try:
                                    bot.send_session_alert(s)
                                except Exception:
                                    pass
                    except Exception as exc:
                        console.print(f"[yellow]session watch[/] {exc}")
                    if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                        break
                    wait_stop(stop, float(sess_cfg.get("poll_sec", 15)))

            threads.append(threading.Thread(target=session_loop, name="sessions", daemon=True))

        root_cfg = config.get("root_watch") or {}
        agent_cfg_rw = config.get("agent") or {}
        agent_on = bool(agent_cfg_rw.get("enabled"))
        root_wanted = bool(root_cfg.get("enabled", False)) or (
            agent_on and bool(agent_cfg_rw.get("root_watch", True))
        )
        # Always run the Python poller when root-watch is configured. Skip each
        # cycle while the agent is alive; fall back when it is missing/crashed.
        if root_wanted:
            from sysspectogram.root_watch import RootWatchState, poll_new_root
            from sysspectogram.perimeter.rules import Alert as PAlert

            root_state = RootWatchState()
            allow_comms = set(str(x) for x in (root_cfg.get("allow_comms") or [])) or None
            agent_pidfile = _resolve(agent_cfg_rw.get("pidfile") or "state/agent.pid")
            fallback_announced = {"on": False}
            poll_sec = float(root_cfg.get("poll_sec", 10 if agent_on else 60))

            def root_loop():
                t0 = time.monotonic()
                while not stop.is_set():
                    try:
                        agent_pid = _running_agent_pid(agent_pidfile) if agent_on else None
                        if not _root_watch_python_should_poll(agent_on, agent_pid):
                            if fallback_announced["on"]:
                                console.print(
                                    f"[cyan]root watch[/] agent (pid {agent_pid})"
                                )
                                fallback_announced["on"] = False
                        else:
                            if not fallback_announced["on"]:
                                console.print(
                                    "[cyan]root watch[/] python fallback "
                                    "(agent missing)"
                                )
                                fallback_announced["on"] = True
                                try:
                                    a = PAlert(
                                        rule_id="root_watch_fallback_active",
                                        severity="medium",
                                        message=(
                                            "Python root-watch fallback active "
                                            "(agent not alive)"
                                        ),
                                    )
                                    watcher.emit(a)
                                except Exception:
                                    pass
                            from sysspectogram.trusted_pids import collect_trusted_pids

                            trusted = collect_trusted_pids(
                                agent_pidfile=agent_pidfile,
                                watchdog_pidfile=_resolve("state/watchdog.pid"),
                                guard_pidfile=_resolve("state/guard.pid"),
                                child_of=os.getpid(),
                                include_descendants=True,
                            )
                            news = poll_new_root(
                                root_state,
                                learn_sec=float(root_cfg.get("learn_sec", 300)),
                                allow_comms=allow_comms,
                                trusted_pids=trusted,
                            )
                            for p in news:
                                a = PAlert(
                                    rule_id="unexpected_root_process",
                                    severity=getattr(p, "severity", None) or "critical",
                                    message=(
                                        f"New root process pid={p.pid} comm={p.comm} "
                                        f"exe={p.exe or '?'} parent={getattr(p, 'parent_comm', '')}"
                                    ),
                                    extras={
                                        "pid": p.pid,
                                        "comm": p.comm,
                                        "path": p.exe,
                                        "cmdline": p.cmdline,
                                        "parent_comm": getattr(p, "parent_comm", ""),
                                    },
                                )
                                watcher.emit(a)
                                bot = bot_holder["bot"]
                                if bot is not None:
                                    try:
                                        bot.send_root_alert(p)
                                    except Exception:
                                        pass
                    except Exception as exc:
                        console.print(f"[yellow]root watch[/] {exc}")
                    if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                        break
                    wait_stop(stop, poll_sec)

            threads.append(threading.Thread(target=root_loop, name="root-watch", daemon=True))
            if agent_on and bool(agent_cfg_rw.get("root_watch", True)):
                console.print(
                    f"[cyan]root watch[/] agent preferred "
                    f"learn={int(agent_cfg_rw.get('root_learn_sec', 300))}s; "
                    f"python fallback poll={poll_sec:.0f}s when agent down"
                )
            else:
                console.print(
                    f"[cyan]root watch[/] python fallback "
                    f"learn={float(root_cfg.get('learn_sec', 300)):.0f}s "
                    f"poll={poll_sec:.0f}s"
                )

    for t in threads:
        t.start()
    # SIGINT and SIGTERM both raise KeyboardInterrupt so the main loop stops.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _guard_interrupt)
        signal.signal(signal.SIGTERM, _guard_interrupt)
    clean_stop = False
    try:
        t0 = time.monotonic()
        while True:
            if duration_sec is not None and time.monotonic() - t0 >= duration_sec:
                break
            if all(not t.is_alive() for t in threads):
                break
            time.sleep(0.5)
        clean_stop = True
    except KeyboardInterrupt:
        console.print("stopping guard...")
        clean_stop = True
    finally:
        stop.set()
        if control_srv is not None:
            try:
                control_srv.stop()
            except Exception:
                pass
        if httpd is not None:
            gate = getattr(httpd, "login_gate", None)
            if gate is not None:
                try:
                    gate.close()
                except Exception:
                    pass
            try:
                httpd.shutdown()
            except Exception:
                pass
        if honeypot is not None:
            honeypot.stop()
        if canary is not None:
            canary.stop()
        if agent_listener is not None:
            agent_listener.stop()
        if agent_proc is not None and agent_proc.poll() is None:
            try:
                agent_proc.terminate()
                agent_proc.wait(timeout=3)
            except Exception:
                try:
                    agent_proc.kill()
                except Exception:
                    pass
        for t in threads:
            t.join(timeout=3)
        watcher.persist()
        if clean_stop:
            _clear_guard_pidfile(os.getpid())
            _drop_file(_resolve("state/unlock.code"))
