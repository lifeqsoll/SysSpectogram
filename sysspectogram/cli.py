from __future__ import annotations

import argparse
import math
import os
import sys
from pathlib import Path

from rich.console import Console

from sysspectogram import DEFAULT_RELEASE_TAG, __version__
from sysspectogram.config import ROOT, configs_dir, load_config, state_root
from sysspectogram.response.actions import NftBackend

console = Console()


def _resolve(path: str | Path) -> Path:
    from sysspectogram.config import resolve_runtime_path

    return resolve_runtime_path(path)


def _cmd_collect(args: argparse.Namespace) -> int:
    from sysspectogram.collect.daemon import CollectDaemon
    from sysspectogram.collect.metrics import MetricsCollector

    cfg = load_config(args.config)
    col_cfg = cfg.get("collector", {})
    collector = MetricsCollector(
        max_cores=int(col_cfg.get("max_cores", 16)),
        socket_sample_every=int(col_cfg.get("socket_sample_every", 5)),
    )
    daemon = CollectDaemon(
        collector,
        interval_sec=float(col_cfg.get("interval_sec", 1.0)),
        csv_path=Path(args.out),
    )
    console.print(f"collecting -> {args.out} duration={args.duration or 'inf'}")
    n = daemon.run(duration_sec=args.duration)
    console.print(f"wrote {n} samples")
    return 0


def _cmd_build_dataset(args: argparse.Namespace) -> int:
    from sysspectogram.preprocess.dataset_builder import build_dataset

    cfg = load_config(args.config)
    win = cfg.get("window", {})
    train = cfg.get("train", {})
    lab = bool(getattr(args, "lab_filters", False))
    # Defaults: no lab filters, no balance. Opt-in via --lab-filters / --balance.
    max_n = getattr(args, "max_normal_cpu_mean", None)
    min_a = getattr(args, "min_anomaly_cpu_mean", None)
    if max_n is not None and float(max_n) < 0:
        max_n = None
    if min_a is not None and float(min_a) < 0:
        min_a = None
    meta = build_dataset(
        normal_csvs=[Path(p) for p in args.normal],
        anomaly_csvs=[Path(p) for p in args.anomaly],
        out_dir=Path(args.out),
        window_size=int(args.window or win.get("size", 60)),
        stride=int(args.stride or win.get("stride", 5)),
        write_png=args.png,
        val_ratio=float(train.get("val_ratio", 0.15)),
        test_ratio=float(getattr(args, "test_ratio", None) or train.get("test_ratio", 0.15)),
        seed=int(train.get("seed", 42)),
        max_normal_cpu_mean=None if max_n is None else float(max_n),
        min_anomaly_cpu_mean=None if min_a is None else float(min_a),
        balance=bool(getattr(args, "balance", False)),
        lab_filters=lab,
    )
    console.print(meta)
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    try:
        import torch  # noqa: F401
    except ImportError:
        console.print("[red]train needs PyTorch[/]: pip install -e '.[ml]'")
        return 2
    from sysspectogram.ml.train import train_models

    cfg = load_config(args.config)
    t = cfg.get("train", {})
    train_models(
        dataset_dir=Path(args.dataset),
        out_dir=Path(args.out),
        epochs=int(args.epochs or t.get("epochs", 15)),
        batch_size=int(t.get("batch_size", 32)),
        lr=float(t.get("lr", 1e-3)),
        seed=int(t.get("seed", 42)),
        cnn_weight=float(t.get("cnn_weight", 0.6)),
        iforest_weight=float(t.get("iforest_weight", 0.4)),
        recall_target=float(t.get("recall_target", 0.9)),
    )
    return 0


def _cmd_export_onnx(args: argparse.Namespace) -> int:
    from sysspectogram.ml.export_onnx import export_cnn_onnx

    meta = export_cnn_onnx(
        _resolve(args.model),
        out_path=_resolve(args.out) if args.out else None,
    )
    console.print(f"[green]exported[/] {meta['onnx']} ({meta['height']}x{meta['width']})")
    return 0


def _cmd_monitor(args: argparse.Namespace) -> int:
    from sysspectogram.runtime_monitor import run_monitor

    cfg = load_config(args.config)
    m = cfg.get("monitor", {})
    c = cfg.get("collector", {})
    run_monitor(
        Path(args.model),
        interval_sec=float(args.interval or m.get("interval_sec", 5)),
        cooldown_sec=float(args.cooldown or m.get("cooldown_sec", 60)),
        top_processes=int(m.get("top_processes", 3)),
        max_cores=int(c.get("max_cores", 16)),
        socket_sample_every=int(c.get("socket_sample_every", 5)),
        jsonl_out=Path(args.jsonl_out) if args.jsonl_out else None,
        supply_chain=cfg.get("supply_chain") or {},
    )
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    from sysspectogram.runtime_analyze import run_analyze

    cfg = load_config(args.config)
    stride = int(cfg.get("window", {}).get("stride", 5))
    run_analyze(
        csv_path=Path(args.csv),
        artifacts_dir=Path(args.model),
        out_path=Path(args.out) if args.out else None,
        stride=stride,
        supply_chain=cfg.get("supply_chain") or {},
    )
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    from sysspectogram.audit.ports import list_listening_and_established
    from sysspectogram.audit.processes import list_top_processes, suspicious_heuristics
    from sysspectogram.audit.report import build_report, write_json
    from sysspectogram.audit.rootkit import rootkit_heuristics

    what = args.what
    processes = list_top_processes(10) if what in {"processes", "report"} else None
    suspicious = suspicious_heuristics() if what in {"processes", "report"} else None
    ports = list_listening_and_established() if what in {"ports", "report"} else None
    downgrade = True
    try:
        cfg = load_config(getattr(args, "config", None))
        downgrade = bool((cfg.get("audit") or {}).get("deleted_exe_downgrade_on_upgrade", True))
    except Exception:
        downgrade = True
    rootkit = (
        rootkit_heuristics(downgrade_on_upgrade=downgrade)
        if what in {"rootkit", "report"}
        else None
    )

    if what == "processes":
        console.print(processes)
        console.print(suspicious)
    elif what == "ports":
        console.print(ports)
    elif what == "rootkit":
        console.print(rootkit)
    else:
        report = build_report(processes=processes, suspicious=suspicious, ports=ports)
        report["rootkit"] = rootkit
        if args.out:
            write_json(Path(args.out), report)
            console.print(f"wrote {args.out}")
        else:
            console.print(report)
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    from sysspectogram.simulate.loads import (
        burn_cpu,
        burn_gpu,
        flood_local_net,
        pressure_gpu_memory,
        pressure_memory,
        thrash_disk,
    )

    kind = args.kind
    duration = float(args.duration)
    console.print(f"simulate {kind} duration={duration}s")
    try:
        if kind == "cpu":
            burn_cpu(duration, workers=args.workers)
        elif kind == "mem":
            pressure_memory(duration, megabytes=args.mb)
        elif kind == "disk":
            thrash_disk(duration, block_mb=args.block_mb)
        elif kind == "net":
            flood_local_net(duration, connections_per_sec=args.rate)
        elif kind == "gpu":
            burn_gpu(duration, size=args.gpu_size)
        elif kind == "gpu-mem":
            pressure_gpu_memory(duration, megabytes=args.gpu_mb)
        else:
            console.print(f"unknown kind {kind}")
            return 2
    except RuntimeError as e:
        console.print(f"[red]simulate {kind} failed:[/] {e}")
        return 2
    return 0


def _cmd_watch_perimeter(args: argparse.Namespace) -> int:
    from sysspectogram.perimeter.watcher import PerimeterWatcher
    from sysspectogram.response.actions import backend_from_config

    cfg = load_config(args.config)
    per = cfg.get("perimeter", {})
    recon = cfg.get("recon", {})
    host = cfg.get("host", {})
    denylist = [_resolve(p) for p in (args.denylist or per.get("denylist_paths") or [])]
    watcher = PerimeterWatcher(
        host_id=host.get("id"),
        fail_threshold=int(per.get("fail_threshold", 8)),
        fail_window_sec=float(per.get("fail_window_sec", 60)),
        scan_unique_ips=int(per["scan_unique_ips"]) if "scan_unique_ips" in per else None,
        scan_unique_ports=int(per["scan_unique_ports"]) if "scan_unique_ports" in per else None,
        scan_window_sec=float(per.get("scan_window_sec", 60)),
        public_ports=(
            [int(p) for p in per.get("public_ports")]
            if per.get("public_ports") is not None
            else None
        ),
        denylist_paths=denylist,
        suspicious_domains=set(per.get("suspicious_domains") or []),
        state_path=_resolve(per.get("state_path", "state/perimeter.json")),
        jsonl_out=_resolve(args.jsonl_out or per.get("jsonl_out", "reports/perimeter.jsonl")),
        recon_dir=_resolve(recon.get("dir", "reports/recon")),
        recon_cooldown_sec=float(recon.get("cooldown_sec", 900)),
        auto_recon=bool(recon.get("auto", False)) and not args.no_recon,
        include_nmap=bool(recon.get("nmap", False)),
        lab_nmap_targets=list((cfg.get("lab") or {}).get("nmap_targets") or ["127.0.0.1", "::1"]),
        passive_dns_url=recon.get("passive_dns_url"),
        poll_sec=float(args.poll or per.get("poll_sec", 2.0)),
        alert_new_egress=bool(per.get("alert_new_egress", False)),
        nft=backend_from_config(cfg),
        auto_ban_rules=(
            set((per.get("auto_ban") or {}).get("rules") or [])
            if (per.get("auto_ban") or {}).get("enabled")
            else set()
        ),
        auto_ban_ttl_sec=float((per.get("auto_ban") or {}).get("ttl_sec", 3600)),
    )
    watcher.run(duration_sec=args.duration)
    return 0


def _cmd_perimeter_replay(args: argparse.Namespace) -> int:
    """Parse auth lines offline; print parsed events (no nft ban)."""
    import json
    from dataclasses import asdict

    from sysspectogram.perimeter.auth import parse_auth_lines

    path = Path(args.file)
    if not path.is_file():
        console.print(f"[red]missing file[/] {path}")
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    events = parse_auth_lines(text.splitlines())
    for ev in events:
        row = asdict(ev)
        print(json.dumps(row, ensure_ascii=False))
    console.print(f"[dim]parsed {len(events)} auth event(s) from {path} (replay only — no ban)[/]")
    return 0


def _cmd_recon(args: argparse.Namespace) -> int:
    from sysspectogram.osint.recon import run_full_recon, save_report

    cfg = load_config(args.config)
    recon = cfg.get("recon", {})
    lab = cfg.get("lab") or {}
    want_nmap = bool(recon.get("nmap", False)) and not args.no_nmap
    report = run_full_recon(
        args.ip,
        include_nmap=want_nmap,
        include_ct=not args.no_ct,
        passive_dns_url=recon.get("passive_dns_url"),
        lab_targets=list(lab.get("nmap_targets") or ["127.0.0.1", "::1"]),
        require_lab_for_nmap=True,
    )
    out = _resolve(args.out or Path(recon.get("dir", "reports/recon")) / "recon.jsonl")
    save_report(report, out)
    console.print(report.summary_text())
    console.print(f"appended {out}")
    return 0


def _cmd_guard(args: argparse.Namespace) -> int:
    from sysspectogram.guard import run_guard

    cfg = load_config(args.config)
    model = _resolve(args.model) if args.model else None
    jsonl = _resolve(args.jsonl_out) if args.jsonl_out else None
    run_guard(
        artifacts_dir=model,
        config=cfg,
        telegram=bool(args.telegram),
        dry_run_actions=bool(args.dry_run),
        duration_sec=args.duration,
        jsonl_out=jsonl,
        enable_web=bool(getattr(args, "web", False)),
    )
    return 0


def _cmd_web(args: argparse.Namespace) -> int:
    if str(getattr(args, "web_op", "") or "") == "login":
        import json
        import time

        from sysspectogram.config import state_root
        from sysspectogram.web.login_code import login_process_alive, read_login_code

        path = state_root() / "state" / "web.login"
        code, deadline, pid = read_login_code(path)
        alive = login_process_alive(pid)
        if not code or not alive:
            stale = bool(code) and path.is_file()
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": (
                            "web is not running (state/web.login is stale)"
                            if stale
                            else "web is not running (no state/web.login)"
                        ),
                        "hint": "start `sysspectogram web` and read the WEB LOGIN CODE it prints",
                    }
                )
            )
            return 2
        if deadline is not None and deadline > 0 and time.time() > deadline:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": "login code expired and web is not refreshing it",
                        "hint": "the web process rotates state/web.login; restart web if this stays stale",
                    }
                )
            )
            return 2
        print(code)
        return 0
    from sysspectogram.web.runtime import run_web_dashboard

    cfg = load_config(args.config)
    model = _resolve(args.model) if args.model else None
    run_web_dashboard(
        config=cfg,
        artifacts_dir=model,
        host=args.host,
        port=args.port,
        duration_sec=args.duration,
    )
    return 0


def _cmd_profiles(args: argparse.Namespace) -> int:
    from sysspectogram.profiles import (
        finetune_note,
        install_profile,
        list_builtin_roles,
        pack_profile,
        pull_profile,
    )

    action = args.profiles_action
    if action == "list":
        for row in list_builtin_roles():
            console.print(f"{row['name']:32} role={row['role']}  {row['note']}")
        console.print(
            "\n[dim]Publish packs as GitHub Release assets: profile-<role>-v1.tar.gz + .sha256[/]"
        )
        return 0
    if action == "pack":
        meta = pack_profile(
            name=args.name,
            role=args.role,
            host_artifacts=_resolve(args.host),
            out_tar=_resolve(args.out),
            agent_iforest=_resolve(args.agent_if) if args.agent_if else None,
            description=args.description or "",
            minisign_secret_key=(
                _resolve(args.minisign_secret_key) if args.minisign_secret_key else None
            ),
        )
        console.print(f"[green]packed[/] {meta['path']} sha256={meta['sha256'][:16]}…")
        return 0
    if action == "pull":
        dest = _resolve(args.out)
        pull_profile(
            args.url,
            dest,
            expected_sha256=args.sha256,
            insecure_no_verify=bool(args.insecure),
        )
        console.print(f"[green]downloaded[/] {dest}")
        return 0
    if action == "install":
        info = install_profile(
            _resolve(args.tar),
            _resolve(args.dest),
            expected_sha256=args.sha256,
            insecure_no_verify=bool(args.insecure),
            public_key=_resolve(args.public_key) if args.public_key else None,
            require_minisign=bool(args.require_signature),
        )
        console.print(f"[green]installed[/] host={info['host']}")
        if info.get("agent_iforest"):
            console.print(f"  agent IF: {info['agent_iforest']}")
        console.print(f"  guard --model {info['host']}")
        return 0
    if action == "finetune-help":
        console.print(finetune_note(_resolve(args.host or "artifacts/profiles/local/host")))
        return 0
    console.print("unknown profiles action")
    return 1


def _cmd_feedback(args: argparse.Namespace) -> int:
    if args.feedback_action == "retrain":
        from sysspectogram.feedback_retrain import retrain_from_feedback

        info = retrain_from_feedback(
            _resolve(args.feedback_dir),
            out_artifacts=_resolve(args.out),
            epochs=int(args.epochs),
            min_per_class=int(getattr(args, "min_per_class", 8)),
            base_dataset=(
                _resolve(args.base_dataset) if getattr(args, "base_dataset", None) else None
            ),
        )
        console.print(f"[green]feedback retrain[/] {info}")
        return 0
    if args.feedback_action == "retrain-if":
        from sysspectogram.feedback_iforest import refit_host_iforest

        info = refit_host_iforest(
            _resolve(args.model),
            _resolve(args.feedback_dir),
            supply_chain=(load_config(args.config).get("supply_chain") or {}),
            minisign_secret_key=(
                _resolve(args.minisign_secret_key) if args.minisign_secret_key else None
            ),
        )
        console.print(f"[green]IF refit[/] {info}")
        return 0
    if args.feedback_action == "status":
        from sysspectogram.feedback_learn import FeedbackLearner

        fl = FeedbackLearner(_resolve(args.feedback_dir))
        console.print(f"counts={fl.counts()} bias={fl.threshold_bias():+.3f}")
        return 0
    console.print("unknown feedback action")
    return 1


def _cmd_train_agent_if(args: argparse.Namespace) -> int:
    from sysspectogram.agent_score import train_agent_iforest

    paths = [_resolve(p) for p in args.jsonl]
    meta = train_agent_iforest(paths, _resolve(args.out), contamination=float(args.contamination))
    console.print(f"[green]agent IF[/] wrote {_resolve(args.out)} samples={meta['n_samples']}")
    return 0


def _cmd_data(args: argparse.Namespace) -> int:
    from sysspectogram.data_bridge import create_data_bundle, pull_cmd, unpack_data_bundle

    if args.data_action == "bundle":
        meta = create_data_bundle(
            [_resolve(p) for p in args.csv],
            _resolve(args.out),
            note=args.note or "",
            host_id=args.host_id,
        )
        console.print(
            f"[green]bundled[/] {meta['path']} sha256={meta['sha256'][:16]}… csv={meta['csv']}"
        )
        return 0
    if args.data_action == "unpack":
        info = unpack_data_bundle(_resolve(args.tar), _resolve(args.dest))
        console.print(f"[green]unpacked[/] csv_dir={info['csv_dir']}")
        return 0
    if args.data_action == "pull-cmd":
        console.print(pull_cmd(args.bundle, args.ssh))
        return 0
    console.print("unknown data action")
    return 1


def _cmd_artifacts(args: argparse.Namespace) -> int:
    from sysspectogram.data_bridge import push_artifacts

    if args.artifacts_action == "push":
        info = push_artifacts(
            _resolve(args.model),
            ssh=args.ssh,
            remote_dir=args.remote,
            restart_unit=args.restart_systemd,
        )
        console.print(f"[green]pushed[/] → {info['ssh']}:{info['remote']}")
        return 0
    if args.artifacts_action == "migrate":
        from sysspectogram.safe_artifacts import migrate_artifacts_dir
        from sysspectogram.supply_chain import write_manifest

        model = _resolve(args.model)
        try:
            done = migrate_artifacts_dir(
                model,
                delete_legacy=bool(getattr(args, "delete_legacy", False)),
                i_trust_this_pickle=bool(getattr(args, "i_trust_this_pickle", False)),
            )
        except RuntimeError as exc:
            console.print(f"[red]migrate refused[/]: {exc}")
            return 2
        write_manifest(model)
        console.print(f"[green]migrated[/] {model}: {done}")
        return 0
    console.print("unknown artifacts action")
    return 1


def _cmd_setup(args: argparse.Namespace) -> int:
    from sysspectogram.setup_wizard import run_setup

    run_setup(prefix=_resolve(args.prefix), role=getattr(args, "role", None))
    return 0


def _cmd_configure(args: argparse.Namespace) -> int:
    from sysspectogram.configure_tui import run_configure

    prefix = state_root() if args.prefix is None else _resolve(args.prefix)
    try:
        run_configure(
            prefix=prefix,
            config_path=_resolve(args.config) if args.config else None,
            accept_recommended=bool(args.accept_recommended),
            non_interactive=bool(args.non_interactive or args.accept_recommended),
            role=getattr(args, "role", None),
            seed_fp=not bool(args.no_seed_fp),
        )
    except EOFError:
        print(
            "configure: stdin closed — re-run with --non-interactive "
            "(or --accept-recommended) for unattended setup"
        )
        return 2
    return 0


MAX_INCIDENT_SOURCE_RECORD_BYTES = 1_048_576


def _load_jsonl(path: Path, *, max_records: int = 100_000) -> tuple[list[dict], int]:
    import heapq
    from itertools import count

    from sysspectogram.incident.normalize import to_epoch

    if not path.exists():
        return [], 0
    capacity = max(1, min(int(max_records), 1_000_000))
    retained: list[tuple[float, int, dict]] = []
    sequence = count()
    dropped = 0
    for obj in _iter_jsonl(path):
        timestamp = to_epoch(obj.get("ts"))
        entry = (timestamp if timestamp is not None else float("-inf"), next(sequence), obj)
        if len(retained) < capacity:
            heapq.heappush(retained, entry)
        elif entry[:2] > retained[0][:2]:
            heapq.heapreplace(retained, entry)
            dropped += 1
        else:
            dropped += 1
    return [entry[2] for entry in sorted(retained)], dropped


def _iter_jsonl(path: Path):
    """Yield valid JSON object records without per-file truncation."""
    import json

    if not path.exists():
        return
    with path.open("rb") as stream:
        while True:
            line = stream.readline(MAX_INCIDENT_SOURCE_RECORD_BYTES + 1)
            if not line:
                break
            if len(line) > MAX_INCIDENT_SOURCE_RECORD_BYTES:
                while line and not line.endswith(b"\n"):
                    line = stream.readline(MAX_INCIDENT_SOURCE_RECORD_BYTES + 1)
                continue
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if isinstance(obj, dict):
                yield obj


def _cmd_spectro(args: argparse.Namespace) -> int:
    from sysspectogram.incident.store import find_incident
    from sysspectogram.viz.snapshot import render_to_file

    if (args.incident is None) == (args.at is None):
        console.print("[red]spectro:[/] give exactly one of --incident or --at")
        return 2
    store_path = Path(args.store) if args.store else state_root() / "state" / "timeseries.sqlite"
    if args.incident is not None:
        inc = find_incident(_resolve(args.incidents), args.incident)
        if inc is None:
            console.print(f"[red]spectro:[/] incident {args.incident} not found")
            return 2
        t0 = float(inc["first_ts"]) - args.before
        t1 = float(inc["last_ts"]) + args.after
        title = f"incident {args.incident} · {inc.get('severity', '')}"
        score = float(inc["risk_max"]) if inc.get("risk_max") is not None else None
    else:
        t0 = float(args.at) - args.before
        t1 = float(args.at) + args.after
        title = "event snapshot"
        score = None
    ok = render_to_file(store_path, t0, t1, _resolve(args.out), title=title, score=score)
    if not ok:
        console.print("[yellow]spectro:[/] no metrics stored for that time (timeseries empty?)")
        return 1
    console.print(f"spectro -> {_resolve(args.out)}")
    return 0


def _cmd_incidents(args: argparse.Namespace) -> int:
    import heapq
    from itertools import count
    import json
    import socket

    from sysspectogram.incident.correlator import DEFAULT_WINDOW_SEC, correlate
    from sysspectogram.incident.normalize import to_epoch
    from sysspectogram.incident.report import render_html, render_markdown
    from sysspectogram.incident.store import find_incident, read_incidents, upsert_incidents

    action = args.incidents_action
    if action == "prune-evidence":
        from sysspectogram.incident.evidence import prune_evidence

        cfg = load_config(getattr(args, "config", None))
        forensic = cfg.get("forensic") or {}
        removed_bytes = prune_evidence(
            state_root() / "state" / "evidence",
            retention_days=int(forensic.get("retention_days", 7)),
            max_disk_mb=int(forensic.get("max_disk_mb", 256)),
        )
        console.print(f"evidence pruned bytes={removed_bytes}")
        return 0
    store = _resolve(args.store)
    if action == "list":
        sources = args.source or [
            "reports/alerts.jsonl",
            "reports/agent.jsonl",
            "reports/perimeter.jsonl",
        ]
        max_events = max(1, min(int(args.max_events), 1_000_000))
        retained: list[tuple[float, int, dict]] = []
        sequence = count()
        dropped_events = 0
        for src in sources:
            for event in _iter_jsonl(_resolve(src)):
                timestamp = to_epoch(event.get("ts"))
                entry = (
                    timestamp if timestamp is not None else float("-inf"),
                    next(sequence),
                    event,
                )
                if len(retained) < max_events:
                    heapq.heappush(retained, entry)
                elif entry[:2] > retained[0][:2]:
                    heapq.heapreplace(retained, entry)
                    dropped_events += 1
                else:
                    dropped_events += 1
        events = [entry[2] for entry in sorted(retained)]
        window = float(args.window) if args.window is not None else DEFAULT_WINDOW_SEC
        incidents = correlate(events, window_sec=window, min_events=max(1, args.min_events))
        if not args.no_save and incidents:
            cfg = load_config(getattr(args, "config", None))
            forensic = cfg.get("forensic") or {}
            incident_store_cfg = cfg.get("incident_store") or {}
            local_host_id = str(
                (cfg.get("host") or {}).get("id") or socket.gethostname()
            )
            previous_by_id = {
                str(previous.get("id")): previous
                for previous in read_incidents(
                    store,
                    max_records=int(incident_store_cfg.get("max_records", 10_000)),
                )
                if previous.get("id") is not None
            }
            if isinstance(forensic, dict) and forensic.get("enabled") is True:
                from sysspectogram.incident.evidence import capture_bundle

                root = state_root()
                evidence_dir = root / "state" / "evidence"
                ts_cfg = cfg.get("timeseries") or {}
                ts_rel = Path(str(ts_cfg.get("path") or "state/timeseries.sqlite"))
                metrics_path = ts_rel if ts_rel.is_absolute() else root / ts_rel
                response_audit_path = root / "reports" / "response_audit.jsonl"
                for incident in incidents:
                    if str(incident.get("host_id") or "") != local_host_id:
                        console.print(
                            "[yellow]evidence capture skipped[/] "
                            f"incident={incident['id']} host={incident.get('host_id')!r} "
                            "does not match the local metrics host"
                        )
                        continue
                    try:
                        reference = capture_bundle(
                            incident,
                            metrics_path=metrics_path,
                            response_audit_path=response_audit_path,
                            evidence_dir=evidence_dir,
                            retention_days=int(forensic.get("retention_days", 7)),
                            max_disk_mb=int(forensic.get("max_disk_mb", 256)),
                            previous_reference=(
                                previous_by_id.get(str(incident.get("id")), {}).get("evidence")
                            ),
                        )
                    except (OSError, ValueError) as exc:
                        console.print(f"[yellow]evidence capture skipped[/] {exc}")
                        continue
                    if reference is not None:
                        incident["evidence"] = reference
                    else:
                        console.print(
                            f"[yellow]evidence capture skipped[/] incident={incident['id']} bundle exceeds limits or has invalid metadata"
                        )
            upsert_incidents(
                store,
                incidents,
                max_records=int(incident_store_cfg.get("max_records", 10_000)),
                retention_days=int(incident_store_cfg.get("retention_days", 365)),
                max_disk_mb=int(incident_store_cfg.get("max_disk_mb", 256)),
            )
        for inc in incidents:
            console.print(
                f"{inc['id']} {inc['severity']:<8} events={inc['event_count']:<4} "
                f"host={inc['host_id'] or '-'} attack={','.join(inc['attack']) or '-'} "
                f"| {inc['reason']}"
            )
        console.print(
            f"incidents={len(incidents)} sources={len(sources)} "
            f"events={len(events)} dropped_events={dropped_events}"
        )
        return 0
    if action == "show":
        inc = find_incident(store, args.id)
        if inc is None:
            console.print(f"[red]incident not found[/] {args.id}")
            return 1
        print(json.dumps(inc, ensure_ascii=False))
        return 0
    if action == "verify-evidence":
        import re

        from sysspectogram.incident.evidence import verify_bundle

        inc = find_incident(store, args.id)
        if inc is None:
            console.print(f"[red]incident not found[/] {args.id}")
            return 1
        evidence = inc.get("evidence")
        filename = evidence.get("file") if isinstance(evidence, dict) else None
        digest = evidence.get("sha256") if isinstance(evidence, dict) else None
        if not isinstance(filename, str) or re.fullmatch(r"[0-9a-f]{64}\.json", filename) is None:
            console.print("[red]evidence reference missing or invalid[/]")
            return 1
        path = state_root() / "state" / "evidence" / filename
        if not isinstance(digest, str) or not verify_bundle(path, digest):
            console.print("[red]evidence integrity check failed[/]")
            return 1
        console.print(f"[green]evidence integrity verified[/] {filename}")
        return 0
    if action == "report":
        inc = find_incident(store, args.id)
        if inc is None:
            console.print(f"[red]incident not found[/] {args.id}")
            return 1
        if args.format == "md":
            body = render_markdown(inc)
            default_out = f"reports/incident-{inc['id']}.md"
        else:
            body = render_html(inc)
            default_out = f"reports/incident-{inc['id']}.html"
        out = _resolve(args.out or default_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(body, encoding="utf-8")
        console.print(f"wrote {out}")
        return 0
    console.print(f"[red]unknown incidents action[/] {action}")
    return 2


def _cmd_lab(args: argparse.Namespace) -> int:
    import json as _json

    from sysspectogram.lab_runs import get_run, list_runs, run_lab

    if args.lab_action == "list":
        rows = [
            {
                "id": r.id,
                "title": r.title,
                "description": r.description,
                "expect_rule": r.expect_rule,
                "duration_sec": r.duration_sec,
                "lab_flag": r.lab_flag,
                "tags": list(r.tags),
            }
            for r in list_runs()
        ]
        if args.json:
            print(_json.dumps(rows))
        else:
            for r in rows:
                console.print(f"{r['id']:<18} {r['title']['en']}  -> {r['expect_rule']}")
        return 0
    try:
        get_run(args.id)
    except KeyError as exc:
        console.print(f"[red]{exc}[/]")
        return 2
    return run_lab(args.id)


def _cmd_scenario(args: argparse.Namespace) -> int:
    import json as _json

    from sysspectogram.settings.scenarios import load_scenarios
    from sysspectogram.settings.schema import explain_diff, load_schema
    from sysspectogram.config import load_config as _load

    scenarios = load_scenarios(configs_dir() / "scenarios")
    if args.scenario_action == "list":
        rows = [{"id": s.id, "title": s.title, "description": s.description} for s in scenarios]
        if args.json:
            print(_json.dumps(rows))
        else:
            for s in rows:
                console.print(f"{s['id']:<20} {s['title']['en']}")
        return 0
    match = [s for s in scenarios if s.id == args.id]
    if not match:
        console.print(f"[red]unknown scenario {args.id!r}[/]")
        return 2
    sc = match[0]
    schema = load_schema(configs_dir() / "schema.yaml")
    current = _load(configs_dir() / "default.yaml")
    console.print(f"[bold]{sc.text('title', args.lang)}[/]")
    console.print(sc.text("description", args.lang))
    for d in explain_diff(schema, current, sc.overrides, args.lang):
        restart = " (restart)" if d.restart else ""
        console.print(f"- {d.key}: {d.old!r} -> {d.new!r}{restart}\n  {d.title}: {d.description}")
    return 0


def _cmd_control(args: argparse.Namespace) -> int:
    """Talk to the running guard's local control socket (SOAR)."""
    import json
    from pathlib import Path

    from sysspectogram.control_socket import request

    sock = Path(args.socket) if getattr(args, "socket", None) else state_root() / "state" / "control.sock"
    payload: dict = {"op": args.control_op}
    if args.control_op == "action":
        payload["name"] = args.name
        raw = getattr(args, "payload", None) or "{}"
        try:
            extra = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"bad --payload JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(extra, dict):
            print("--payload must be a JSON object", file=sys.stderr)
            return 2
        payload["payload"] = extra
    elif args.control_op not in ("status", "ping"):
        # shorthand fields
        if getattr(args, "ip", None):
            payload["ip"] = args.ip
        if getattr(args, "pid", None) is not None:
            payload["pid"] = args.pid
        if getattr(args, "ttl", None) is not None:
            payload["ttl"] = args.ttl
        if getattr(args, "comm", None):
            payload["expect_comm"] = args.comm
    try:
        resp = request(sock, payload)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(resp, ensure_ascii=False))
    return 0 if resp.get("ok") else 1


def _cmd_home_model(args: argparse.Namespace) -> int:
    """Copy a training-machine model dir into artifacts/live for the VPS."""
    import json
    import shutil
    from pathlib import Path

    src = Path(args.source).expanduser().resolve()
    if not src.is_dir():
        print(json.dumps({"ok": False, "error": f"not a directory: {src}"}))
        return 2
    has_onnx = (src / "cnn.onnx").is_file()
    has_pt = (src / "cnn.pt").is_file()
    if not has_onnx and not has_pt:
        print(json.dumps({"ok": False, "error": "need cnn.onnx or cnn.pt in the folder"}))
        return 2
    dest = (ROOT / "artifacts" / "live").resolve()
    dest.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for name in src.iterdir():
        if not name.is_file():
            continue
        if name.name.startswith("."):
            continue
        target = dest / name.name
        shutil.copy2(name, target)
        copied.append(name.name)
    marker = ROOT / "state" / "model.path"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(str(dest) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "dest": str(dest),
                "copied": copied,
                "hint": "set runtime.prefer=onnx (or auto) and restart the guard with --model artifacts/live",
            },
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_home_env(args: argparse.Namespace) -> int:
    """Write or update Telegram keys in project .env (gitignored)."""
    import json
    import sys

    from sysspectogram.secret_file import (
        validate_bot_token,
        validate_chat_id,
        write_secret_file,
    )

    bot_token = getattr(args, "bot_token", None)
    chat_id = getattr(args, "chat_id", None)
    if getattr(args, "from_stdin", False):
        try:
            payload = json.loads(sys.stdin.read() or "{}")
        except json.JSONDecodeError as exc:
            print(json.dumps({"ok": False, "error": f"bad stdin json: {exc}"}))
            return 2
        if not isinstance(payload, dict):
            print(json.dumps({"ok": False, "error": "stdin must be a JSON object"}))
            return 2
        if payload.get("bot_token"):
            bot_token = str(payload["bot_token"])
        if payload.get("chat_id"):
            chat_id = str(payload["chat_id"])

    try:
        if bot_token is not None:
            bot_token = validate_bot_token(str(bot_token))
        if chat_id is not None:
            chat_id = validate_chat_id(str(chat_id))
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2

    from sysspectogram.config import dotenv_path

    env_path = dotenv_path()
    lines: list[str] = []
    if env_path.is_file() and not env_path.is_symlink():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    mapping = {
        "TELEGRAM_BOT_TOKEN": bot_token,
        "TELEGRAM_CHAT_ID": chat_id,
    }
    for key, val in mapping.items():
        if val is None:
            continue
        found = False
        out: list[str] = []
        for line in lines:
            if line.startswith(f"{key}=") or line.startswith(f"export {key}="):
                out.append(f"{key}={val}")
                found = True
            else:
                out.append(line)
        if not found:
            out.append(f"{key}={val}")
        lines = out
    try:
        write_secret_file(env_path, "\n".join(lines).rstrip() + "\n")
    except OSError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps({"ok": True, "path": str(env_path)}))
    return 0


def _cmd_home_onboarding(args: argparse.Namespace) -> int:
    """Mark onboarding complete (or report status)."""
    import json


    marker = state_root() / "state" / "onboarding.done"
    if args.onboarding_action == "status":
        print(json.dumps({"done": marker.is_file(), "path": str(marker)}))
        return 0
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("1\n", encoding="utf-8")
    print(json.dumps({"ok": True, "path": str(marker)}))
    return 0


def _cmd_home_health(args: argparse.Namespace) -> int:
    """Quick Day-0 health: helper, metrics freshness, telegram, unlock."""
    import json
    import socket
    import time
    from pathlib import Path


    root = state_root()
    checks: list[dict] = []

    def add(id_: str, ok: bool, detail: str, *, severity: str = "info") -> None:
        checks.append({"id": id_, "ok": ok, "detail": detail, "severity": severity if not ok else "ok"})

    # Helper socket
    helper_sock = Path(os.environ.get("SYSSPECTOGRAM_HELPER_SOCKET", "/run/sysspectogram/helper.sock"))
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            s.connect(str(helper_sock))
        add("helper", True, f"reachable at {helper_sock}")
    except OSError as exc:
        add("helper", False, f"unreachable ({exc})", severity="warn")

    # Control socket (guard)
    control = root / "state" / "control.sock"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            s.connect(str(control))
        add("guard", True, "control socket open (guard running)")
    except OSError:
        add("guard", False, "guard not running — press Start protection", severity="warn")

    # Timeseries freshness
    ts_path = root / "state" / "timeseries.sqlite"
    now = time.time()
    if not ts_path.is_file():
        add("metrics", False, "no timeseries.sqlite yet", severity="warn")
    else:
        try:
            import sqlite3

            conn = sqlite3.connect(f"file:{ts_path}?mode=ro", uri=True)
            row = conn.execute("SELECT MAX(ts) FROM raw").fetchone()
            conn.close()
            latest = float(row[0] or 0)
            age = now - latest if latest else 1e9
            if age <= 90:
                add("metrics", True, f"fresh samples ({age:.0f}s ago)")
            elif age < 3600:
                add("metrics", False, f"stale ({age:.0f}s ago) — start the guard", severity="warn")
            else:
                add(
                    "metrics",
                    False,
                    f"stale ({age / 3600:.1f}h ago) — start the guard",
                    severity="warn",
                )
        except Exception as exc:
            add("metrics", False, f"cannot read store: {exc}", severity="warn")

    # Telegram
    cfg = load_config(getattr(args, "config", None))
    try:
        from sysspectogram.response.actions import policy_from_config

        policy_from_config(cfg)
        add("config_policy", True, "ssh.port and kirk.egress_allow_cidrs ok")
    except ValueError as exc:
        add("config_policy", False, str(exc), severity="warn")
    tg = cfg.get("telegram") or {}
    token = bool(tg.get("bot_token") or os.environ.get("TELEGRAM_BOT_TOKEN"))
    chat = bool(tg.get("chat_id") or os.environ.get("TELEGRAM_CHAT_ID"))
    enabled = bool(tg.get("enabled"))
    if enabled and token and chat:
        add("telegram", True, "configured")
    elif token and chat:
        add("telegram", True, "keys present (enable in Settings to use)", severity="info")
    else:
        add("telegram", False, "not configured — alerts stay in the app", severity="info")

    # Ping telegram if requested
    ping = getattr(args, "ping", False)
    if ping and token and chat:
        try:
            from sysspectogram.notify_telegram import TelegramClient

            client = TelegramClient(
                str(tg.get("bot_token") or os.environ.get("TELEGRAM_BOT_TOKEN")),
                str(tg.get("chat_id") or os.environ.get("TELEGRAM_CHAT_ID")),
                api_proxy=tg.get("api_proxy") or None,
            )
            client.send_message("SysSpectogram health check: ok")
            add("telegram_ping", True, "test message sent")
        except Exception as exc:
            add("telegram_ping", False, str(exc), severity="warn")

    # Mode / isolate readiness
    mode = str((cfg.get("response") or {}).get("mode") or "observe")
    kirk = cfg.get("kirk") or {}
    allow = list(kirk.get("allow_ssh_cidrs") or [])
    if mode == "isolate" and not allow:
        add(
            "isolate",
            False,
            "isolate mode needs kirk.allow_ssh_cidrs or you may lock yourself out",
            severity="warn",
        )
    else:
        add("mode", True, f"response.mode={mode}")

    # Ban backend (F-04): can we actually ban?
    ban_detail = "unknown"
    ban_ok = False
    try:
        from sysspectogram.response.helper_ban import HelperBanBackend, helper_available

        if os.geteuid() == 0:
            from sysspectogram.response.actions import NftBackend

            # Avoid mutating host sets in health: dry self-check of nft binary only.
            import shutil

            if shutil.which("nft"):
                ban_ok = True
                ban_detail = "nft as root ok"
            else:
                ban_detail = "nft missing"
        elif helper_available():
            detail = HelperBanBackend().selftest()
            if detail.startswith("nft via helper") or detail == "ok" or "ok" in detail.lower():
                ban_ok = True
                ban_detail = detail if detail.startswith("nft") else "nft via helper ok"
            else:
                ban_detail = detail
        else:
            ban_detail = "no privileges (run helper install)"
    except Exception as exc:
        ban_detail = f"ban check error: {exc}"
    enforcing = mode.lower() in {"soft", "full", "isolate", "shield", "aggressive"}
    add(
        "ban_backend",
        ban_ok,
        ban_detail,
        severity="warn" if enforcing and not ban_ok else ("info" if not ban_ok else "ok"),
    )

    ssh_detail = "unknown"
    ssh_ok = False
    try:
        from sysspectogram.perimeter.auth import ssh_auth_lines

        auth_lines, auth_src = ssh_auth_lines(50)
        if auth_src == "none":
            if os.geteuid() == 0:
                ssh_detail = (
                    "no access: no readable system journal "
                    "(install systemd-journald or the helper auth.tail unit)"
                )
            else:
                ssh_detail = (
                    "no access: add user to systemd-journal group or install helper (auth.tail)"
                )
        else:
            ssh_ok = True
            if auth_lines:
                ssh_detail = f"{auth_src} ok ({len(auth_lines)} lines)"
            else:
                ssh_detail = f"{auth_src} ok (0 lines yet — source reachable)"
    except Exception as exc:
        ssh_detail = f"ssh_source check error: {exc}"
    add(
        "ssh_source",
        ssh_ok,
        ssh_detail,
        severity="warn" if enforcing and not ssh_ok else ("info" if not ssh_ok else "ok"),
    )

    # State directory writable (SYSSPECTOGRAM_HOME must be a directory)
    try:
        from sysspectogram.config import ensure_writable_state_root

        ensure_writable_state_root()
        add("state_dir", True, f"writable at {root}")
    except Exception as exc:
        add("state_dir", False, str(exc), severity="warn")

    # Host ML baseline (Phase 7.2) — informational; experimental by default
    try:
        from sysspectogram.ml.host_baseline import HostBaseline

        ml_cfg = cfg.get("ml") or {}
        days = float(ml_cfg.get("baseline_days", 3) or 3)
        hb = HostBaseline(baseline_sec=max(86400.0, days * 86400.0))
        st = hb.status()
        if st.ready:
            add("ml_baseline", True, "ready (experimental host MAD baseline)", severity="info")
        else:
            hrs = st.remaining_sec / 3600.0
            add(
                "ml_baseline",
                True,
                f"ML: learning, ~{hrs:.1f}h left (experimental; no alerts yet)",
                severity="info",
            )
    except Exception as exc:
        add("ml_baseline", False, f"unavailable: {exc}", severity="info")

    required = ["helper", "guard", "metrics", "state_dir"]
    if enforcing:
        required.append("ban_backend")
        required.append("ssh_source")
    ok = all(
        c["ok"] or c.get("severity") == "info"
        for c in checks
        if c["id"] in required
    )
    # Soft/full without ban capability must be ok=false (F-04).
    if enforcing and not ban_ok:
        ok = False
    if enforcing and not ssh_ok:
        ok = False
    if any(c["id"] == "state_dir" and not c["ok"] for c in checks):
        ok = False
    if any(c["id"] == "config_policy" and not c["ok"] for c in checks):
        ok = False
    print(json.dumps({"ok": ok, "checks": checks}, ensure_ascii=False))
    strict = bool(getattr(args, "strict", False))
    if strict and not ok:
        return 1
    return 0 if ok else 1


def _cmd_home_digest(args: argparse.Namespace) -> int:
    """Plain-language summary of the last 24h."""
    import json
    import time
    from collections import Counter


    root = state_root()
    hours = float(getattr(args, "hours", 24) or 24)
    cutoff = time.time() - hours * 3600
    lang = str(getattr(args, "lang", "en") or "en")

    incidents_path = root / "reports" / "incidents.jsonl"
    alerts_path = root / "reports" / "alerts.jsonl"
    perim_path = root / "reports" / "perimeter.jsonl"

    def _as_epoch(raw) -> float:
        if raw is None or raw == "":
            return 0.0
        if isinstance(raw, (int, float)):
            return float(raw)
        text = str(raw).strip()
        try:
            return float(text)
        except ValueError:
            pass
        try:
            from datetime import datetime

            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0

    def read_jsonl(path: Path) -> list[dict]:
        if not path.is_file():
            return []
        out: list[dict] = []
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    out.append(row)
        except OSError:
            return []
        return out

    incidents = [
        r
        for r in read_jsonl(incidents_path)
        if _as_epoch(r.get("last_ts") or r.get("first_ts")) >= cutoff
    ]
    alerts = [r for r in read_jsonl(alerts_path) if _as_epoch(r.get("ts")) >= cutoff]
    perimeter = [r for r in read_jsonl(perim_path) if _as_epoch(r.get("ts")) >= cutoff]

    sev = Counter(str(r.get("severity") or "unknown") for r in incidents)
    rules = Counter()
    for r in incidents:
        for rule in r.get("rules") or []:
            rules[str(rule)] += 1
    for r in alerts + perimeter:
        rid = r.get("rule_id") or r.get("rule")
        if rid:
            rules[str(rid)] += 1

    top_rules = [{"rule": k, "count": v} for k, v in rules.most_common(5)]

    # Metrics snapshot
    risk_max = None
    cpu_avg = None
    ts_path = root / "state" / "timeseries.sqlite"
    if ts_path.is_file():
        try:
            from sysspectogram.timeseries.store import TimeseriesStore

            store = TimeseriesStore(ts_path)
            risk_pts = store.query("host_risk", "24h" if hours >= 24 else "1h")
            cpu_pts = store.query("cpu_percent", "24h" if hours >= 24 else "1h")
            if risk_pts:
                risk_max = max(p.max for p in risk_pts)
            if cpu_pts:
                cpu_avg = sum(p.avg for p in cpu_pts) / len(cpu_pts)
        except Exception:
            pass

    if lang == "ru":
        lines = [
            f"За последние {hours:g} ч:",
            f"· инцидентов: {len(incidents)} (critical={sev.get('critical', 0)}, high={sev.get('high', 0)}, medium={sev.get('medium', 0)})",
            f"· алертов периметра: {len(perimeter)}, host: {len(alerts)}",
        ]
        if risk_max is not None:
            lines.append(f"· макс. риск хоста: {risk_max:.3f}")
        if cpu_avg is not None:
            lines.append(f"· средний CPU: {cpu_avg:.1f}%")
        if top_rules:
            lines.append("· частые правила: " + ", ".join(f"{r['rule']}×{r['count']}" for r in top_rules))
        if not incidents and not perimeter and not alerts:
            lines.append("· всё тихо — подозрительной активности не видно.")
        text = "\n".join(lines)
    else:
        lines = [
            f"Last {hours:g} h:",
            f"· incidents: {len(incidents)} (critical={sev.get('critical', 0)}, high={sev.get('high', 0)}, medium={sev.get('medium', 0)})",
            f"· perimeter alerts: {len(perimeter)}, host: {len(alerts)}",
        ]
        if risk_max is not None:
            lines.append(f"· peak host risk: {risk_max:.3f}")
        if cpu_avg is not None:
            lines.append(f"· avg CPU: {cpu_avg:.1f}%")
        if top_rules:
            lines.append("· top rules: " + ", ".join(f"{r['rule']}×{r['count']}" for r in top_rules))
        if not incidents and not perimeter and not alerts:
            lines.append("· quiet — nothing suspicious recorded.")
        text = "\n".join(lines)

    print(
        json.dumps(
            {
                "ok": True,
                "hours": hours,
                "text": text,
                "incidents": len(incidents),
                "perimeter": len(perimeter),
                "alerts": len(alerts),
                "severity": dict(sev),
                "top_rules": top_rules,
                "risk_max": risk_max,
                "cpu_avg": cpu_avg,
            },
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_home_mute_rule(args: argparse.Namespace) -> int:
    """Mute an alert rule_id for N hours (no unlock required)."""
    import json
    import time

    from sysspectogram.process_labels import ProcessLabelStore

    rule_id = str(getattr(args, "rule_id", "") or "").strip()
    hours = float(getattr(args, "hours", 24) or 24)
    hours = max(0.25, min(hours, 24 * 30))
    if not rule_id:
        print(json.dumps({"ok": False, "error": "rule_id required"}))
        return 2
    store = ProcessLabelStore(state_root() / "state" / "process_labels.json")
    entry = store.mute_rule(
        rule_id,
        note=f"muted {hours:g}h from Control Center",
        source="cc",
        expires_at=time.time() + hours * 3600.0,
    )
    print(
        json.dumps(
            {
                "ok": True,
                "rule_id": rule_id,
                "hours": hours,
                "id": getattr(entry, "id", None),
            },
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_home_checklist(args: argparse.Namespace) -> int:
    """VPS readiness checklist for operators."""
    import json
    import sqlite3
    import time


    cfg = load_config()
    items: list[dict] = []

    def item(id_: str, title: dict, ok: bool, hint: dict) -> None:
        items.append({"id": id_, "title": title, "ok": ok, "hint": hint})

    tg = cfg.get("telegram") or {}
    token = bool(tg.get("bot_token") or os.environ.get("TELEGRAM_BOT_TOKEN"))
    chat = bool(tg.get("chat_id") or os.environ.get("TELEGRAM_CHAT_ID"))
    item(
        "telegram",
        {"en": "Telegram alerts", "ru": "Алерты Telegram"},
        token and chat,
        {
            "en": "Add bot token + chat id in Settings.",
            "ru": "Добавьте токен бота и chat id в Настройках.",
        },
    )

    mode = str((cfg.get("response") or {}).get("mode") or "observe")
    item(
        "mode",
        {"en": "Protection beyond observe", "ru": "Защита сильнее observe"},
        mode in ("shield", "aggressive", "isolate", "enforce"),
        {
            "en": "Switch to Soft auto / Full / Isolation when ready.",
            "ru": "Переключите на мягкий авто / полную защиту / изоляцию.",
        },
    )

    never = list((cfg.get("response") or {}).get("never_ban_cidrs") or [])
    item(
        "never_ban",
        {"en": "Your IP allowlisted (never_ban)", "ru": "Ваш IP в never_ban"},
        bool(never),
        {
            "en": "Settings → Never-ban CIDRs, e.g. YOUR_IP/32 (curl -4 ifconfig.me).",
            "ru": "Настройки → Never-ban CIDR, например ВАШ_IP/32 (curl -4 ifconfig.me).",
        },
    )

    kirk = cfg.get("kirk") or {}
    allow = list(kirk.get("allow_ssh_cidrs") or [])
    item(
        "ssh_allow",
        {"en": "SSH allowlist for isolation", "ru": "SSH allowlist для изоляции"},
        bool(allow) or mode != "isolate",
        {
            "en": "Required before Isolation mode (kirk.allow_ssh_cidrs).",
            "ru": "Нужен перед режимом изоляции (kirk.allow_ssh_cidrs).",
        },
    )

    metrics_ok = False
    ts_path = state_root() / "state" / "timeseries.sqlite"
    if ts_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{ts_path}?mode=ro", uri=True)
            latest = float((conn.execute("SELECT MAX(ts) FROM raw").fetchone() or [0])[0] or 0)
            conn.close()
            metrics_ok = time.time() - latest <= 120
        except Exception:
            metrics_ok = False
    item(
        "metrics",
        {"en": "Metrics flowing", "ru": "Метрики пишутся"},
        metrics_ok,
        {
            "en": "Start protection so Charts and Live fill with data.",
            "ru": "Включите защиту — заполнятся Графики и Онлайн.",
        },
    )

    unlock_on = bool(tg.get("require_console_unlock", True))
    item(
        "unlock",
        {"en": "Console unlock for Telegram actions", "ru": "Разблокировка консоли для Telegram"},
        unlock_on,
        {
            "en": "Keep telegram.require_console_unlock on.",
            "ru": "Оставьте telegram.require_console_unlock включённым.",
        },
    )

    web = bool((cfg.get("web") or {}).get("enabled"))
    item(
        "web_off",
        {"en": "Web UI off by default", "ru": "Веб выключен по умолчанию"},
        not web,
        {
            "en": "Leave web.enabled false unless you need the browser UI.",
            "ru": "Оставьте web.enabled=false, если браузерный UI не нужен.",
        },
    )

    ready = sum(1 for i in items if i["ok"])
    print(
        json.dumps(
            {"ok": ready == len(items), "ready": ready, "total": len(items), "items": items},
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_home_seed_role(args: argparse.Namespace) -> int:
    """Seed role FP process labels (JSON for Control Center onboarding)."""
    import json

    from sysspectogram.process_labels import ProcessLabelStore
    from sysspectogram.role_fp import list_seed_roles, seed_role_labels

    role = str(getattr(args, "role", "") or "").strip().lower()
    known = list_seed_roles()
    if role not in known:
        print(json.dumps({"ok": False, "error": f"unknown role {role!r}", "roles": known}))
        return 2
    store = ProcessLabelStore(state_root() / "state" / "process_labels.json")
    n = seed_role_labels(store, role, source="onboarding")
    print(json.dumps({"ok": True, "role": role, "rules_added": n, "roles": known}))
    return 0


def _cmd_home_update(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.friend_update import update_stack

    res = update_stack(str(getattr(args, "tag", None) or DEFAULT_RELEASE_TAG))
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_bans(args: argparse.Namespace) -> int:
    """list | unban | test-ban via NftBackend (helper when non-root)."""
    import json

    from sysspectogram.config import load_config
    from sysspectogram.response.actions import backend_from_config
    from sysspectogram.response.helper_ban import NoneBanBackend, select_ban_backend

    cfg = load_config()
    never = [str(x) for x in ((cfg.get("response") or {}).get("never_ban_cidrs") or [])]
    nft = backend_from_config(cfg)
    action = str(getattr(args, "bans_action", "") or "")
    if action == "list":
        backend = select_ban_backend(config=cfg, never_ban_cidrs=never)
        if isinstance(backend, NoneBanBackend):
            out = backend.list_bans_result()
            print(
                json.dumps(
                    {
                        "ok": False,
                        "ips": [],
                        "error": out.get("error") or "no privileges",
                        "hint": out.get("hint"),
                    },
                    ensure_ascii=False,
                )
            )
            return 1
        lister = getattr(backend, "list_bans_result", None)
        if callable(lister):
            result = lister()
        else:
            result = {"ok": True, "ips": [getattr(b, "ip", b) for b in backend.list_bans()]}
        if not result.get("ok"):
            print(
                json.dumps(
                    {
                        "ok": False,
                        "ips": [],
                        "error": result.get("error") or "ban.list failed",
                        "hint": result.get("hint"),
                    },
                    ensure_ascii=False,
                )
            )
            return 1
        source = result.get("source")
        if source is None and not isinstance(backend, NoneBanBackend):
            from sysspectogram.response.helper_ban import HelperBanBackend

            if isinstance(backend, HelperBanBackend):
                source = "helper"
        print(
            json.dumps(
                {"ok": True, "ips": list(result.get("ips") or []), "source": source},
                ensure_ascii=False,
            )
        )
        return 0
    if action == "unban":
        msg = nft.unban_ip(str(args.ip))
        ok = msg.startswith("unbanned") or "absent" in msg
        print(json.dumps({"ok": ok, "detail": msg}, ensure_ascii=False))
        return 0 if ok else 1
    if action == "test-ban":
        if getattr(args, "force", False):
            nft._force_ban = True  # type: ignore[attr-defined]
        try:
            ttl = float(getattr(args, "ttl", 60))
        except (TypeError, ValueError):
            print(json.dumps({"ok": False, "error": "invalid ttl"}))
            return 2
        if not math.isfinite(ttl) or ttl <= 0 or ttl > 3600:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": "test-ban ttl must be in (0, 3600]",
                        "hint": "lab self-test only; use a short positive TTL",
                    }
                )
            )
            return 2
        msg = nft.ban_ip(str(args.ip), ttl_sec=ttl)
        ok = msg.startswith("banned")
        print(json.dumps({"ok": ok, "detail": msg}, ensure_ascii=False))
        return 0 if ok else 1
    print(json.dumps({"ok": False, "error": f"unknown action {action}"}))
    return 2


def _cmd_doctor(args: argparse.Namespace) -> int:
    """Collect versions + health checks; redact secrets by default (8.13)."""
    import json
    import platform
    import re
    import shutil

    from sysspectogram import __version__

    redact = not bool(getattr(args, "no_redact", False))

    def _mask_ip(text: str) -> str:
        if not redact:
            return text
        return re.sub(
            r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b",
            lambda m: f"{m.group(1)}.{m.group(2)}.{m.group(3)}.x"
            if not m.group(1).startswith("192") and m.group(1) not in {"127", "10", "0"}
            else m.group(0)
            if m.group(1) in {"127", "10"} or (m.group(1) == "192" and m.group(2) == "0" and m.group(3) == "2")
            or (m.group(1) == "198" and m.group(2) == "51")
            or (m.group(1) == "203" and m.group(2) == "0")
            else f"{m.group(1)}.{m.group(2)}.{m.group(3)}.x",
            text,
        )

    # Reuse health
    import io
    import contextlib
    from argparse import Namespace as Ns

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        health_rc = _cmd_home_health(Ns(ping=False))
    try:
        health = json.loads(buf.getvalue())
    except json.JSONDecodeError:
        health = {"ok": False, "checks": [], "raw": buf.getvalue()}

    report = {
        "ok": health_rc == 0 and bool(health.get("ok")),
        "version": __version__,
        "python": platform.python_version(),
        "os": platform.platform(),
        "state_root": str(state_root()),
        "nft": bool(shutil.which("nft")),
        "helper_socket": os.environ.get("SYSSPECTOGRAM_HELPER_SOCKET", "/run/sysspectogram/helper.sock"),
        "health": health,
        "hints": [],
    }
    for c in health.get("checks") or []:
        if c.get("ok"):
            continue
        cid = c.get("id")
        if cid == "ban_backend":
            report["hints"].append("install helper + usermod -aG sysspectogram $USER; re-login")
        elif cid == "helper":
            report["hints"].append("sudo bash scripts/install-helper-from-release.sh <TAG>")
        elif cid == "guard":
            report["hints"].append("python -m sysspectogram protect enable")
        elif cid == "ssh_source":
            report["hints"].append("sudo usermod -aG systemd-journal $USER && re-login")
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(_mask_ip(text) if redact else text)
    return 0 if report["ok"] else 1


def _cmd_home_confirm_mode(args: argparse.Namespace) -> int:
    """Clear mode_pending.json after operator confirms soft/full."""
    import json
    from pathlib import Path

    path = state_root() / "state" / "mode_pending.json"
    if path.is_file():
        path.unlink()
        print(json.dumps({"ok": True, "cleared": str(path)}))
        return 0
    print(json.dumps({"ok": True, "cleared": None, "detail": "no pending mode"}))
    return 0


def _cmd_protect(args: argparse.Namespace) -> int:
    import json

    from sysspectogram import protect_service as ps

    action = str(getattr(args, "protect_action", "") or "")
    if action == "enable":
        try:
            from sysspectogram.admin_ip import seed_never_ban
            from sysspectogram.config import load_config

            # Detect only — never auto-write (MITM / wrong-NAT risk). Explicit: home seed-never-ban.
            seed = seed_never_ban(write=False)
            cfg = load_config()
            mode = str((cfg.get("response") or {}).get("mode") or "observe").lower()
            never = list((cfg.get("response") or {}).get("never_ban_cidrs") or [])
            if mode not in ("observe", "notify", "") and not never:
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "error": "never_ban empty — run: python -m sysspectogram home seed-never-ban",
                            "detected_ip": seed.get("ip"),
                            "seed": seed,
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
                return 2
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"never_ban check: {exc}"}))
            return 2
    fn = {
        "status": ps.status,
        "enable": ps.install_and_enable,
        "disable": ps.disable_and_stop,
        "start": ps.start,
        "stop": ps.stop,
        "restart": ps.restart,
    }.get(action)
    if not fn:
        print(json.dumps({"ok": False, "error": f"unknown action {action}"}))
        return 2
    res = fn()
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def _cmd_home_seed_never_ban(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.admin_ip import seed_never_ban

    raw_ip = getattr(args, "ip", None)
    if raw_ip is not None and not str(raw_ip).strip():
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": (
                        "empty --ip: SSH_CONNECTION is empty here; "
                        "pass your admin IP explicitly"
                    ),
                },
                ensure_ascii=False,
            )
        )
        return 2

    out = seed_never_ban(
        write=not bool(getattr(args, "dry_run", False)),
        force=bool(getattr(args, "force", False)),
        ip=str(raw_ip).strip() if raw_ip is not None else None,
    )
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") else 1


def _cmd_home_uninstall(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.home_uninstall import uninstall_stack

    out = uninstall_stack(purge_data=bool(getattr(args, "purge_data", False)))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") else 1


def _cmd_edge(args: argparse.Namespace) -> int:
    import json
    import sys

    from sysspectogram.edge import clear_under_attack, edge_status, playbook_m, set_under_attack

    action = str(getattr(args, "edge_action", "") or "")
    lang = str(getattr(args, "lang", None) or "en")
    if action == "playbook":
        text = playbook_m(lang)
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "playbook": text}, ensure_ascii=False, indent=2))
        else:
            print(text)
        return 0
    if action == "status":
        print(json.dumps(edge_status(lang=lang), ensure_ascii=False, indent=2))
        return 0

    def _need_yes() -> int | None:
        if bool(getattr(args, "yes", False)):
            return None
        if not sys.stdin.isatty():
            print(json.dumps({"ok": False, "error": "need --yes"}))
            return 2
        try:
            ans = input(f"Type YES to confirm edge {action}: ").strip()
        except EOFError:
            print(json.dumps({"ok": False, "error": "need --yes"}))
            return 2
        if ans != "YES":
            print(json.dumps({"ok": False, "error": "aborted"}))
            return 2
        return None

    denied = _need_yes()
    if denied is not None:
        return denied
    if action == "under-attack":
        print(json.dumps(set_under_attack(), ensure_ascii=False, indent=2))
        return 0
    if action == "clear":
        level = str(getattr(args, "level", None) or "high")
        print(json.dumps(clear_under_attack(level=level), ensure_ascii=False, indent=2))
        return 0
    print(json.dumps({"ok": False, "error": f"unknown edge action {action}"}))
    return 2


def _cmd_menu(args: argparse.Namespace) -> int:
    from sysspectogram.friend_menu import run_menu

    return int(run_menu())


def _cmd_home_settings(args: argparse.Namespace) -> int:
    """Write allowlisted keys to state/user-settings.json (no root helper required)."""
    import json

    from sysspectogram.config import (
        OVERLAY_ALLOWED,
        configs_dir,
        ensure_writable_state_root,
        user_settings_path,
    )
    from sysspectogram.settings.schema import load_schema, validate_changes
    from sysspectogram.settings_lock import update_user_settings

    try:
        ensure_writable_state_root()
    except RuntimeError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2

    raw = getattr(args, "changes", None) or "{}"
    try:
        changes = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(json.dumps({"ok": False, "error": f"bad JSON: {exc}"}))
        return 2
    if not isinstance(changes, dict):
        print(json.dumps({"ok": False, "error": "changes must be an object"}))
        return 2

    # Canonical modes match schema; synonyms normalize before validate/write.
    _MODE_ALIASES = {
        "enforce": "shield",
        "soft": "shield",
        "full": "aggressive",
        "notify": "observe",
    }
    _MODE_ENFORCING = frozenset({"shield", "aggressive", "isolate"})
    normalized: dict = {}
    rejected: list[str] = []
    for key, value in changes.items():
        if key not in OVERLAY_ALLOWED:
            rejected.append(str(key))
            continue
        if key == "response.mode":
            if not isinstance(value, str) or not str(value).strip():
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "error": "response.mode must be observe|shield|aggressive|isolate "
                            "(aliases: soft→shield, full→aggressive, notify→observe, enforce→shield)",
                        }
                    )
                )
                return 2
            mode = _MODE_ALIASES.get(str(value).strip().lower(), str(value).strip().lower())
            value = mode
            if mode in _MODE_ENFORCING:
                from sysspectogram.response.helper_ban import helper_available

                if os.geteuid() != 0 and not helper_available():
                    print(
                        json.dumps(
                            {
                                "ok": False,
                                "error": "soft/full/isolate require helper (nft bans)",
                                "hint": "sudo bash scripts/install-helper-from-release.sh <TAG> "
                                "&& usermod -aG sysspectogram $USER; re-login",
                            }
                        )
                    )
                    return 2
        if key == "response.never_ban_cidrs":
            from sysspectogram.admin_ip import validate_never_ban_value

            canon, err = validate_never_ban_value(value)
            if err is not None:
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "error": f"never_ban_cidrs: {err}",
                            "hint": "host IP or /24+/64+ only; no 0.0.0.0/127.0.0.1",
                        }
                    )
                )
                return 2
            value = canon or ""
        elif key == "kirk.allow_ssh_cidrs":
            from sysspectogram.config import _parse_cidr_list
            from sysspectogram.net_ip import validate_allow_ssh_cidrs

            try:
                value = ", ".join(validate_allow_ssh_cidrs(_parse_cidr_list(value)))
            except ValueError as exc:
                print(json.dumps({"ok": False, "error": f"allow_ssh_cidrs: {exc}"}))
                return 2
        normalized[str(key)] = value

    try:
        schema = load_schema(configs_dir() / "schema.yaml")
        errs = validate_changes(schema, normalized)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"schema validate failed: {exc}"}))
        return 2
    if errs:
        print(json.dumps({"ok": False, "error": errs[0], "errors": errs}))
        return 2

    force = bool(getattr(args, "force", False))
    path = user_settings_path()
    applied: dict = {}

    def _mutator(current: dict) -> dict | None:
        for key, value in normalized.items():
            current[key] = value
            applied[key] = value
        return current

    result = update_user_settings(_mutator, path=path, force=force)
    if not result.get("ok"):
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": result.get("reason") or "write_failed",
                    "hint": result.get("hint")
                    or "fix state/user-settings.json or re-run with --force (backs up .bak)",
                }
            )
        )
        return 2

    rollback_info = None
    mode_applied = applied.get("response.mode")
    if (
        mode_applied is not None
        and str(mode_applied).lower() not in {"observe", "notify", ""}
        and not getattr(args, "no_rollback", False)
    ):
        from sysspectogram.response.mode_rollback import schedule_mode_pending

        rollback_info = schedule_mode_pending(str(mode_applied))
    out = {
        "ok": True,
        "path": str(path),
        "applied": applied,
        "rejected": rejected,
        "written": bool(result.get("written")),
    }
    if rollback_info is not None:
        out["mode_pending"] = rollback_info
    print(json.dumps(out, ensure_ascii=False, allow_nan=False))
    return 0


def _cmd_home_confirm_mode(args: argparse.Namespace) -> int:
    """Clear mode auto-rollback deadline after confirming enforcing mode."""
    import json

    from sysspectogram.response.mode_rollback import clear_mode_pending, load_mode_pending

    pending = load_mode_pending()
    clear_mode_pending()
    print(
        json.dumps(
            {"ok": True, "cleared": pending is not None, "was": pending},
            ensure_ascii=False,
        )
    )
    return 0


def _pair_tty_or_unlock(args: argparse.Namespace) -> dict | None:
    """Gate non-interactive pair-remote (cron / piped same-UID abuse).

    A real controlling TTY is enough. Same-UID code can still fake a pty via
    ``pty.fork()`` — that is accepted; this gate only stops dumb non-tty callers.
    For automation without a console, pass ``--unlock-code`` matching
    ``state/unlock.code``.
    """
    import secrets
    import sys

    if sys.stdin.isatty():
        return None
    code = str(getattr(args, "unlock_code", "") or "").strip()
    if not code:
        return {
            "ok": False,
            "error": "pair requires a TTY (interactive console) or --unlock-code",
            "hint": "run on the VPS console, or: home pair-remote --unlock-code CODE",
        }
    from sysspectogram.console_unlock import ConsoleUnlock

    code_path = state_root() / "state" / "unlock.code"
    try:
        if code_path.is_file():
            want = ConsoleUnlock.normalize(code_path.read_text(encoding="utf-8"))
            got = ConsoleUnlock.normalize(code)
            if want and len(want) == len(got) and secrets.compare_digest(want, got):
                return None
    except OSError:
        pass
    return {"ok": False, "error": "bad unlock code for non-TTY pair"}


def _cmd_home_pair_remote(args: argparse.Namespace) -> int:
    import json

    denied = _pair_tty_or_unlock(args)
    if denied is not None:
        print(json.dumps(denied, ensure_ascii=False, indent=2))
        return 2

    from sysspectogram.remote_devices import begin_pair

    out = begin_pair(label=str(getattr(args, "label", "") or ""))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") else 2


def _cmd_home_pair_complete(args: argparse.Namespace) -> int:
    import json

    # Completing an already-pending pair is allowed without TTY (admin finishes
    # over SSH after operator started pair-remote on console). Starting a new
    # pair still needs TTY/unlock via pair-remote.
    from sysspectogram.remote_devices import complete_pair

    out = complete_pair(str(args.code), label=getattr(args, "label", None))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") else 2


def _cmd_home_remote_list(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.remote_devices import list_devices

    rows = [
        {"device_id": d.device_id, "label": d.label, "created_at": d.created_at}
        for d in list_devices()
    ]
    print(json.dumps({"ok": True, "devices": rows}, indent=2))
    return 0


def _cmd_home_remote_revoke(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.remote_devices import revoke_all, revoke_device

    if getattr(args, "all", False):
        out = revoke_all()
    else:
        out = revoke_device(str(args.device_id))
    print(json.dumps(out, indent=2))
    return 0 if out.get("ok") else 2


def _fleet_require_yes(args: argparse.Namespace, label: str) -> int | None:
    """Gate destructive fleet mass-ops. Returns exit code to stop, or None to continue."""
    import json
    import sys

    if bool(getattr(args, "yes", False)):
        return None
    if not sys.stdin.isatty():
        print(json.dumps({"ok": False, "error": "need --yes", "op": label}))
        return 2
    try:
        ans = input(f"Type YES to confirm fleet {label}: ").strip()
    except EOFError:
        print(json.dumps({"ok": False, "error": "need --yes", "op": label}))
        return 2
    if ans != "YES":
        print(json.dumps({"ok": False, "error": "aborted", "op": label}))
        return 2
    return None


def _cmd_fleet(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.fleet.ops import (
        apply_profile,
        attack,
        ban_ip,
        incidents_feed,
        mark_false_positive,
        release,
        status_many,
        timeseries_latest,
        timeseries_metrics,
        timeseries_query_many,
        unlock_locked,
        warmup_remote,
    )
    from sysspectogram.fleet.pair import pair_finish, pair_start, suggest_keyscan
    from sysspectogram.fleet.store import (
        FleetEdge,
        FleetGroup,
        FleetHost,
        FleetProfile,
        FleetStore,
        default_fleet_path,
    )

    store = FleetStore(Path(args.path) if getattr(args, "path", None) else None)
    action = getattr(args, "fleet_action", "list")
    identity = getattr(args, "identity", None) or None
    scope = getattr(args, "scope", None) or "all"
    if action == "path":
        print(json.dumps({"ok": True, "path": str(store.path)}))
        return 0
    if action == "list":
        st = store.load()
        print(
            json.dumps(
                {
                    "ok": True,
                    "path": str(store.path),
                    "primary_host_id": st.primary_host_id,
                    "hosts": [h.public_dict() for h in st.hosts],
                    "groups": [asdict_group(g) for g in st.groups],
                    "profiles": [asdict_profile(p) for p in st.profiles],
                    "edges": [e.as_dict() for e in st.edges],
                },
                indent=2,
                default=str,
            )
        )
        return 0
    if action == "add":
        import sys as _sys

        tags = [t.strip() for t in str(getattr(args, "tags", "") or "").split(",") if t.strip()]
        token = str(getattr(args, "device_token", "") or "")
        if bool(getattr(args, "device_token_stdin", False)):
            token = (_sys.stdin.read() or "").strip()
        elif not token:
            token = (os.environ.get("SYSSPECTOGRAM_DEVICE_TOKEN") or "").strip()
        host = FleetHost(
            id=str(args.id),
            label=str(args.label or args.id),
            ssh=str(args.ssh or ""),
            home_path=str(args.home or ""),
            device_id=str(args.device_id or ""),
            device_token=token,
            role=str(args.role or "worker"),
            tags=tags,
            profile_id=getattr(args, "profile_id", None) or None,
            host_key_line=str(getattr(args, "host_key_line", None) or ""),
        )
        st = store.upsert_host(host)
        print(json.dumps({"ok": True, "primary_host_id": st.primary_host_id, "n": len(st.hosts)}))
        return 0
    if action == "primary":
        try:
            st = store.set_primary(str(args.id))
        except KeyError:
            print(json.dumps({"ok": False, "error": "unknown host id"}))
            return 2
        print(json.dumps({"ok": True, "primary_host_id": st.primary_host_id}))
        return 0
    if action == "remove":
        st = store.remove_host(str(args.id))
        print(json.dumps({"ok": True, "n": len(st.hosts), "primary_host_id": st.primary_host_id}))
        return 0
    if action == "profile-set":
        raw = getattr(args, "settings", None) or "{}"
        try:
            settings = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(json.dumps({"ok": False, "error": f"bad settings JSON: {exc}"}))
            return 2
        if not isinstance(settings, dict):
            print(json.dumps({"ok": False, "error": "settings must be an object"}))
            return 2
        if str(settings.get("response.mode") or "").lower() == "isolate":
            print(json.dumps({"ok": False, "error": "profiles must not set response.mode=isolate"}))
            return 2
        st = store.upsert_profile(
            FleetProfile(
                id=str(args.id),
                label=str(args.label or args.id),
                settings=settings,
                ml_artifact=getattr(args, "ml_artifact", None) or None,
            )
        )
        print(json.dumps({"ok": True, "n_profiles": len(st.profiles)}))
        return 0
    if action == "profile-apply":
        denied = _fleet_require_yes(args, "profile-apply")
        if denied is not None:
            return denied
        print(
            json.dumps(
                apply_profile(
                    store,
                    str(args.id),
                    scope,
                    identity=identity,
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "pin-host":
        st = store.load()
        hid = str(args.id)
        line = str(getattr(args, "host_key_line", "") or "").strip()
        if not line:
            print(json.dumps({"ok": False, "error": "--host-key-line required"}))
            return 2
        host = next((h for h in st.hosts if h.id == hid), None)
        if host is None:
            print(json.dumps({"ok": False, "error": "unknown host id"}))
            return 2
        host.host_key_line = line
        store.upsert_host(host)
        print(json.dumps({"ok": True, "id": hid, "pinned": True}))
        return 0
    if action == "pair-start":
        print(
            json.dumps(
                pair_start(
                    ssh=str(args.ssh),
                    home_path=str(getattr(args, "home", None) or ""),
                    label=str(getattr(args, "label", None) or "device"),
                    identity=identity,
                    host_key_line=str(getattr(args, "host_key_line", None) or ""),
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "pair-finish":
        print(
            json.dumps(
                pair_finish(
                    store,
                    ssh=str(args.ssh),
                    home_path=str(getattr(args, "home", None) or ""),
                    code=str(args.code),
                    host_id=str(args.id),
                    label=str(getattr(args, "label", None) or ""),
                    role=str(getattr(args, "role", None) or "worker"),
                    identity=identity,
                    host_key_line=str(getattr(args, "host_key_line", None) or ""),
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "keyscan":
        print(json.dumps(suggest_keyscan(str(args.ssh)), indent=2, ensure_ascii=False))
        return 0
    if action == "group-set":
        host_ids = [x.strip() for x in str(args.hosts or "").split(",") if x.strip()]
        st = store.upsert_group(
            FleetGroup(
                id=str(args.id),
                label=str(args.label or args.id),
                host_ids=host_ids,
                profile_id=getattr(args, "profile_id", None) or None,
                primary_host_id=getattr(args, "primary_host_id", None) or None,
            )
        )
        print(json.dumps({"ok": True, "n_groups": len(st.groups)}))
        return 0
    if action == "edge-add":
        st = store.add_edge(
            FleetEdge(
                frm=str(args.frm),
                to=str(args.to),
                kind=str(args.kind or "depends_on"),
                note=str(args.note or ""),
            )
        )
        print(json.dumps({"ok": True, "n_edges": len(st.edges), "edges": [e.as_dict() for e in st.edges]}))
        return 0
    if action == "edge-rm":
        st = store.remove_edge(str(args.frm), str(args.to), getattr(args, "kind", None) or None)
        print(json.dumps({"ok": True, "n_edges": len(st.edges)}))
        return 0
    if action == "graph":
        st = store.load()
        deps = {}
        for h in st.hosts:
            deps[h.id] = store.dependents(h.id)
        print(
            json.dumps(
                {
                    "ok": True,
                    "primary_host_id": st.primary_host_id,
                    "hosts": [h.public_dict() for h in st.hosts],
                    "groups": [asdict_group(g) for g in st.groups],
                    "profiles": [asdict_profile(p) for p in st.profiles],
                    "edges": [e.as_dict() for e in st.edges],
                    "dependents": deps,
                },
                indent=2,
            )
        )
        return 0
    if action == "warmup":
        # local checklist if scope is local/self; else remote fan-out
        if scope in ("local", "self", "."):
            from sysspectogram.fleet.warmup import warmup_checklist

            print(json.dumps(warmup_checklist(), indent=2, ensure_ascii=False))
            return 0
        print(json.dumps(warmup_remote(store, scope, identity=identity), indent=2, ensure_ascii=False))
        return 0
    if action == "status":
        print(json.dumps(status_many(store, scope, identity=identity), indent=2, ensure_ascii=False))
        return 0
    if action == "unlock-locked":
        denied = _fleet_require_yes(args, "unlock-locked")
        if denied is not None:
            return denied
        print(json.dumps(unlock_locked(store, scope, identity=identity), indent=2, ensure_ascii=False))
        return 0
    if action == "attack":
        denied = _fleet_require_yes(args, "attack")
        if denied is not None:
            return denied
        level = str(getattr(args, "level", "L2") or "L2")
        deps = bool(getattr(args, "deps", False))
        print(
            json.dumps(
                attack(store, scope, level=level, deps=deps, identity=identity),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "release":
        denied = _fleet_require_yes(args, "release")
        if denied is not None:
            return denied
        print(json.dumps(release(store, scope, identity=identity), indent=2, ensure_ascii=False))
        return 0
    if action == "ban":
        denied = _fleet_require_yes(args, "ban")
        if denied is not None:
            return denied
        ip = str(getattr(args, "ip", "") or "")
        if not ip:
            print(json.dumps({"ok": False, "error": "--ip required"}))
            return 2
        print(
            json.dumps(
                ban_ip(
                    store,
                    scope,
                    ip,
                    ttl_sec=float(getattr(args, "ttl", 3600) or 3600),
                    identity=identity,
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "incidents":
        print(
            json.dumps(
                incidents_feed(
                    store,
                    scope,
                    limit=int(getattr(args, "limit", 40) or 40),
                    identity=identity,
                ),
                indent=2,
                ensure_ascii=False,
                default=str,
            )
        )
        return 0
    if action == "timeseries-metrics":
        print(
            json.dumps(
                timeseries_metrics(store, scope, identity=identity),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "timeseries-latest":
        print(
            json.dumps(
                timeseries_latest(
                    store,
                    scope,
                    metrics=str(getattr(args, "metrics", "") or ""),
                    identity=identity,
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "timeseries-query":
        metrics = str(getattr(args, "metrics", "") or "")
        if not metrics.strip():
            print(json.dumps({"ok": False, "error": "--metrics required"}))
            return 2
        range_name = str(getattr(args, "range_name", None) or "1h")
        max_points = int(getattr(args, "max_points", None) or 240)
        print(
            json.dumps(
                timeseries_query_many(
                    store,
                    scope,
                    metrics=metrics,
                    range_name=range_name,
                    identity=identity,
                    max_points=max_points,
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "mark-fp":
        print(
            json.dumps(
                mark_false_positive(
                    store,
                    scope,
                    label=str(getattr(args, "label", None) or "host_fp"),
                    identity=identity,
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if action == "tg":
        from sysspectogram.fleet_tg import run_fleet_bot

        return int(run_fleet_bot(store_path=store.path, identity=identity))
    print(json.dumps({"ok": False, "error": f"unknown fleet action {action}", "default": str(default_fleet_path())}))
    return 2


def asdict_group(g: object) -> dict:
    from dataclasses import asdict

    return asdict(g)  # type: ignore[arg-type]


def asdict_profile(p: object) -> dict:
    from dataclasses import asdict

    return asdict(p)  # type: ignore[arg-type]


def _cmd_home_warmup(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.admin_ip import seed_never_ban
    from sysspectogram.fleet.warmup import warmup_checklist

    # Detect-only hint; writing never_ban requires explicit home seed-never-ban.
    seed = seed_never_ban(write=False)
    out = warmup_checklist()
    out["never_ban_detect"] = seed
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def _cmd_home_feed_tail(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.feed_tail import feed_tail

    print(
        json.dumps(
            feed_tail(limit=int(getattr(args, "limit", 40) or 40), host_id=getattr(args, "host_id", None)),
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


def _cmd_home_false_positive(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.feed_tail import record_false_positive

    print(
        json.dumps(
            record_false_positive(
                label=str(getattr(args, "label", None) or "host_fp"),
                source=str(getattr(args, "source", None) or "local"),
            ),
            indent=2,
        )
    )
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from sysspectogram.ml.eval_report import ensure_schema_version, read_artifact_schema, run_eval

    action = getattr(args, "eval_action", "run")
    model = Path(args.model)
    if action == "schema":
        print(json.dumps(read_artifact_schema(model), indent=2))
        return 0
    if action == "stamp-schema":
        print(json.dumps(ensure_schema_version(model), indent=2))
        return 0
    out = run_eval(
        dataset=Path(args.dataset),
        model=model,
        out=Path(args.out),
        methods=str(getattr(args, "methods", None) or "fuse,cnn,iforest,zscore"),
        runtime=str(getattr(args, "runtime", None) or "onnx"),
    )
    print(json.dumps(out, indent=2, ensure_ascii=False, default=str))
    return 0 if out.get("ok") else 2


def _cmd_metrics(args: argparse.Namespace) -> int:
    import json

    from sysspectogram.metrics_prom import GLOBAL_PROM, start_prom_server

    action = getattr(args, "metrics_action", "dump")
    if action == "dump":
        print(GLOBAL_PROM.render(), end="")
        return 0
    host = str(getattr(args, "host", None) or "127.0.0.1")
    port = int(getattr(args, "port", None) or 9108)
    start_prom_server(host, port)
    print(json.dumps({"ok": True, "url": f"http://{host}:{port}/metrics"}))
    try:
        while True:
            import time

            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


def _cmd_settings(args: argparse.Namespace) -> int:
    import json as _json

    if args.settings_action == "export":
        from sysspectogram.config import settings_overlay_path
        from sysspectogram.settings.scenarios import load_scenarios
        from sysspectogram.settings.schema import get_value, load_schema

        schema = load_schema(configs_dir() / "schema.yaml")
        cfg = load_config(configs_dir() / "default.yaml")
        overlay = {}
        ov_path = settings_overlay_path()
        if ov_path.is_file():
            try:
                overlay = _json.loads(ov_path.read_text(encoding="utf-8"))
            except ValueError:
                overlay = {}
        settings = []
        for entry in schema.get("settings") or []:
            row = dict(entry)
            cur = get_value(cfg, entry["key"])
            # Schema type string: present list CIDRs as a comma-separated field for the UI.
            if entry.get("type") == "string" and isinstance(cur, list):
                cur = ", ".join(str(x) for x in cur)
            elif entry.get("type") == "string" and cur is None:
                cur = ""
            row["current"] = cur
            settings.append(row)
        scenarios = [
            {"id": s.id, "title": s.title, "description": s.description, "overrides": s.overrides}
            for s in load_scenarios(configs_dir() / "scenarios")
        ]
        out = {
            "schema": schema.get("schema"),
            "groups": schema.get("groups") or {},
            "settings": settings,
            "scenarios": scenarios,
            "overlay": overlay,
            "overlay_path": str(ov_path),
        }
        print(_json.dumps(out, ensure_ascii=False))
        return 0

    import runpy

    script = ROOT / "scripts" / "check_settings_i18n.py"
    module = runpy.run_path(str(script), run_name="check_settings_i18n")
    return int(module["main"]())


def _cmd_timeseries(args: argparse.Namespace) -> int:
    import json as _json

    from sysspectogram.timeseries.store import TimeseriesStore

    path = Path(args.path) if args.path else state_root() / "state" / "timeseries.sqlite"
    action = getattr(args, "timeseries_action", "query")
    store = TimeseriesStore(path)
    try:
        if action == "metrics":
            print(_json.dumps(store.metrics()))
            return 0
        if action == "latest":
            names = [
                x.strip()
                for x in str(getattr(args, "metrics", "") or "").split(",")
                if x.strip()
            ]
            print(_json.dumps(store.latest(names or None)))
            return 0
        if action == "query-many":
            names = [
                x.strip()
                for x in str(getattr(args, "metrics", "") or "").split(",")
                if x.strip()
            ]
            if not names:
                print(_json.dumps({"ok": False, "error": "--metrics required"}))
                return 2
            range_name = str(getattr(args, "range_name", None) or "1h")
            packed = store.query_many(names, range_name)
            out = {
                m: [
                    {"ts": p.ts, "avg": p.avg, "min": p.min, "max": p.max, "n": p.n}
                    for p in pts
                ]
                for m, pts in packed.items()
            }
            print(_json.dumps(out))
            return 0
        # query (single metric)
        points = store.query(args.metric, args.range_name)
        rows = [{"ts": p.ts, "avg": p.avg, "min": p.min, "max": p.max, "n": p.n} for p in points]
        print(_json.dumps(rows))
        return 0
    finally:
        store.close()


def _cmd_labels(args: argparse.Namespace) -> int:
    from sysspectogram.process_labels import ProcessLabelStore
    from sysspectogram.role_fp import list_seed_roles, seed_role_labels

    store_path = (
        state_root() / "state" / "process_labels.json"
        if args.store is None
        else _resolve(args.store)
    )
    store = ProcessLabelStore(store_path)
    if args.labels_action == "list":
        for r in store.list_rules():
            console.print(f"{r.id} {r.label} {r.match} {r.pattern} src={r.source}")
        console.print(f"total={len(store.list_rules())}")
        return 0
    if args.labels_action == "seed":
        n = seed_role_labels(store, args.role)
        console.print(f"[green]seeded[/] role={args.role} rules={n} roles={list_seed_roles()}")
        return 0
    if args.labels_action == "del":
        ok = store.delete(args.id)
        console.print("deleted" if ok else "not found")
        return 0 if ok else 1
    console.print("unknown labels action")
    return 1


def _cmd_kirk(args: argparse.Namespace) -> int:
    from sysspectogram.kirk_trust import probe_kirk_trust

    if args.kirk_action == "trust":
        report = probe_kirk_trust(require_tpm=bool(args.require_tpm))
        console.print(f"[cyan]trust[/] {report.trust}")
        console.print(
            f"ima={report.ima_present} measurements={report.ima_measurements} "
            f"secure_boot={report.secure_boot} tpm={report.tpm_present}"
        )
        for d in report.details:
            console.print(f"  - {d}")
        if report.trust == "best-effort":
            console.print(
                "[dim]Without IMA + Secure Boot/TPM this is best-effort, not integrity proof. "
                "VMI deferred to v1.0 (docs/VMI.md).[/]"
            )
        return 0
    console.print("unknown kirk action")
    return 1


def _cmd_supply_chain(args: argparse.Namespace) -> int:
    from sysspectogram.supply_chain import (
        sign_file,
        verify_artifacts,
        verify_file,
        write_manifest,
    )

    if args.supply_action == "manifest":
        path = write_manifest(
            _resolve(args.root),
            output=_resolve(args.output) if args.output else None,
        )
        console.print(f"[green]manifest[/] {path}")
        return 0
    if args.supply_action == "sign":
        path = sign_file(
            _resolve(args.file),
            _resolve(args.secret_key),
            signature_path=_resolve(args.signature) if args.signature else None,
        )
        console.print(f"[green]signed[/] {path}")
        return 0
    if args.supply_action == "sbom":
        from sysspectogram.sbom import write_sbom

        root = _resolve(args.root)
        output = _resolve(args.output)
        files = [root / relative for relative in args.file]
        write_sbom(root, output, include_files=files)
        console.print(f"[green]sbom[/] {output}")
        return 0
    if args.supply_action == "verify":
        root = _resolve(args.root)
        if args.file:
            if not args.public_key:
                raise ValueError("--public-key is required with --file")
            verify_file(
                _resolve(args.file),
                _resolve(args.public_key),
                signature_path=_resolve(args.signature) if args.signature else None,
            )
            result = {
                "file_verified": True,
                "signed": True,
                "enforced": bool(args.enforce),
            }
            manifest = root / "artifacts.manifest.json"
            if manifest.exists():
                result.update(
                    verify_artifacts(
                        root,
                        enforce=bool(args.enforce),
                        public_key=_resolve(args.public_key),
                    )
                )
        else:
            result = verify_artifacts(
                root,
                enforce=bool(args.enforce),
                public_key=_resolve(args.public_key) if args.public_key else None,
            )
        console.print(f"[green]verified[/] {result}")
        return 0
    console.print("unknown supply-chain action")
    return 1


def _cmd_role_lab(args: argparse.Namespace) -> int:
    from sysspectogram.rolelab import list_roles, run_role_collect, train_role_pack

    if args.rolelab_action == "list":
        for r in list_roles():
            console.print(r)
        return 0
    if args.rolelab_action == "run":
        man = run_role_collect(
            args.role,
            out_dir=_resolve(args.out),
            duration_sec=float(args.duration),
            hybrid=not bool(args.synthetic_only),
        )
        console.print(
            f"[green]role-lab[/] role={man['role']} samples_n={man['samples_normal']} "
            f"samples_a={man['samples_anomaly']} → {args.out}"
        )
        return 0
    if args.rolelab_action == "train":
        try:
            import torch  # noqa: F401
        except ImportError:
            console.print("[red]train needs PyTorch[/]: pip install -e '.[ml]'")
            return 2
        info = train_role_pack(
            _resolve(args.role_dir),
            out_artifacts=_resolve(args.out),
            pack_out=_resolve(args.pack) if args.pack else None,
            epochs=int(args.epochs),
            minisign_secret_key=(
                _resolve(args.minisign_secret_key) if args.minisign_secret_key else None
            ),
        )
        console.print(f"[green]trained[/] {info}")
        return 0
    console.print("unknown role-lab action")
    return 1


def _cmd_lab_nmap(args: argparse.Namespace) -> int:
    from sysspectogram.lab_nmap import main as lab_main

    argv = ["--lab", args.target]
    if args.config:
        argv = ["--config", args.config, "--lab", args.target]
    return lab_main(argv)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sysspectogram",
        description="Hybrid ML host anomaly detection + defensive audit (Linux)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--config", default=None, help="path to YAML config")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="collect system metrics to CSV")
    c.add_argument("--out", required=True)
    c.add_argument("--duration", type=float, default=None)
    c.set_defaults(func=_cmd_collect)

    b = sub.add_parser("build-dataset", help="cut CSV logs into train/val/test windows")
    b.add_argument("--normal", nargs="+", required=True)
    b.add_argument("--anomaly", nargs="+", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--window", type=int, default=None)
    b.add_argument("--stride", type=int, default=None)
    b.add_argument("--png", action="store_true")
    b.add_argument(
        "--lab-filters",
        action="store_true",
        help="enable legacy lab CPU/mem/pkt filters (makes classes easier; off by default)",
    )
    b.add_argument(
        "--max-normal-cpu-mean",
        type=float,
        default=None,
        help="drop normal windows above this mean cpu (implies filter; -1 clears)",
    )
    b.add_argument(
        "--min-anomaly-cpu-mean",
        type=float,
        default=None,
        help="drop anomaly windows below this mean cpu (implies filter; -1 clears)",
    )
    b.add_argument(
        "--balance",
        action="store_true",
        help="undersample train only to equal class counts (after split; off by default)",
    )
    b.add_argument(
        "--no-balance",
        action="store_true",
        help="deprecated no-op (balance is already off by default)",
    )
    b.add_argument("--test-ratio", type=float, default=None, help="test hold-out fraction")
    b.set_defaults(func=_cmd_build_dataset)

    t = sub.add_parser("train", help="train CNN + IsolationForest ensemble")
    t.add_argument("--dataset", required=True)
    t.add_argument("--out", required=True)
    t.add_argument("--epochs", type=int, default=None)
    t.set_defaults(func=_cmd_train)

    eo = sub.add_parser("export-onnx", help="export cnn.pt → cnn.onnx (needs .[ml])")
    eo.add_argument("--model", required=True, help="artifacts directory with cnn.pt")
    eo.add_argument("--out", default=None, help="default: <model>/cnn.onnx")
    eo.set_defaults(func=_cmd_export_onnx)

    m = sub.add_parser("monitor", help="realtime anomaly monitoring")
    m.add_argument("--model", required=True, help="artifacts directory")
    m.add_argument("--interval", type=float, default=None)
    m.add_argument("--cooldown", type=float, default=None)
    m.add_argument("--jsonl-out", default=None)
    m.set_defaults(func=_cmd_monitor)

    a = sub.add_parser("analyze", help="offline CSV analysis")
    a.add_argument("--csv", required=True)
    a.add_argument("--model", required=True)
    a.add_argument("--out", default=None)
    a.set_defaults(func=_cmd_analyze)

    au = sub.add_parser("audit", help="defensive host snapshot")
    au.add_argument("what", choices=["processes", "ports", "report", "rootkit"])
    au.add_argument("--out", default=None)
    au.set_defaults(func=_cmd_audit)

    s = sub.add_parser("simulate", help="generate local anomalous load")
    s.add_argument("kind", choices=["cpu", "mem", "disk", "net", "gpu", "gpu-mem"])
    s.add_argument("--duration", type=float, default=60.0)
    s.add_argument("--workers", type=int, default=None)
    s.add_argument("--mb", type=int, default=512)
    s.add_argument("--block-mb", type=int, default=32)
    s.add_argument("--rate", type=int, default=80)
    s.add_argument("--gpu-size", type=int, default=2048)
    s.add_argument("--gpu-mb", type=int, default=1024)
    s.set_defaults(func=_cmd_simulate)

    wp = sub.add_parser("watch-perimeter", help="perimeter / egress / DNS watcher")
    wp.add_argument("--duration", type=float, default=None)
    wp.add_argument("--poll", type=float, default=None)
    wp.add_argument("--jsonl-out", default=None)
    wp.add_argument("--denylist", nargs="*", default=None)
    wp.add_argument("--no-recon", action="store_true")
    wp.set_defaults(func=_cmd_watch_perimeter)

    per_p = sub.add_parser("perimeter", help="offline perimeter tools")
    per_sub = per_p.add_subparsers(dest="perimeter_action", required=True)
    per_rep = per_sub.add_parser("replay", help="parse auth log; print events (no ban)")
    per_rep.add_argument("--file", required=True, help="auth.log or journal export (one line per entry)")
    per_rep.set_defaults(func=_cmd_perimeter_replay)

    rc = sub.add_parser("recon", help="OSINT + optional nmap on an IP")
    rc.add_argument("ip")
    rc.add_argument("--out", default=None)
    rc.add_argument("--no-nmap", action="store_true")
    rc.add_argument("--no-ct", action="store_true")
    rc.set_defaults(func=_cmd_recon)

    sc = sub.add_parser("supply-chain", help="manifest and minisign artifact trust")
    sc_sub = sc.add_subparsers(dest="supply_action", required=True)
    sc_manifest = sc_sub.add_parser("manifest", help="write a deterministic artifact manifest")
    sc_manifest.add_argument("root")
    sc_manifest.add_argument("--output", default=None)
    sc_manifest.set_defaults(func=_cmd_supply_chain)
    sc_sign = sc_sub.add_parser("sign", help="sign a file with minisign")
    sc_sign.add_argument("file")
    sc_sign.add_argument("--secret-key", required=True)
    sc_sign.add_argument("--signature", default=None)
    sc_sign.set_defaults(func=_cmd_supply_chain)
    sc_sbom = sc_sub.add_parser("sbom", help="write a deterministic SPDX 2.3 SBOM")
    sc_sbom.add_argument("--root", default=".")
    sc_sbom.add_argument("--output", required=True)
    sc_sbom.add_argument("--file", action="append", default=[])
    sc_sbom.set_defaults(func=_cmd_supply_chain)
    sc_verify = sc_sub.add_parser("verify", help="verify a manifest and optional file signature")
    sc_verify.add_argument("root")
    sc_verify.add_argument("--public-key", default=None)
    sc_verify.add_argument("--file", default=None)
    sc_verify.add_argument("--signature", default=None)
    sc_verify.add_argument("--enforce", action="store_true")
    sc_verify.set_defaults(func=_cmd_supply_chain)

    g = sub.add_parser("guard", help="perimeter + host ML + telegram control plane")
    g.add_argument("--model", default=None, help="artifacts directory (optional)")
    g.add_argument("--telegram", action="store_true")
    g.add_argument("--web", action="store_true", help="serve live dashboard (localhost + Mini App URL)")
    g.add_argument("--dry-run", action="store_true", help="do not apply nft/kill")
    g.add_argument("--duration", type=float, default=None)
    g.add_argument("--jsonl-out", default=None)
    g.set_defaults(func=_cmd_guard)

    tai = sub.add_parser("train-agent-if", help="train IsolationForest on agent JSONL windows")
    tai.add_argument("--jsonl", nargs="+", required=True, help="agent NDJSON logs")
    tai.add_argument("--out", required=True, help="output joblib path")
    tai.add_argument("--contamination", type=float, default=0.05)
    tai.set_defaults(func=_cmd_train_agent_if)

    pr = sub.add_parser("profiles", help="shareable baseline packs (tar.gz for GitHub Releases)")
    pr_sub = pr.add_subparsers(dest="profiles_action", required=True)
    pr_list = pr_sub.add_parser("list", help="catalog of role packs")
    pr_list.set_defaults(func=_cmd_profiles)
    pr_pack = pr_sub.add_parser("pack", help="build profile-*.tar.gz")
    pr_pack.add_argument("--name", required=True)
    pr_pack.add_argument("--role", required=True)
    pr_pack.add_argument("--host", required=True, help="host artifacts dir")
    pr_pack.add_argument("--out", required=True, help="output .tar.gz path")
    pr_pack.add_argument("--agent-if", default=None, help="optional agent_iforest.ssf.npz")
    pr_pack.add_argument("--description", default="")
    pr_pack.add_argument(
        "--minisign-secret-key",
        default=None,
        help="optional minisign secret key; writes <pack>.minisig",
    )
    pr_pack.set_defaults(func=_cmd_profiles)
    pr_pull = pr_sub.add_parser("pull", help="download pack URL")
    pr_pull.add_argument("--url", required=True)
    pr_pull.add_argument("--out", required=True)
    pr_pull.add_argument("--sha256", default=None)
    pr_pull.add_argument("--insecure", action="store_true", help="allow pull without sha256")
    pr_pull.set_defaults(func=_cmd_profiles)
    pr_inst = pr_sub.add_parser("install", help="extract pack into artifacts/profiles/...")
    pr_inst.add_argument("tar")
    pr_inst.add_argument("--dest", required=True)
    pr_inst.add_argument("--sha256", default=None)
    pr_inst.add_argument("--insecure", action="store_true", help="allow install without sha256")
    pr_inst.add_argument("--public-key", default=None, help="minisign public key file/value")
    pr_inst.add_argument(
        "--require-signature",
        action="store_true",
        help="require <pack>.minisig and verify it before extraction",
    )
    pr_inst.set_defaults(func=_cmd_profiles)
    pr_ft = pr_sub.add_parser("finetune-help", help="print local fine-tune recipe")
    pr_ft.add_argument("--host", default="artifacts/profiles/local/host")
    pr_ft.set_defaults(func=_cmd_profiles)

    data = sub.add_parser("data", help="VPS↔PC train bridge (bundle CSV / unpack)")
    data_sub = data.add_subparsers(dest="data_action", required=True)
    db = data_sub.add_parser("bundle", help="pack CSVs into data bundle tar.gz")
    db.add_argument("--csv", nargs="+", required=True)
    db.add_argument("--out", required=True)
    db.add_argument("--note", default="")
    db.add_argument("--host-id", default=None)
    db.set_defaults(func=_cmd_data)
    du = data_sub.add_parser("unpack", help="extract data bundle")
    du.add_argument("tar")
    du.add_argument("--dest", required=True)
    du.set_defaults(func=_cmd_data)
    dp = data_sub.add_parser("pull-cmd", help="print rsync one-liner")
    dp.add_argument("--bundle", required=True, help="remote path on VPS")
    dp.add_argument("--ssh", required=True, help="user@host")
    dp.set_defaults(func=_cmd_data)

    ap = sub.add_parser("artifacts", help="push model artifacts to VPS over SSH")
    ap_sub = ap.add_subparsers(dest="artifacts_action", required=True)
    app = ap_sub.add_parser("push", help="rsync model dir → remote (atomic .next swap)")
    app.add_argument("--model", required=True)
    app.add_argument("--ssh", required=True)
    app.add_argument("--remote", required=True, help="e.g. /opt/sysspectogram/artifacts/live")
    app.add_argument("--restart-systemd", default=None)
    app.set_defaults(func=_cmd_artifacts)
    apm = ap_sub.add_parser("migrate", help="convert legacy joblib scaler/iforest → json/ssf")
    apm.add_argument("--model", required=True, help="artifacts directory")
    apm.add_argument(
        "--delete-legacy",
        action="store_true",
        help="remove .joblib files after successful migrate",
    )
    apm.add_argument(
        "--i-trust-this-pickle",
        action="store_true",
        dest="i_trust_this_pickle",
        help="acknowledge that joblib/pickle can execute code (required for migrate)",
    )
    apm.set_defaults(func=_cmd_artifacts)

    st = sub.add_parser("setup", help="interactive .env / Telegram setup (legacy)")
    st.add_argument("--prefix", default=".", help="install prefix (default: repo root)")
    st.add_argument("--role", default=None, help="role pack hint: nginx|ssh|docker|...")
    st.set_defaults(func=_cmd_setup)

    cfg = sub.add_parser("configure", help="unified Day-0 TUI: probe + profile + agent + TG + labels")
    cfg.add_argument(
        "--prefix",
        default=None,
        help="install prefix (default: SYSSPECTOGRAM_HOME / state root)",
    )
    cfg.add_argument("--config", default=None, help="yaml config to write (default configs/default.yaml)")
    cfg.add_argument("--role", default=None)
    cfg.add_argument(
        "--accept-recommended",
        action="store_true",
        help="non-interactive: apply host_probe recommendations",
    )
    cfg.add_argument("--non-interactive", action="store_true")
    cfg.add_argument("--no-seed-fp", action="store_true", help="skip role FP label seed")
    cfg.set_defaults(func=_cmd_configure)

    lb = sub.add_parser("labels", help="process label rules (As normal / As anomaly store)")
    lb_sub = lb.add_subparsers(dest="labels_action", required=True)
    lb_list = lb_sub.add_parser("list")
    lb_list.add_argument(
        "--store",
        default=None,
        help="label store path (default: state_root()/state/process_labels.json)",
    )
    lb_list.set_defaults(func=_cmd_labels)
    lb_seed = lb_sub.add_parser("seed", help="seed role FP baselines")
    lb_seed.add_argument("--role", required=True)
    lb_seed.add_argument(
        "--store",
        default=None,
        help="label store path (default: state_root()/state/process_labels.json)",
    )
    lb_seed.set_defaults(func=_cmd_labels)
    lb_del = lb_sub.add_parser("del")
    lb_del.add_argument("id")
    lb_del.add_argument(
        "--store",
        default=None,
        help="label store path (default: state_root()/state/process_labels.json)",
    )
    lb_del.set_defaults(func=_cmd_labels)

    spec = sub.add_parser("spectro", help="render a metrics spectrogram for an incident or a time")
    spec.add_argument("--incident", default=None, help="incident id from reports/incidents.jsonl")
    spec.add_argument("--at", type=float, default=None, help="unix time of the event")
    spec.add_argument("--before", type=float, default=120.0, help="seconds shown before the event")
    spec.add_argument("--after", type=float, default=60.0, help="seconds shown after the event")
    spec.add_argument("--store", default=None, help="timeseries sqlite (default: state root)")
    spec.add_argument("--incidents", default="reports/incidents.jsonl")
    spec.add_argument("--out", required=True, help="output PNG path")
    spec.set_defaults(func=_cmd_spectro)

    inc = sub.add_parser("incidents", help="correlate alerts into incidents (incident.v1)")
    inc_sub = inc.add_subparsers(dest="incidents_action", required=True)
    inc_list = inc_sub.add_parser("list", help="correlate alert files and list incidents")
    inc_list.add_argument(
        "--source",
        action="append",
        default=None,
        help="alert JSONL to read (repeatable; default reports/alerts.jsonl, agent.jsonl, perimeter.jsonl)",
    )
    inc_list.add_argument("--window", type=float, default=None, help="grouping window in seconds (default 300)")
    inc_list.add_argument("--min-events", type=int, default=1)
    inc_list.add_argument(
        "--max-events",
        type=int,
        default=100_000,
        help="maximum input events retained in memory (1..1,000,000; oldest timestamps are dropped)",
    )
    inc_list.add_argument("--store", default="reports/incidents.jsonl")
    inc_list.add_argument("--no-save", action="store_true", help="do not write the store")
    inc_list.set_defaults(func=_cmd_incidents)
    inc_show = inc_sub.add_parser("show", help="print one incident as JSON")
    inc_show.add_argument("id")
    inc_show.add_argument("--store", default="reports/incidents.jsonl")
    inc_show.set_defaults(func=_cmd_incidents)
    inc_rep = inc_sub.add_parser("report", help="write HTML or Markdown report for one incident")
    inc_rep.add_argument("id")
    inc_rep.add_argument("--format", choices=["html", "md"], default="html")
    inc_rep.add_argument("--out", default=None)
    inc_rep.add_argument("--store", default="reports/incidents.jsonl")
    inc_rep.set_defaults(func=_cmd_incidents)
    inc_verify = inc_sub.add_parser("verify-evidence", help="verify an incident evidence bundle SHA-256")
    inc_verify.add_argument("id")
    inc_verify.add_argument("--store", default="reports/incidents.jsonl")
    inc_verify.set_defaults(func=_cmd_incidents)
    inc_prune = inc_sub.add_parser("prune-evidence", help="explicitly apply forensic evidence retention")
    inc_prune.add_argument("--config", default=None, help="config file for forensic retention limits")
    inc_prune.set_defaults(func=_cmd_incidents)

    lab = sub.add_parser("lab", help="localhost-only lab runs with an expected alert (Control Center)")
    lab_sub = lab.add_subparsers(dest="lab_action", required=True)
    lab_list = lab_sub.add_parser("list", help="list registered runs")
    lab_list.add_argument("--json", action="store_true")
    lab_list.set_defaults(func=_cmd_lab)
    lab_run = lab_sub.add_parser("run", help="run one registered lab run")
    lab_run.add_argument("id")
    lab_run.set_defaults(func=_cmd_lab)

    scn = sub.add_parser("scenario", help="protection scenario presets (configs/scenarios)")
    scn_sub = scn.add_subparsers(dest="scenario_action", required=True)
    scn_list = scn_sub.add_parser("list", help="list presets")
    scn_list.add_argument("--json", action="store_true")
    scn_list.set_defaults(func=_cmd_scenario)
    scn_show = scn_sub.add_parser("show", help="show a preset with explanations")
    scn_show.add_argument("id")
    scn_show.add_argument("--lang", choices=["en", "ru"], default="en")
    scn_show.set_defaults(func=_cmd_scenario)

    stg = sub.add_parser("settings", help="settings schema checks")
    stg_sub = stg.add_subparsers(dest="settings_action", required=True)
    stg_check = stg_sub.add_parser("check", help="validate schema, i18n and defaults")
    stg_check.set_defaults(func=_cmd_settings)
    stg_export = stg_sub.add_parser("export", help="JSON: schema, current values, scenarios (for the UI)")
    stg_export.set_defaults(func=_cmd_settings)

    ts = sub.add_parser("timeseries", help="dashboard history store (SQLite rollups)")
    ts_sub = ts.add_subparsers(dest="timeseries_action", required=True)
    ts_q = ts_sub.add_parser("query", help="print points for a metric and range")
    ts_q.add_argument("metric")
    ts_q.add_argument("--range", dest="range_name", default="1h", choices=["1h", "6h", "12h", "24h", "7d", "30d"])
    ts_q.add_argument("--path", default=None)
    ts_q.set_defaults(func=_cmd_timeseries)
    ts_m = ts_sub.add_parser("metrics", help="list metric names (JSON)")
    ts_m.add_argument("--path", default=None)
    ts_m.set_defaults(func=_cmd_timeseries)
    ts_l = ts_sub.add_parser("latest", help="latest raw sample(s) (JSON)")
    ts_l.add_argument(
        "--metrics",
        default="",
        help="comma-separated metric ids (default: all in store)",
    )
    ts_l.add_argument("--path", default=None)
    ts_l.set_defaults(func=_cmd_timeseries)
    ts_qm = ts_sub.add_parser("query-many", help="batch query metrics (JSON object)")
    ts_qm.add_argument("--metrics", required=True, help="comma-separated metric ids")
    ts_qm.add_argument(
        "--range",
        dest="range_name",
        default="1h",
        choices=["1h", "6h", "12h", "24h", "7d", "30d"],
    )
    ts_qm.add_argument("--path", default=None)
    ts_qm.set_defaults(func=_cmd_timeseries)

    kk = sub.add_parser("kirk", help="kernel integrity trust probe (IMA/SB/TPM)")
    kk_sub = kk.add_subparsers(dest="kirk_action", required=True)
    kk_t = kk_sub.add_parser("trust", help="probe best-effort vs measured")
    kk_t.add_argument("--require-tpm", action="store_true")
    kk_t.set_defaults(func=_cmd_kirk)

    rl = sub.add_parser("role-lab", help="simulate VPS roles on PC and train baseline packs (no VMs)")
    rl_sub = rl.add_subparsers(dest="rolelab_action", required=True)
    rl_list = rl_sub.add_parser("list", help="list recipes")
    rl_list.set_defaults(func=_cmd_role_lab)
    rl_run = rl_sub.add_parser("run", help="collect CSV under role workload")
    rl_run.add_argument("--role", required=True, help="ssh|nginx|python|docker")
    rl_run.add_argument("--out", required=True, help="output dir (normal.csv + anomaly.csv)")
    rl_run.add_argument("--duration", type=float, default=600.0, help="seconds of normal collect")
    rl_run.add_argument(
        "--synthetic-only",
        action="store_true",
        help="never touch nginx/docker; pure synthetic load",
    )
    rl_run.set_defaults(func=_cmd_role_lab)
    rl_tr = rl_sub.add_parser("train", help="build-dataset + train (+pack) from role-lab dir")
    rl_tr.add_argument("--role-dir", required=True, help="dir from role-lab run")
    rl_tr.add_argument("--out", required=True, help="artifacts output dir")
    rl_tr.add_argument("--pack", default=None, help="optional profile-*.tar.gz path")
    rl_tr.add_argument("--epochs", type=int, default=12)
    rl_tr.add_argument(
        "--minisign-secret-key",
        default=None,
        help="sign the optional agent IF and profile pack",
    )
    rl_tr.set_defaults(func=_cmd_role_lab)

    fb = sub.add_parser("feedback", help="operator feedback samples / retrain on builder PC")
    fb_sub = fb.add_subparsers(dest="feedback_action", required=True)
    fb_st = fb_sub.add_parser("status", help="show counts + threshold bias")
    fb_st.add_argument("--feedback-dir", default="artifacts/feedback")
    fb_st.set_defaults(func=_cmd_feedback)
    fb_tr = fb_sub.add_parser("retrain", help="train CNN/IF from feedback npy (builder PC)")
    fb_tr.add_argument("--feedback-dir", default="artifacts/feedback")
    fb_tr.add_argument("--out", required=True, help="artifacts output dir")
    fb_tr.add_argument("--epochs", type=int, default=8)
    fb_tr.add_argument(
        "--min-per-class",
        type=int,
        default=8,
        help="minimum feedback .npy per class (default 8; was 2)",
    )
    fb_tr.add_argument(
        "--base-dataset",
        default=None,
        help="optional schema-v2 raw dataset dir to merge before feedback windows",
    )
    fb_tr.set_defaults(func=_cmd_feedback)
    fb_if = fb_sub.add_parser(
        "retrain-if",
        help="VPS-safe: refit IsolationForest only (CNN unchanged)",
    )
    fb_if.add_argument("--feedback-dir", default="artifacts/feedback")
    fb_if.add_argument("--model", required=True, help="artifacts dir with iforest.joblib")
    fb_if.add_argument(
        "--minisign-secret-key",
        default=None,
        help="required to re-sign an enforced model after refit",
    )
    fb_if.set_defaults(func=_cmd_feedback)

    w = sub.add_parser("web", help="live local / Telegram Mini App dashboard")
    w.add_argument(
        "web_op",
        nargs="?",
        default=None,
        choices=["login"],
        help="login: print the current WEB LOGIN CODE from state/web.login",
    )
    w.add_argument("--model", default=None, help="optional artifacts for scoring")
    w.add_argument("--host", default=None)
    w.add_argument("--port", type=int, default=None)
    w.add_argument("--duration", type=float, default=None)
    w.set_defaults(func=_cmd_web)

    ctl = sub.add_parser("control", help="SOAR via local guard control socket")
    ctl_sub = ctl.add_subparsers(dest="control_op", required=True)
    ctl_st = ctl_sub.add_parser("status", help="control plane status")
    ctl_st.add_argument("--socket", default=None)
    ctl_st.set_defaults(func=_cmd_control)
    ctl_act = ctl_sub.add_parser("action", help="run named action (ban/kill/...)")
    ctl_act.add_argument("name")
    ctl_act.add_argument("--payload", default="{}")
    ctl_act.add_argument("--socket", default=None)
    ctl_act.set_defaults(func=_cmd_control)
    for op in ("ban", "unban", "kill", "allow", "mute", "mute_rule", "quiet", "lockdown", "recon"):
        p_op = ctl_sub.add_parser(op)
        p_op.add_argument("--ip", default=None)
        p_op.add_argument("--pid", type=int, default=None)
        p_op.add_argument("--ttl", default=None)
        p_op.add_argument("--comm", default=None)
        p_op.add_argument("--socket", default=None)
        p_op.set_defaults(func=_cmd_control)

    hm = sub.add_parser("home", help="simple-home helpers (onboarding, model import, .env)")
    hm_sub = hm.add_subparsers(dest="home_action", required=True)
    hm_model = hm_sub.add_parser("import-model", help="copy weights into artifacts/live")
    hm_model.add_argument("source", help="folder with cnn.onnx (or cnn.pt) from the builder PC")
    hm_model.set_defaults(func=_cmd_home_model)
    hm_env = hm_sub.add_parser("env", help="write Telegram keys into .env")
    hm_env.add_argument("--bot-token", default=None)
    hm_env.add_argument("--chat-id", default=None)
    hm_env.add_argument(
        "--from-stdin",
        action="store_true",
        help="read JSON {bot_token,chat_id} from stdin (avoids secrets in argv)",
    )
    hm_env.set_defaults(func=_cmd_home_env)
    hm_ob = hm_sub.add_parser("onboarding", help="onboarding marker")
    hm_ob_sub = hm_ob.add_subparsers(dest="onboarding_action", required=True)
    hm_ob_st = hm_ob_sub.add_parser("status")
    hm_ob_st.set_defaults(func=_cmd_home_onboarding)
    hm_ob_done = hm_ob_sub.add_parser("done")
    hm_ob_done.set_defaults(func=_cmd_home_onboarding)
    hm_set = hm_sub.add_parser("settings", help="write state/user-settings.json (home overlay)")
    hm_set.add_argument("--changes", required=True, help="JSON object of dotted keys")
    hm_set.add_argument(
        "--no-rollback",
        action="store_true",
        help="do not schedule auto-rollback when switching to soft/full/isolate",
    )
    hm_set.add_argument(
        "--force",
        action="store_true",
        help="backup corrupt user-settings.json to .bak and start fresh",
    )
    hm_set.set_defaults(func=_cmd_home_settings)
    hm_warm = hm_sub.add_parser("warmup", help="shield readiness checklist (never_ban, labels, …)")
    hm_warm.set_defaults(func=_cmd_home_warmup)
    hm_snb = hm_sub.add_parser(
        "seed-never-ban",
        help="merge public IP into never_ban (THIS host egress unless --ip)",
    )
    hm_snb.add_argument("--dry-run", action="store_true", help="detect only, do not write")
    hm_snb.add_argument(
        "--ip",
        default=None,
        help="explicit IP/CIDR (admin egress). Prefer this when seeding on a VPS",
    )
    hm_snb.add_argument(
        "--force",
        action="store_true",
        help="overwrite corrupt user-settings.json (.bak) or allow well-known anycast DNS IPs",
    )
    hm_snb.set_defaults(func=_cmd_home_seed_never_ban)
    hm_un = hm_sub.add_parser(
        "uninstall",
        help="stop protect, drop inet sysspectogram nft table; optional --purge-data",
    )
    hm_un.add_argument(
        "--purge-data",
        action="store_true",
        help="delete SYSSPECTOGRAM_HOME after stop (irreversible)",
    )
    hm_un.set_defaults(func=_cmd_home_uninstall)
    hm_feed = hm_sub.add_parser("feed-tail", help="tail alerts/incidents JSONL (fleet aggregation)")
    hm_feed.add_argument("--limit", type=int, default=40)
    hm_feed.add_argument("--host-id", default=None)
    hm_feed.set_defaults(func=_cmd_home_feed_tail)
    hm_fp = hm_sub.add_parser("false-positive", help="record host ML false positive feedback")
    hm_fp.add_argument("--label", default="host_fp")
    hm_fp.add_argument("--source", default="local")
    hm_fp.set_defaults(func=_cmd_home_false_positive)
    hm_health = hm_sub.add_parser("health", help="quick health: helper, guard, metrics, telegram")
    hm_health.add_argument("--ping", action="store_true", help="send a Telegram test message")
    hm_health.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero when ok=false (default already does; kept for scripts)",
    )
    hm_health.set_defaults(func=_cmd_home_health)
    hm_confirm = hm_sub.add_parser(
        "confirm-mode",
        help="confirm pending soft/full/isolate (cancel auto-rollback)",
    )
    hm_confirm.set_defaults(func=_cmd_home_confirm_mode)
    hm_digest = hm_sub.add_parser("digest", help="plain-language summary of recent activity")
    hm_digest.add_argument("--hours", type=float, default=24.0)
    hm_digest.add_argument("--lang", choices=["en", "ru"], default="en")
    hm_digest.set_defaults(func=_cmd_home_digest)
    hm_mute = hm_sub.add_parser("mute-rule", help="mute an alert rule_id for N hours")
    hm_mute.add_argument("--rule-id", required=True)
    hm_mute.add_argument("--hours", type=float, default=24.0)
    hm_mute.set_defaults(func=_cmd_home_mute_rule)
    hm_check = hm_sub.add_parser("checklist", help="VPS readiness checklist")
    hm_check.set_defaults(func=_cmd_home_checklist)
    hm_upd = hm_sub.add_parser("update", help="download signed wheel+agent from GitHub Releases")
    hm_upd.add_argument(
        "--tag",
        default=DEFAULT_RELEASE_TAG,
        help=f"release tag (default {DEFAULT_RELEASE_TAG})",
    )
    hm_upd.set_defaults(func=_cmd_home_update)
    hm_role = hm_sub.add_parser("seed-role", help="seed process-label FP pack for a host role")
    hm_role.add_argument("--role", required=True, help="ssh|nginx|docker|panel|python|wireguard")
    hm_role.set_defaults(func=_cmd_home_seed_role)
    hm_pair = hm_sub.add_parser(
        "pair-remote",
        help="start remote CC pairing (prints 5‑min code; never send via Telegram)",
    )
    hm_pair.add_argument("--label", default="device", help="label for the pending pair")
    hm_pair.add_argument(
        "--unlock-code",
        default="",
        help="allow non-TTY pair when matching state/unlock.code (fleet/automation)",
    )
    hm_pair.set_defaults(func=_cmd_home_pair_remote)
    hm_pair_c = hm_sub.add_parser(
        "pair-complete",
        help="finish pairing with the code; prints device_token once",
    )
    hm_pair_c.add_argument("code", help="pair code from pair-remote")
    hm_pair_c.add_argument("--label", default=None)
    hm_pair_c.set_defaults(func=_cmd_home_pair_complete)
    hm_rlist = hm_sub.add_parser("remote-list", help="list paired remote devices")
    hm_rlist.set_defaults(func=_cmd_home_remote_list)
    hm_rrev = hm_sub.add_parser("remote-revoke", help="revoke a paired device token")
    hm_rrev.add_argument("--device-id", default=None)
    hm_rrev.add_argument("--all", action="store_true")
    hm_rrev.set_defaults(func=_cmd_home_remote_revoke)

    fleet_p = sub.add_parser("fleet", help="admin-PC multi-VPS registry (fleet.json)")
    fleet_sub = fleet_p.add_subparsers(dest="fleet_action", required=True)
    fl_list = fleet_sub.add_parser("list", help="list hosts (tokens redacted)")
    fl_list.add_argument("--path", default=None, help="override fleet.json path")
    fl_list.set_defaults(func=_cmd_fleet)
    fl_path = fleet_sub.add_parser("path", help="print default fleet.json path")
    fl_path.set_defaults(func=_cmd_fleet)
    fl_add = fleet_sub.add_parser("add", help="upsert a host in fleet.json")
    fl_add.add_argument("--id", required=True)
    fl_add.add_argument("--label", default=None)
    fl_add.add_argument("--ssh", default="")
    fl_add.add_argument("--home", default="")
    fl_add.add_argument("--device-id", default="")
    fl_add.add_argument("--device-token", default="", help="prefer --device-token-stdin")
    fl_add.add_argument(
        "--device-token-stdin",
        action="store_true",
        help="read device_token from stdin (avoids argv/ps leak)",
    )
    fl_add.add_argument("--role", default="worker")
    fl_add.add_argument("--tags", default="", help="comma-separated tags")
    fl_add.add_argument("--profile-id", default=None)
    fl_add.add_argument("--host-key-line", default="")
    fl_add.add_argument("--path", default=None)
    fl_add.set_defaults(func=_cmd_fleet)
    fl_pin = fleet_sub.add_parser("pin-host", help="set host_key_line (required for mutating SSH)")
    fl_pin.add_argument("--id", required=True)
    fl_pin.add_argument("--host-key-line", required=True, help="OpenSSH known_hosts line or 'type key'")
    fl_pin.add_argument("--path", default=None)
    fl_pin.set_defaults(func=_cmd_fleet)
    fl_ps0 = fleet_sub.add_parser("pair-start", help="SSH: home pair-remote on VPS → pair_code")
    fl_ps0.add_argument("--ssh", required=True)
    fl_ps0.add_argument("--home", default="")
    fl_ps0.add_argument("--label", default="device")
    fl_ps0.add_argument("--host-key-line", default="")
    fl_ps0.add_argument("--path", default=None)
    fl_ps0.add_argument("--identity", "-i", default=None)
    fl_ps0.set_defaults(func=_cmd_fleet)
    fl_pf = fleet_sub.add_parser("pair-finish", help="SSH: pair-complete + fleet add (token once)")
    fl_pf.add_argument("--ssh", required=True)
    fl_pf.add_argument("--home", default="")
    fl_pf.add_argument("--code", required=True)
    fl_pf.add_argument("--id", required=True, help="fleet host id")
    fl_pf.add_argument("--label", default="")
    fl_pf.add_argument("--role", default="worker")
    fl_pf.add_argument("--host-key-line", default="")
    fl_pf.add_argument("--path", default=None)
    fl_pf.add_argument("--identity", "-i", default=None)
    fl_pf.set_defaults(func=_cmd_fleet)
    fl_ks = fleet_sub.add_parser("keyscan", help="ssh-keyscan suggestion for pin-host")
    fl_ks.add_argument("--ssh", required=True, help="user@host or host")
    fl_ks.set_defaults(func=_cmd_fleet)
    fl_prim = fleet_sub.add_parser("primary", help="mark host as fleet primary")
    fl_prim.add_argument("--id", required=True)
    fl_prim.add_argument("--path", default=None)
    fl_prim.set_defaults(func=_cmd_fleet)
    fl_rm = fleet_sub.add_parser("remove", help="remove host from fleet.json")
    fl_rm.add_argument("--id", required=True)
    fl_rm.add_argument("--path", default=None)
    fl_rm.set_defaults(func=_cmd_fleet)
    fl_ps = fleet_sub.add_parser("profile-set", help="upsert a settings profile (no isolate mode)")
    fl_ps.add_argument("--id", required=True)
    fl_ps.add_argument("--label", default=None)
    fl_ps.add_argument("--settings", required=True, help="JSON object of dotted overlay keys")
    fl_ps.add_argument("--ml-artifact", default=None)
    fl_ps.add_argument("--path", default=None)
    fl_ps.set_defaults(func=_cmd_fleet)
    fl_pa = fleet_sub.add_parser("profile-apply", help="push profile settings over SSH (home settings)")
    fl_pa.add_argument("--id", required=True, help="profile id")
    fl_pa.add_argument("--scope", default="all")
    fl_pa.add_argument("--path", default=None)
    fl_pa.add_argument("--identity", "-i", default=None)
    fl_pa.add_argument("--yes", action="store_true", help="confirm mass apply (required non-TTY)")
    fl_pa.set_defaults(func=_cmd_fleet)
    fl_gs = fleet_sub.add_parser("group-set", help="upsert a host group")
    fl_gs.add_argument("--id", required=True)
    fl_gs.add_argument("--label", default=None)
    fl_gs.add_argument("--hosts", default="", help="comma-separated host ids")
    fl_gs.add_argument("--profile-id", default=None)
    fl_gs.add_argument("--primary-host-id", default=None)
    fl_gs.add_argument("--path", default=None)
    fl_gs.set_defaults(func=_cmd_fleet)
    fl_ea = fleet_sub.add_parser("edge-add", help="add graph edge (depends_on|serves|replica|bastion)")
    fl_ea.add_argument("--from", dest="frm", required=True)
    fl_ea.add_argument("--to", required=True)
    fl_ea.add_argument("--kind", default="depends_on")
    fl_ea.add_argument("--note", default="")
    fl_ea.add_argument("--path", default=None)
    fl_ea.set_defaults(func=_cmd_fleet)
    fl_er = fleet_sub.add_parser("edge-rm", help="remove graph edge")
    fl_er.add_argument("--from", dest="frm", required=True)
    fl_er.add_argument("--to", required=True)
    fl_er.add_argument("--kind", default=None)
    fl_er.add_argument("--path", default=None)
    fl_er.set_defaults(func=_cmd_fleet)
    fl_graph = fleet_sub.add_parser("graph", help="show hosts/groups/profiles/edges + dependents")
    fl_graph.add_argument("--path", default=None)
    fl_graph.set_defaults(func=_cmd_fleet)
    fl_warm = fleet_sub.add_parser("warmup", help="warmup checklist (local or remote fan-out)")
    fl_warm.add_argument("--scope", default="local", help="local|self|all|host id|group:…")
    fl_warm.add_argument("--path", default=None)
    fl_warm.add_argument("--identity", "-i", default=None)
    fl_warm.set_defaults(func=_cmd_fleet)
    for fname, fhelp in (
        ("status", "SSH status fan-out"),
        ("unlock-locked", "mass-unlock LOCKED hosts via SSH (codes never leave admin PC)"),
        ("attack", "Attack L2 quarantine / L3 lockdown on scope"),
        ("release", "Release quarantine/lockdown/kirk on scope"),
        ("incidents", "merged incidents/alerts feed from hosts"),
        ("mark-fp", "mark host ML false positive on scope"),
        ("ban", "ban an IP on every host in scope"),
        ("tg", "run fleet Telegram bot (hub)"),
        ("timeseries-metrics", "list remote timeseries metrics (single host scope)"),
        ("timeseries-latest", "latest remote samples (single host scope)"),
        ("timeseries-query", "batch remote timeseries query (single host scope)"),
    ):
        fp = fleet_sub.add_parser(fname, help=fhelp)
        fp.add_argument("--scope", default="all", help="host id | all | group:id")
        fp.add_argument("--path", default=None)
        fp.add_argument("--identity", "-i", default=None, help="SSH identity file")
        if fname == "attack":
            fp.add_argument("--level", default="L2", choices=["L2", "L3", "l2", "l3"])
            fp.add_argument("--deps", action="store_true", help="also touch graph dependents (not bastion/dns)")
        if fname == "ban":
            fp.add_argument("--ip", required=True)
            fp.add_argument("--ttl", type=float, default=3600.0)
        if fname == "incidents":
            fp.add_argument("--limit", type=int, default=40)
        if fname == "mark-fp":
            fp.add_argument("--label", default="host_fp")
        if fname in ("timeseries-latest", "timeseries-query"):
            fp.add_argument("--metrics", default="", help="comma-separated metric ids")
        if fname == "timeseries-query":
            fp.add_argument(
                "--range",
                dest="range_name",
                default="1h",
                choices=["1h", "6h", "12h", "24h", "7d", "30d"],
            )
            fp.add_argument(
                "--max-points",
                dest="max_points",
                type=int,
                default=240,
                help="downsample series to at most N points (default 240)",
            )
        if fname in ("unlock-locked", "attack", "release", "ban"):
            fp.add_argument("--yes", action="store_true", help="confirm destructive op (required non-TTY)")
        fp.set_defaults(func=_cmd_fleet)

    ev = sub.add_parser("eval", help="offline ML eval report / schema_version")
    ev_sub = ev.add_subparsers(dest="eval_action", required=True)
    ev_run = ev_sub.add_parser("run", help="run scripts/eval_offline.py and summarize")
    ev_run.add_argument("--dataset", required=True)
    ev_run.add_argument("--model", required=True)
    ev_run.add_argument("--out", default="reports/eval")
    ev_run.add_argument("--methods", default="fuse,cnn,iforest,zscore")
    ev_run.add_argument("--runtime", default="onnx")
    ev_run.set_defaults(func=_cmd_eval)
    ev_sch = ev_sub.add_parser("schema", help="read artifact schema_version")
    ev_sch.add_argument("--model", required=True)
    ev_sch.set_defaults(func=_cmd_eval)
    ev_st = ev_sub.add_parser("stamp-schema", help="write schema_version into meta.json")
    ev_st.add_argument("--model", required=True)
    ev_st.set_defaults(func=_cmd_eval)

    met = sub.add_parser("metrics", help="Prometheus text metrics")
    met_sub = met.add_subparsers(dest="metrics_action", required=True)
    met_dump = met_sub.add_parser("dump", help="print current process gauges (usually empty outside guard)")
    met_dump.set_defaults(func=_cmd_metrics)
    met_srv = met_sub.add_parser("serve", help="serve /metrics on localhost")
    met_srv.add_argument("--host", default="127.0.0.1")
    met_srv.add_argument("--port", type=int, default=9108)
    met_srv.set_defaults(func=_cmd_metrics)

    edge_p = sub.add_parser("edge", help="CDN/WAF edge (Cloudflare Under Attack) — not a scrubber")
    edge_sub = edge_p.add_subparsers(dest="edge_action", required=True)
    edge_st = edge_sub.add_parser("status", help="show CF link + security_level")
    edge_st.add_argument("--lang", choices=["en", "ru"], default="en")
    edge_st.set_defaults(func=_cmd_edge)
    edge_ua = edge_sub.add_parser("under-attack", help="set security_level=under_attack")
    edge_ua.add_argument("--yes", action="store_true")
    edge_ua.set_defaults(func=_cmd_edge)
    edge_cl = edge_sub.add_parser("clear", help="restore security_level (default high)")
    edge_cl.add_argument("--level", default="high")
    edge_cl.add_argument("--yes", action="store_true")
    edge_cl.set_defaults(func=_cmd_edge)
    edge_pb = edge_sub.add_parser("playbook", help="print playbook M (volumetric)")
    edge_pb.add_argument("--lang", choices=["en", "ru"], default="en")
    edge_pb.add_argument("--json", action="store_true")
    edge_pb.set_defaults(func=_cmd_edge)

    protect_p = sub.add_parser("protect", help="user systemd protect service (survives CC exit)")
    protect_sub = protect_p.add_subparsers(dest="protect_action", required=True)
    for name, help_ in (
        ("status", "show unit status"),
        ("enable", "install unit + enable --now"),
        ("disable", "disable --now"),
        ("start", "start unit"),
        ("stop", "stop unit"),
        ("restart", "restart unit"),
    ):
        protect_one = protect_sub.add_parser(name, help=help_)
        protect_one.set_defaults(func=_cmd_protect)

    menu_p = sub.add_parser("menu", help="friend interactive menu for VPS/SSH (zapret-like)")
    menu_p.set_defaults(func=_cmd_menu)

    bans_p = sub.add_parser("bans", help="list/test/unban nft bans (via helper or root)")
    bans_sub = bans_p.add_subparsers(dest="bans_action", required=True)
    bans_list = bans_sub.add_parser("list", help="list active ban set members")
    bans_list.set_defaults(func=_cmd_bans)
    bans_un = bans_sub.add_parser("unban", help="remove IP from ban set")
    bans_un.add_argument("--ip", required=True)
    bans_un.set_defaults(func=_cmd_bans)
    bans_tb = bans_sub.add_parser("test-ban", help="ban an IP briefly (self-test / lab)")
    bans_tb.add_argument("--ip", required=True)
    bans_tb.add_argument("--ttl", type=int, default=60)
    bans_tb.add_argument("--force", action="store_true", help="bypass active-session protect")
    bans_tb.set_defaults(func=_cmd_bans)

    doc_p = sub.add_parser("doctor", help="redacted health dump for bug reports")
    doc_p.add_argument("--json", action="store_true")
    doc_p.add_argument("--no-redact", action="store_true")
    doc_p.set_defaults(func=_cmd_doctor)

    ln = sub.add_parser("lab-nmap", help="nmap allowlisted lab targets only")
    ln.add_argument("target")
    ln.set_defaults(func=_cmd_lab_nmap)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
