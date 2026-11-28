from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
_PKG_DIR = Path(__file__).resolve().parent
_BUNDLED_CONFIGS = _PKG_DIR / "resources" / "configs"
STATE_ENV = "SYSSPECTOGRAM_HOME"
_DOTENV_LOADED = False


def configs_dir() -> Path:
    """Directory with default.yaml / schema / scenarios (wheel or source tree)."""
    if (_BUNDLED_CONFIGS / "default.yaml").is_file():
        return _BUNDLED_CONFIGS
    return ROOT / "configs"


def default_config_path() -> Path:
    """Bundled read-only defaults (wheel resources or source tree configs/)."""
    return configs_dir() / "default.yaml"


def writable_config_path() -> Path:
    """Operator-writable config under SYSSPECTOGRAM_HOME (or source tree)."""
    return state_root() / "configs" / "default.yaml"


def resolve_config_path(path: str | Path | None = None) -> Path:
    """Prefer an explicit path, then HOME overlay, then bundled defaults."""
    if path is not None:
        return Path(path)
    home_cfg = writable_config_path()
    if home_cfg.is_file():
        return home_cfg
    return default_config_path()


DEFAULT_CONFIG = default_config_path()


def _dev_checkout_root() -> Path | None:
    """Source tree (editable install or ``python -m`` from checkout)."""
    pkg = _PKG_DIR
    for candidate in (pkg.parent, *pkg.parents):
        if (candidate / "configs" / "default.yaml").is_file() and (
            candidate / "sysspectogram" / "__init__.py"
        ).is_file():
            return candidate
    return None


def _user_data_root() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "sysspectogram"
    return Path.home() / ".local" / "share" / "sysspectogram"


def _installed_in_site_packages() -> bool:
    p = str(_PKG_DIR)
    return "site-packages" in p or "dist-packages" in p


def _running_from_home_venv() -> bool:
    import sys

    prefix = Path(sys.prefix).resolve()
    home_root = _user_data_root().resolve()
    try:
        prefix.relative_to(home_root)
        return True
    except ValueError:
        return False


def state_root() -> Path:
    """Directory that holds runtime state (state/, reports/, artifacts/).

    Resolution: ``SYSSPECTOGRAM_HOME``, else source checkout, else friend/wheel
    home (``~/.local/share/sysspectogram`` or ``/var/lib/sysspectogram`` as root).
    """
    env = os.environ.get(STATE_ENV)
    if env:
        return Path(env)
    checkout = _dev_checkout_root()
    if checkout is not None:
        return checkout
    if _installed_in_site_packages() or _running_from_home_venv():
        if os.geteuid() == 0:
            system = Path("/var/lib/sysspectogram")
            if system.joinpath("configs/default.yaml").is_file() or Path(
                "/opt/sysspectogram/venv/bin/python"
            ).is_file():
                return system
        return _user_data_root()
    user = _user_data_root()
    if user.joinpath(".venv/bin/python").is_file() or user.joinpath(
        "configs/default.yaml"
    ).is_file():
        return user
    return checkout if checkout is not None else ROOT


def ensure_writable_state_root() -> Path:
    """Return ``state_root()`` after checking it is a usable directory.

    Raises ``RuntimeError`` with a clear message when ``SYSSPECTOGRAM_HOME``
    points at a file or an unreadable/unwritable location.
    """
    root = state_root()
    if root.exists() and not root.is_dir():
        raise RuntimeError(f"{STATE_ENV} must be a directory, not a file: {root}")
    try:
        root.mkdir(parents=True, exist_ok=True)
        state_dir = root / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
        probe = state_dir / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except OSError as exc:
        raise RuntimeError(f"state directory not writable ({root}): {exc}") from exc
    return root


def resolve_runtime_path(path: str | Path) -> Path:
    """Resolve relative runtime paths under ``state_root()`` when under state/reports/artifacts."""
    p = Path(path)
    if p.is_absolute():
        return p
    rel = str(path).replace("\\", "/")
    if rel.startswith(("state/", "reports/", "artifacts/")):
        return (state_root() / p).resolve()
    return (ROOT / p).resolve()


def dotenv_path() -> Path:
    """Telegram / Cloudflare secrets — always under state_root, never site-packages."""
    return state_root() / ".env"


def load_dotenv(path: Path | None = None) -> None:
    """Load KEY=VALUE from .env into os.environ (does not override existing)."""
    global _DOTENV_LOADED
    if _DOTENV_LOADED:
        return
    candidates: list[Path]
    if path is not None:
        candidates = [Path(path)]
    else:
        # Prefer install home; fall back to legacy source-tree .env for dev checkouts.
        candidates = [dotenv_path()]
        legacy = ROOT / ".env"
        if legacy.resolve() != candidates[0].resolve():
            candidates.append(legacy)
    loaded_any = False
    try:
        from sysspectogram.secret_file import ensure_secret_mode

        for env_path in candidates:
            if not env_path.exists():
                continue
            loaded_any = True
            mode = env_path.stat().st_mode & 0o777
            if mode & 0o077:
                import logging

                logging.getLogger(__name__).warning(
                    "%s mode is %04o (expected 0600); tightening permissions",
                    env_path,
                    mode,
                )
                ensure_secret_mode(env_path)
            for raw in env_path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = val
    except OSError:
        pass
    if not loaded_any:
        pass
    _DOTENV_LOADED = True


SETTINGS_OVERLAY_ENV = "SYSSPECTOGRAM_SETTINGS_OVERLAY"
DEFAULT_SETTINGS_OVERLAY = Path("/etc/sysspectogram/settings.json")
_OVERLAY_TYPES = (bool, int, float, str)

# Keys the overlay may set. Must match HELPER allowlist (helper/src/ops.rs SETTINGS_RULES)
# and configs/schema.yaml. A test keeps the three in sync.
OVERLAY_ALLOWED = frozenset(
    {
        "agent.enabled",
        "agent.metrics_history",
        "agent.metrics_shadow",
        "agent.network_sensor.enabled",
        "agent.network_sensor.interval_sec",
        "agent.mode",
        "agent.score_half_life_sec",
        "agent.spectrogram",
        "alerts.strict_secrets",
        "ensemble.host_weight",
        "ensemble.agent_weight",
        "ensemble.risk_threshold",
        "forensic.enabled",
        "forensic.max_disk_mb",
        "forensic.retention_days",
        "incident_store.retention_days",
        "incident_store.max_records",
        "incident_store.max_disk_mb",
        "kirk.allow_ssh_cidrs",
        "kirk.vmi",
        "kirk.vmi_backend",
        "kirk.vmi_trust",
        "kirk.vmi_confirm",
        "monitor.interval_sec",
        "response.mode",
        "response.never_ban_cidrs",
        "telegram.enabled",
        "telegram.require_console_unlock",
        "telegram.api_proxy",
        "timeseries.enabled",
        "ui.lang",
        "web.enabled",
    }
)


def _overlay_trusted(path: Path) -> bool:
    """Trust an overlay only if root owns it and group/other cannot write it."""
    if os.name != "posix":
        return False
    try:
        st = path.stat()
    except OSError:
        return False
    return st.st_uid == 0 and not (st.st_mode & 0o022)


def settings_overlay_path() -> Path:
    raw = os.environ.get(SETTINGS_OVERLAY_ENV)
    return Path(raw) if raw else DEFAULT_SETTINGS_OVERLAY


def _normalize_cidr_token(raw: str) -> str:
    """Turn a bare IP into /32 (v4) or /128 (v6); leave real CIDRs alone."""
    token = raw.strip()
    if not token:
        return ""
    if "/" in token:
        return token
    try:
        from ipaddress import ip_address

        addr = ip_address(token)
        return f"{addr}/32" if addr.version == 4 else f"{addr}/128"
    except ValueError:
        return token


def _parse_cidr_list(value: Any) -> list[str]:
    """Accept a YAML list or a comma/newline/space-separated string of IPs/CIDRs."""
    parts: list[str] = []
    if isinstance(value, list):
        for item in value:
            parts.extend(str(item).replace(";", ",").replace("\n", ",").split(","))
    elif isinstance(value, str):
        text = value.replace(";", ",").replace("\n", ",")
        # Also split on runs of whitespace so "a b" works next to "a, b".
        for chunk in text.split(","):
            parts.extend(chunk.split())
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in parts:
        cidr = _normalize_cidr_token(part)
        if cidr and cidr not in seen:
            seen.add(cidr)
            out.append(cidr)
    return out


def _merge_overlay_dict(data: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    import logging

    log = logging.getLogger(__name__)
    schema_by_key: dict[str, dict[str, Any]] = {}
    try:
        from sysspectogram.settings.schema import load_schema, settings_by_key, validate_value

        schema_by_key = settings_by_key(load_schema(configs_dir() / "schema.yaml"))
    except Exception as exc:
        log.warning("overlay schema unavailable; type checks limited: %s", exc)

    for dotted, value in overlay.items():
        if dotted not in OVERLAY_ALLOWED:
            continue
        # Normalize legacy response.mode from old helpers
        if dotted == "response.mode" and value == "enforce":
            value = "shield"
        # CIDR lists are stored as strings in the overlay / Control Center.
        # Scrub wide/special entries silently on load so a stale 0.0.0.0/0 cannot
        # disable bans (write paths already validate).
        if dotted == "response.never_ban_cidrs":
            from sysspectogram.admin_ip import validate_never_ban_cidr

            scrubbed: list[str] = []
            dropped: list[str] = []
            for item in _parse_cidr_list(value):
                canon, err = validate_never_ban_cidr(item)
                if err is None and canon:
                    scrubbed.append(canon)
                else:
                    dropped.append(f"{item} ({err or 'invalid'})")
            if dropped:
                log.warning(
                    "scrubbed invalid response.never_ban_cidrs from overlay: %s",
                    ", ".join(dropped),
                )
            value = scrubbed
        elif dotted == "kirk.allow_ssh_cidrs":
            from sysspectogram.net_ip import validate_allow_ssh_cidr

            scrubbed_a: list[str] = []
            dropped_a: list[str] = []
            for item in _parse_cidr_list(value):
                try:
                    scrubbed_a.append(validate_allow_ssh_cidr(item))
                except ValueError as exc:
                    dropped_a.append(f"{item} ({exc})")
            if dropped_a:
                log.warning(
                    "scrubbed invalid kirk.allow_ssh_cidrs from overlay: %s",
                    ", ".join(dropped_a),
                )
            value = scrubbed_a
        else:
            entry = schema_by_key.get(str(dotted))
            if entry is not None:
                from sysspectogram.settings.schema import validate_value

                errs = validate_value(entry, value)
                if errs:
                    log.warning("skipping invalid overlay %s: %s", dotted, "; ".join(errs))
                    continue
            elif not isinstance(value, _OVERLAY_TYPES):
                log.warning("skipping non-scalar overlay %s=%r", dotted, value)
                continue
        cur: dict[str, Any] = data
        parts = str(dotted).split(".")
        for part in parts[:-1]:
            nxt = cur.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cur[part] = nxt
            cur = nxt
        cur[parts[-1]] = value
    return data


def user_settings_path() -> Path:
    return state_root() / "state" / "user-settings.json"


def _user_settings_trusted(path: Path) -> bool:
    """Allow a project-local overlay owned by the current user (home / Day-0)."""
    if os.name != "posix":
        return path.is_file()
    try:
        st = path.stat()
    except OSError:
        return False
    if st.st_uid != os.getuid():
        return False
    if st.st_mode & 0o022:
        return False
    return True


def _apply_user_settings(data: dict[str, Any]) -> dict[str, Any]:
    """Merge user home settings (state/user-settings.json) when helper overlay is unavailable."""
    import json

    path = user_settings_path()
    try:
        if not path.is_file() or not _user_settings_trusted(path):
            return data
        overlay = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return data
    if not isinstance(overlay, dict):
        return data
    return _merge_overlay_dict(data, overlay)


def _apply_settings_overlay(data: dict[str, Any]) -> dict[str, Any]:
    """Merge root-written overrides (written by sysspectogram-helper) on top of YAML.

    The overlay is a JSON object of dotted keys to scalars. Only keys in OVERLAY_ALLOWED
    are applied, and only from a root-owned file that others cannot write. Anything else
    is ignored, so a bad overlay can never stop the guard from starting.
    """
    import json

    path = settings_overlay_path()
    try:
        if not path.is_file() or not _overlay_trusted(path):
            return data
        overlay = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return data
    if not isinstance(overlay, dict):
        return data
    return _merge_overlay_dict(data, overlay)


def _scrub_yaml_cidrs(data: dict[str, Any]) -> dict[str, Any]:
    """Filter wide/invalid never_ban and allow_ssh_cidrs from base YAML (with warn)."""
    import logging

    log = logging.getLogger(__name__)
    resp = data.get("response")
    if isinstance(resp, dict) and resp.get("never_ban_cidrs") is not None:
        from sysspectogram.admin_ip import validate_never_ban_cidr

        raw = _parse_cidr_list(resp.get("never_ban_cidrs"))
        keep: list[str] = []
        drop: list[str] = []
        for item in raw:
            canon, err = validate_never_ban_cidr(item)
            if err is None and canon:
                keep.append(canon)
            else:
                drop.append(f"{item} ({err or 'invalid'})")
        if drop:
            log.warning("scrubbed invalid response.never_ban_cidrs from YAML: %s", ", ".join(drop))
        resp["never_ban_cidrs"] = keep
    kirk = data.get("kirk")
    if isinstance(kirk, dict) and kirk.get("allow_ssh_cidrs") is not None:
        from sysspectogram.net_ip import validate_allow_ssh_cidr

        # YAML may be a list or a comma-separated string — never iterate a str as chars.
        raw = _parse_cidr_list(kirk.get("allow_ssh_cidrs"))
        keep2: list[str] = []
        drop2: list[str] = []
        for item in raw:
            try:
                keep2.append(validate_allow_ssh_cidr(item))
            except ValueError as exc:
                drop2.append(f"{item} ({exc})")
        if drop2:
            log.warning("scrubbed invalid kirk.allow_ssh_cidrs from YAML: %s", ", ".join(drop2))
        kirk["allow_ssh_cidrs"] = keep2
    return data


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    load_dotenv()
    cfg_path = resolve_config_path(path)
    with cfg_path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    data = _scrub_yaml_cidrs(data if isinstance(data, dict) else {})
    # Env overrides for telegram (preferred over null YAML)
    tg = data.setdefault("telegram", {})
    if os.environ.get("TELEGRAM_BOT_TOKEN"):
        tg["bot_token"] = os.environ["TELEGRAM_BOT_TOKEN"]
    if os.environ.get("TELEGRAM_CHAT_ID"):
        tg["chat_id"] = os.environ["TELEGRAM_CHAT_ID"]
    if os.environ.get("TELEGRAM_TOKEN_SECRET"):
        tg["token_secret"] = os.environ["TELEGRAM_TOKEN_SECRET"]
    web = data.setdefault("web", {})
    if os.environ.get("WEBAPP_URL"):
        web["public_url"] = os.environ["WEBAPP_URL"]
    elif os.environ.get("SYSPECTOGRAM_WEB_URL"):
        web["public_url"] = os.environ["SYSPECTOGRAM_WEB_URL"]
    if os.environ.get("SYSSPECTOGRAM_LOAD_PROFILE"):
        data["load_profile"] = os.environ["SYSSPECTOGRAM_LOAD_PROFILE"]
    if os.environ.get("SYSSPECTOGRAM_RUNTIME"):
        data["runtime"] = os.environ["SYSSPECTOGRAM_RUNTIME"].strip().lower()
    # User home overlay first; root helper overlay wins on conflict.
    data = _apply_user_settings(data)
    data = _apply_settings_overlay(data)
    from sysspectogram.load_profile import apply_load_profile

    data = apply_load_profile(data)
    # notorch: don't fuse host CNN weight unless user overrode
    runtime_raw = data.get("runtime")
    if isinstance(runtime_raw, dict):
        runtime_raw = runtime_raw.get("prefer")
    runtime = str(runtime_raw or "onnx").strip().lower()
    data["runtime"] = runtime
    if runtime == "notorch":
        ens = data.setdefault("ensemble", {})
        # YAML defaults host_weight=0.6 for onnx/torch; zero host CNN for notorch
        # unless operator explicitly set SYSSPECTOGRAM_HOST_WEIGHT
        if os.environ.get("SYSSPECTOGRAM_HOST_WEIGHT") is None:
            ens["host_weight"] = 0.0
            ens["agent_weight"] = 1.0
        elif ens.get("agent_weight") is None:
            ens["agent_weight"] = 1.0
    if data.get("ensemble", {}).get("risk_threshold") is None:
        data.setdefault("ensemble", {})["risk_threshold"] = 0.7
    supply = data.setdefault("supply_chain", {})
    supply["enforce"] = bool(supply.get("enforce", False))
    supply["manifest_name"] = str(
        supply.get("manifest_name") or "artifacts.manifest.json"
    )
    supply["signature_name"] = str(
        supply.get("signature_name") or "artifacts.manifest.json.minisig"
    )
    return data
