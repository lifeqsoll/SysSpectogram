from __future__ import annotations

import runpy
from pathlib import Path
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 uses the declared tomli backport.
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]
FIRST_PARTY_CARGO_MANIFESTS = (
    "agent/Cargo.toml",
    "agent/common/Cargo.toml",
    "agent/ebpf/Cargo.toml",
    "guard-core/Cargo.toml",
    "helper/Cargo.toml",
    "control-center/src-tauri/Cargo.toml",
    "fleet-center/src-tauri/Cargo.toml",
)


def test_all_first_party_cargo_packages_match_project_release_version() -> None:
    expected = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]["version"]
    for rel in FIRST_PARTY_CARGO_MANIFESTS:
        manifest = tomllib.loads((ROOT / rel).read_text(encoding="utf-8"))
        assert manifest["package"]["version"] == expected, rel


def test_future_version_bumps_generate_generic_debian_notes() -> None:
    bump = runpy.run_path(str(ROOT / "scripts/bump_versions.py"))
    entry = bump["_debian_release_entry"]("1.7.0", "Sun, 29 Nov 2026 12:00:00 +0300")

    assert "sysspectogram (1.7.0-1)" in entry
    assert "Update package metadata and release version to 1.7.0" in entry
    assert "Rust agent metrics" not in entry
