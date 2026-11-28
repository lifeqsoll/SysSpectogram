from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_shared_ban_lock_is_precreated_for_guard_and_helper():
    lock_path = "/run/lock/sysspectogram-ban-state.lock"
    tmpfiles = (ROOT / "packaging/helper/sysspectogram-ban-state.conf").read_text()
    helper_unit = (ROOT / "packaging/helper/sysspectogram-helper.service").read_text()
    guard_unit = (ROOT / "packaging/distro/sysspectogram-guard.service").read_text()

    assert f"f {lock_path} 0660 root sysspectogram -" in tmpfiles
    assert f"ReadWritePaths=" in helper_unit and lock_path in helper_unit
    assert f"ReadWritePaths=" in guard_unit and lock_path in guard_unit


def test_all_release_install_paths_install_lock_tmpfiles_config():
    paths = [
        ROOT / "scripts/install-helper.sh",
        ROOT / "scripts/install-helper-from-release.sh",
        ROOT / "scripts/install.sh",
        ROOT / "packaging/aur/PKGBUILD",
        ROOT / "packaging/debian/install",
    ]
    for path in paths:
        assert "sysspectogram-ban-state.conf" in path.read_text(), path

    workflow = (ROOT / ".github/workflows/release-assets.yml").read_text()
    assert "packaging/helper/sysspectogram-ban-state.conf" in workflow


def test_release_verification_uses_independently_pinned_public_key():
    guide = (ROOT / "docs/RELEASE_v1.6.0.md").read_text()

    assert "independently of the release assets" in guide
    assert "RWQpTS7f641bPCuKPgJc2mbA/oBkH2Yen4gN1JTofbwvyfbS6yYmLD8F" in guide
    assert "from the same release page" not in guide
