from __future__ import annotations

from sysspectogram.response.actions import NftBackend


def _fake_nft(monkeypatch):
    from contextlib import nullcontext

    calls = []
    monkeypatch.setattr(
        "sysspectogram.response.actions._shared_ban_state_lock", nullcontext
    )
    monkeypatch.setattr(NftBackend, "_ensure_table", lambda _self: None)
    monkeypatch.setattr("sysspectogram.response.actions.os.geteuid", lambda: 0)
    monkeypatch.setattr(
        "sysspectogram.response.actions.shutil.which",
        lambda name: "/usr/sbin/nft" if name == "nft" else None,
    )

    def run(self, argv):
        calls.append(list(argv))
        return 0, ""

    monkeypatch.setattr(NftBackend, "_run", run)
    return NftBackend(never_ban_cidrs=[]), calls


def test_null_ttl_uses_finite_default_and_explicit_permanent_omits_timeout(monkeypatch):
    monkeypatch.setattr(
        "sysspectogram.response.protect.is_protected", lambda *_a, **_kw: None
    )
    backend, calls = _fake_nft(monkeypatch)

    finite = backend.ban_ip("203.0.113.55", ttl_sec=None)
    add = next(call for call in calls if call[:3] == ["nft", "add", "element"])
    assert "timeout" in add
    assert backend.bans["203.0.113.55"].expires is not None
    assert "permanent" not in finite

    calls.clear()
    result = backend.ban_ip("203.0.113.56", ttl_sec=None, permanent=True)

    add = next(call for call in calls if call[:3] == ["nft", "add", "element"])
    assert "timeout" not in add
    assert "permanent" in result
    assert backend.bans["203.0.113.56"].expires is None


def test_manual_ban_can_override_active_ssh_session_protection(monkeypatch):
    monkeypatch.setattr(
        "sysspectogram.response.protect.is_protected",
        lambda *_a, **kw: "active ssh session" if kw.get("protect_ssh_sessions", True) else None,
    )
    backend, _calls = _fake_nft(monkeypatch)

    protected = backend.ban_ip("203.0.113.55", ttl_sec=3600)
    manual = backend.ban_ip("203.0.113.55", ttl_sec=3600, allow_active_ssh=True)

    assert "active ssh session" in protected
    assert manual.startswith("banned 203.0.113.55")


def test_finite_refresh_and_local_expiry_preserve_live_permanent_element(monkeypatch):
    from sysspectogram.response.actions import BanRecord

    backend, calls = _fake_nft(monkeypatch)
    backend.bans["203.0.113.55"] = BanRecord(
        "203.0.113.55", 1.0, 1.5, "manual", None, "nft"
    )
    monkeypatch.setattr(
        backend,
        "_live_nft_element_state",
        lambda _family, _ip: "permanent",
    )

    result = backend.ban_ip("203.0.113.55", ttl_sec=60)
    backend.bans["203.0.113.55"].expires = 0.5
    records = backend.list_bans()

    assert "permanent" in result
    assert backend.bans["203.0.113.55"].expires is None
    assert any(record.ip == "203.0.113.55" for record in records)
    assert not any(call[:2] == ["nft", "delete"] for call in calls)


def test_stale_cached_permanent_does_not_suppress_a_finite_live_ban(monkeypatch):
    from sysspectogram.response.actions import BanRecord

    backend, calls = _fake_nft(monkeypatch)
    backend.bans["203.0.113.59"] = BanRecord(
        "203.0.113.59", 1.0, None, "manual", None, "nft"
    )
    monkeypatch.setattr(backend, "_live_nft_element_state", lambda _family, _ip: "absent")

    result = backend.ban_ip("203.0.113.59", ttl_sec=60)

    assert result.startswith("banned 203.0.113.59 ttl=60")
    add = next(call for call in calls if call[:3] == ["nft", "add", "element"])
    assert "timeout" in add
    assert backend.bans["203.0.113.59"].expires is not None


def test_nft_mutation_fails_closed_when_live_set_state_is_unreadable(monkeypatch):
    backend, calls = _fake_nft(monkeypatch)
    monkeypatch.setattr(backend, "_live_nft_element_state", lambda _family, _ip: None)

    result = backend.ban_ip("203.0.113.60", ttl_sec=60)

    assert result.startswith("nft failed:")
    assert calls == []


def test_finite_repeat_atomically_replaces_confirmed_timed_element(monkeypatch):
    backend, _calls = _fake_nft(monkeypatch)
    monkeypatch.setattr(backend, "_live_nft_element_state", lambda _family, _ip: "timed")
    batches = []
    monkeypatch.setattr(backend, "_nft_stdin", lambda text: (batches.append(text) or 0, ""))

    result = backend.ban_ip("203.0.113.57", ttl_sec=60)

    assert result.startswith("banned 203.0.113.57 ttl=60")
    assert len(batches) == 1
    assert batches[0].splitlines() == [
        "delete element inet sysspectogram ban4 { 203.0.113.57 }",
        "add element inet sysspectogram ban4 { 203.0.113.57 timeout 60s }",
    ]


def test_permanent_promotion_atomically_replaces_existing_timed_nft_element(monkeypatch):
    monkeypatch.setattr(
        "sysspectogram.response.protect.is_protected", lambda *_a, **_kw: None
    )
    backend, _calls = _fake_nft(monkeypatch)
    monkeypatch.setattr(
        backend, "_live_nft_element_state", lambda _family, _ip: "timed"
    )
    batches = []
    monkeypatch.setattr(backend, "_nft_stdin", lambda text: (batches.append(text) or 0, ""))

    result = backend.ban_ip("203.0.113.58", permanent=True)

    assert len(batches) == 1
    assert batches[0].splitlines() == [
        "delete element inet sysspectogram ban4 { 203.0.113.58 }",
        "add element inet sysspectogram ban4 { 203.0.113.58 }",
    ]
    assert "permanent" in result
    assert backend.bans["203.0.113.58"].expires is None


def test_live_nft_state_reads_bare_and_prefix_json_elements(monkeypatch):
    backend, _calls = _fake_nft(monkeypatch)
    listing = {
        "nftables": [
            {
                "set": {
                    "elem": [
                        "2001:db8::1",
                        {"prefix": {"addr": "2001:db8::", "len": 64}},
                    ]
                }
            }
        ]
    }
    monkeypatch.setattr(
        backend, "_run", lambda _argv: (0, __import__("json").dumps(listing))
    )

    assert backend._live_nft_element_state("ip6", "2001:db8::1") == "permanent"


def test_prefix_coverage_is_not_mistaken_for_an_exact_mutable_element(monkeypatch):
    backend, calls = _fake_nft(monkeypatch)
    listing = {
        "nftables": [
            {
                "set": {
                    "elem": [
                        {"elem": {"prefix": {"addr": "2001:db8::", "len": 64}, "timeout": 60_000}}
                    ]
                }
            }
        ]
    }
    monkeypatch.setattr(
        backend, "_run", lambda _argv: (0, __import__("json").dumps(listing))
    )

    assert backend._live_nft_element_state("ip6", "2001:db8::1") == "overlap_timed"
    monkeypatch.setattr(
        backend, "_nft_stdin", lambda _script: (_ for _ in ()).throw(
            AssertionError("overlapping interval must not be deleted or replaced")
        )
    )
    result = backend.ban_ip("2001:db8::1", permanent=True)

    assert result.startswith("refuse ban 2001:db8::1")
    assert calls == []


def test_helper_backend_preserves_permanent_ban_and_manual_ssh_override(monkeypatch, tmp_path):
    from sysspectogram.response.helper_ban import HelperBanBackend

    monkeypatch.setattr(
        "sysspectogram.response.protect.is_protected",
        lambda *_a, **kw: "active ssh session" if kw.get("protect_ssh_sessions", True) else None,
    )
    backend = HelperBanBackend(socket_path=tmp_path / "helper.sock", never_ban_cidrs=[])
    request = {}

    def call(op, args):
        request.update(op=op, args=args)
        return {"ok": True, "data": {"permanent": True}}

    monkeypatch.setattr(backend, "_call", call)
    result = backend.ban_ip(
        "203.0.113.55", ttl_sec=None, permanent=True, allow_active_ssh=True
    )

    assert request["args"]["ttl_sec"] is None
    assert request["args"]["permanent"] is True
    assert request["args"]["allow_active_ssh"] is True
    assert "permanent" in result


def test_time_axis_ticks_use_wall_clock_labels():
    from datetime import datetime

    from sysspectogram.viz.panels import time_axis_ticks

    stamps = [1_800_000_000 + i for i in range(12)]
    positions, labels = time_axis_ticks(stamps, max_ticks=4)

    assert positions == [0, 4, 7, 11]
    assert labels[0] == datetime.fromtimestamp(stamps[0]).strftime("%H:%M:%S")
    assert labels[-1] == datetime.fromtimestamp(stamps[-1]).strftime("%H:%M:%S")
    assert all(len(label) == 8 for label in labels)


def test_legacy_ban6_migration_keeps_permanent_elements():
    parsed = NftBackend._parse_ban6_elements_text(
        "elements = { 2001:db8::1, 2001:db8::2 timeout 30s }"
    )

    assert parsed == [("2001:db8::1", None), ("2001:db8::2", 30)]


def test_finite_iptables_refresh_preserves_existing_permanent_rule(monkeypatch):
    monkeypatch.setattr(NftBackend, "_ensure_table", lambda _self: None)
    monkeypatch.setattr("sysspectogram.response.actions.os.geteuid", lambda: 0)
    monkeypatch.setattr(
        "sysspectogram.response.actions.shutil.which",
        lambda name: "/usr/sbin/iptables" if name == "iptables" else None,
    )
    calls = []

    def run(self, argv):
        calls.append(list(argv))
        if argv[1:3] == ["-S", "INPUT"]:
            return 0, '-A INPUT -s 203.0.113.77/32 -j DROP -m comment --comment "sysspectogram:203.0.113.77:permanent"\n'
        return 0, ""

    monkeypatch.setattr(NftBackend, "_run", run)
    backend = NftBackend(never_ban_cidrs=[])
    result = backend.ban_ip("203.0.113.77", ttl_sec=3600)

    assert "permanent" in result
    assert backend.bans["203.0.113.77"].expires is None
    assert not any(call[1:2] == ["-D"] for call in calls)
