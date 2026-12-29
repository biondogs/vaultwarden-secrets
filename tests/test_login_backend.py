import base64
import threading

import pytest

from agent.vault_backends.plugin import PluginBackendError, PluginLoginBackend
from agent.vault_backend_registry import static_name
from agent.vault_store import totp_now

SEED = "JBSWY3DPEHPK3PXP"


def _backend(login_mod, plugin, world, home, cfg, vault=None):
    full = {"secrets": {"vaultwarden": cfg}, "vault": {"vaultwarden": vault or {"enabled": True}}}
    return login_mod.VaultwardenLoginBackend(plugin.VaultwardenSource(None), cfg_loader=lambda: (full, home),
                                             transport=world.transport_fn)


def test_registry_identity_accepts_backend(login_mod, plugin, world, home, cfg):
    assert static_name(_backend(login_mod, plugin, world, home, cfg)) == "vaultwarden"


def test_list_match_and_resolve(login_mod, plugin, world, home, cfg):
    world.cipher("o1", "Portal", org=True, username="alice@example.org", password="pw-o1",
                 uris=["https://portal.example.org/login", "androidapp://x"], totp=SEED)
    world.cipher("o2", "Null key", org=True, item_key=False, username="bob", password="pw-o2",
                 uris=["https://other.example.org"])
    world.cipher("p1", "Personal", password="pw-p1", uris=["https://personal.example.org"])
    world.cipher("n1", "No uri", org=True, password="pw-n1")
    b = _backend(login_mod, plugin, world, home, cfg)
    items = {m.id: m for m in b.list_items()}
    assert set(items) == {"vaultwarden:o1", "vaultwarden:o2", "vaultwarden:p1"}
    assert items["vaultwarden:o1"].allowed_origins == ("https://portal.example.org",)
    assert items["vaultwarden:o1"].identifier == "alice@example.org" and items["vaultwarden:o1"].has_otp
    assert [m.id for m in b.match_url("https://portal.example.org/some/page")] == ["vaultwarden:o1"]
    assert b.match_url("https://evil.example.org") == []
    assert b.resolve_password("vaultwarden:o1") == "pw-o1"
    assert b.resolve_password("vaultwarden:o2") == "pw-o2"
    assert b.resolve_password("vaultwarden:p1") == "pw-p1"
    assert b.resolve_otp("vaultwarden:o1") == totp_now(SEED)
    assert b.resolve_otp("vaultwarden:o2") is None
    assert b.get_meta("vaultwarden:nope") is None


def test_bare_host_uri_is_https_origin(login_mod, plugin, world, home, cfg):
    world.cipher("h1", "Bare", org=True, password="pw-h1", uris=["login.example.org", "not a host"])
    b = _backend(login_mod, plugin, world, home, cfg)
    assert [m.allowed_origins for m in b.list_items()] == [("https://login.example.org",)]


def test_core_wrapper_path(login_mod, plugin, world, home, cfg):
    world.cipher("o1", "Portal", org=True, username="a", password="pw-o1", uris=["https://p.example.org"])
    w = PluginLoginBackend("vaultwarden", _backend(login_mod, plugin, world, home, cfg))
    assert [m.id for m in w.list_items()] == ["vaultwarden:o1"]
    assert w.resolve_password("vaultwarden:o1") == "pw-o1"
    with pytest.raises(PluginBackendError):
        w.resolve_password("bw:o1")


def test_empty_vault_is_clean_not_found(login_mod, plugin, world, home, cfg):
    b = _backend(login_mod, plugin, world, home, cfg)
    assert b.list_items() == []
    assert b.match_url("https://anything.example.org") == []
    assert b.get_meta("vaultwarden:missing") is None


def test_corrupted_item_fails_loudly(login_mod, plugin, world, home, cfg):
    c = world.cipher("o1", "Portal", org=True, password="pw", uris=["https://p.example.org"])
    c["login"]["password"] = c["login"]["password"][:-6] + "AAAAA="
    b = _backend(login_mod, plugin, world, home, cfg)
    with pytest.raises(login_mod.BackendError) as ei:
        b.list_items()
    assert "cipher o1.login.password" in str(ei.value)
    w = PluginLoginBackend("vaultwarden", b)
    with pytest.raises(PluginBackendError):
        w.resolve_password("vaultwarden:o1")


def test_plaintext_login_field_refused(login_mod, plugin, world, home, cfg):
    world.cipher("o1", "Portal", org=True, password="pw", uris=["https://p.example.org"],
                 raw={"login": {"username": None, "password": "plain-pw", "totp": None,
                                "uris": []}})
    b = _backend(login_mod, plugin, world, home, cfg)
    with pytest.raises(login_mod.BackendError):
        b.list_items()


def test_unconfigured_seat_raises(login_mod, plugin, world, home, cfg):
    b = _backend(login_mod, plugin, world, home, dict(cfg, seat="NOPE"))
    with pytest.raises(login_mod.BackendError):
        b.list_items()


def test_blocked_request_is_abandoned_at_the_deadline(login_mod, plugin, world, home, cfg):
    """A transport that ignores its timeout, the way a hanging DNS lookup does."""
    released = threading.Event()

    def blocked(method, url, headers, body, timeout):
        released.wait(10)
        return 500, ""

    world.transport_fn = blocked
    b = _backend(login_mod, plugin, world, home, cfg, vault={"enabled": True, "timeout_seconds": 0.2})
    try:
        with pytest.raises(login_mod.BackendError, match=r"\(timeout\)"):
            b.list_items()
    finally:
        released.set()


def test_seat_override_from_vault_section(login_mod, plugin, world, home, cfg):
    world.cipher("o1", "Portal", org=True, password="pw-o1", uris=["https://p.example.org"])
    b = _backend(login_mod, plugin, world, home, dict(cfg, seat="WRONG"),
                 vault={"enabled": True, "seat": world.SEAT})
    assert [m.id for m in b.list_items()] == ["vaultwarden:o1"]
