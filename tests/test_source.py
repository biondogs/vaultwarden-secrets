import base64
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import bwcrypto
import pytest
from agent.secret_sources import registry
from agent.secret_sources.base import ErrorKind


def _src(plugin, world):
    return plugin.VaultwardenSource(transport=world.transport_fn)


def test_personal_item_with_item_key(plugin, world, home, cfg):
    world.cipher("p1", "PERSONAL_TOKEN", password="pw-personal")
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None, r.error
    assert r.secrets == {"PERSONAL_TOKEN": "pw-personal"}


def test_org_item_with_item_key(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-org-keyed")
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None, r.error
    assert r.secrets == {"ORG_TOKEN": "pw-org-keyed"}


def test_org_item_null_key_falls_back_to_org_key(plugin, world, home, cfg):
    c = world.cipher("o2", "ORG_NULLKEY", org=True, item_key=False, password="pw-org-nullkey")
    assert c["key"] is None
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None, r.error
    assert r.secrets == {"ORG_NULLKEY": "pw-org-nullkey"}


def test_mapped_ref_and_custom_field(plugin, world, home, cfg):
    world.cipher("o3", "Web login (portal)", org=True, username="alice", password="pw3",
                 fields=[("api", "fieldval")])
    cfg["env"] = {"PORTAL_USER": "Web login (portal)/username", "PORTAL_API": "Web login (portal)/api"}
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None, r.error
    assert r.secrets == {"PORTAL_USER": "alice", "PORTAL_API": "fieldval"}
    assert any("not a valid env-var name" in w for w in r.warnings)


def test_corrupted_ciphertext_raises(plugin, world, home, cfg):
    world.cipher("good", "GOOD", org=True, password="fine")
    bad = world.cipher("bad", "BAD", org=True, password="x")
    iv, ct, mac = bad["login"]["password"][2:].split("|")
    flipped = bytearray(base64.b64decode(ct)); flipped[0] ^= 1
    bad["login"]["password"] = "2." + "|".join([iv, base64.b64encode(bytes(flipped)).decode(), mac])
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.INTERNAL
    assert "cipher bad.login.password" in r.error and "failed to decrypt" in r.error
    assert r.secrets == {}  # nothing applied, not even the good item


def test_plaintext_value_is_refused_not_passed_through(plugin, world, home, cfg):
    world.cipher("raw", "RAW", org=True, password="x", raw={"name": "RAW_PLAIN_NAME"})
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.INTERNAL and "not an encrypted value" in r.error
    assert r.secrets == {}


def test_decrypts_to_ciphertext_is_refused(plugin, world, home, cfg):
    inner = bwcrypto.enc2(b"secret", os.urandom(64))
    world.cipher("dbl", "DOUBLE", org=True, item_key=False, password=inner)
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.INTERNAL and "decrypted to ciphertext" in r.error
    assert r.secrets == {}


def test_wrong_user_key_is_auth_failure(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw")
    env = (home / ".env").read_text().splitlines()
    env = [l for l in env if "USER_KEY" not in l] + [
        f"VW_{world.SEAT}_USER_KEY={base64.b64encode(os.urandom(64)).decode()}"]
    (home / ".env").write_text("\n".join(env) + "\n")
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.AUTH_FAILED and "USER_KEY" in r.error
    assert r.secrets == {}


def test_missing_user_key_is_not_configured(plugin, world, home, cfg):
    (home / ".env").write_text("\n".join(l for l in (home / ".env").read_text().splitlines()
                                         if "USER_KEY" not in l) + "\n")
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.NOT_CONFIGURED


# --- cache -----------------------------------------------------------------------
def _legacy_path(plugin, home, world):
    return home / ".cache" / "vaultwarden-secrets" / plugin._legacy_cache_name(
        "http://127.0.0.1:8222", "user.synthetic", world.SEAT)


def _v2_path(plugin, home, world):
    return home / ".cache" / "vaultwarden-secrets" / plugin._cache_name(
        "http://127.0.0.1:8222", "user.synthetic", world.SEAT)


def _expire(path):
    """Age a cache file past the default TTL, still inside the stale window."""
    blob = json.loads(path.read_text())
    path.write_text(json.dumps(dict(blob, at=blob["at"] - 1000)))


def test_stale_v011_cache_entry_is_ignored_and_removed(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-live")
    legacy = _legacy_path(plugin, home, world)
    legacy.parent.mkdir(parents=True)
    # v0.1.1 shape: fresh timestamp, ciphertext value under a raw cipher name
    legacy.write_text(json.dumps({"at": time.time(), "secrets": {
        "ORG_TOKEN": world.ciphers[0]["login"]["password"]}}))
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None and r.secrets == {"ORG_TOKEN": "pw-live"}
    assert not legacy.exists()
    assert ("GET", "http://127.0.0.1:8222/api/sync") in world.calls  # went live


def test_v011_blob_at_v2_path_is_ignored(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-live")
    p = _v2_path(plugin, home, world)
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"at": time.time(), "secrets": {"ORG_TOKEN": "pw-old"}}))
    r = _src(plugin, world).fetch(cfg, home)
    assert r.secrets == {"ORG_TOKEN": "pw-live"}


def test_v2_cache_holding_ciphertext_is_never_served_fresh_or_stale(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-live")
    p = _v2_path(plugin, home, world)
    p.parent.mkdir(parents=True)
    tampered = {"format": plugin.CACHE_FORMAT, "at": time.time(),
                "secrets": {"ORG_TOKEN": world.ciphers[0]["login"]["password"]}}
    p.write_text(json.dumps(tampered))
    r = _src(plugin, world).fetch(cfg, home)  # fresh path
    assert r.secrets == {"ORG_TOKEN": "pw-live"}
    p.write_text(json.dumps(tampered))
    _expire(p)
    world.fail_with = "network"
    r = _src(plugin, world).fetch(cfg, home)  # stale path
    assert r.error_kind == ErrorKind.NETWORK and r.secrets == {}
    assert not p.exists()


def test_legacy_cache_never_used_as_stale(plugin, world, home, cfg):
    legacy = _legacy_path(plugin, home, world)
    legacy.parent.mkdir(parents=True)
    legacy.write_text(json.dumps({"at": time.time(), "secrets": {"X": "2.aaaa|bbbb|cccc"}}))
    world.fail_with = "network"
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.NETWORK and r.secrets == {}


def test_fresh_cache_roundtrip_and_stale_on_network_only(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-live")
    r = _src(plugin, world).fetch(cfg, home)
    p = _v2_path(plugin, home, world)
    assert p.exists() and oct(p.stat().st_mode & 0o777) == "0o600"
    n = len(world.calls)
    r = _src(plugin, world).fetch(cfg, home)
    assert r.secrets == {"ORG_TOKEN": "pw-live"} and len(world.calls) == n  # cache hit
    _expire(p)
    world.fail_with = "network"
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None and r.secrets == {"ORG_TOKEN": "pw-live"}
    assert any("served stale cache" in w for w in r.warnings)
    world.fail_with = 401
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error_kind == ErrorKind.AUTH_FAILED and r.secrets == {}  # never stale on auth


@pytest.mark.parametrize("ttl", [0, -1])
def test_cache_off_leaves_nothing_on_disk(plugin, world, home, cfg, ttl):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-live")
    r = _src(plugin, world).fetch(dict(cfg, cache_ttl_seconds=ttl), home)
    assert r.error is None and r.secrets == {"ORG_TOKEN": "pw-live"}
    assert not list((home / ".cache").rglob("*.*"))


def test_cache_off_removes_the_old_file_and_serves_no_stale_values(plugin, world, home, cfg):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-live")
    _src(plugin, world).fetch(cfg, home)
    p = _v2_path(plugin, home, world)
    assert p.exists()
    world.fail_with = "network"
    r = _src(plugin, world).fetch(dict(cfg, cache_ttl_seconds=0), home)
    assert r.error_kind == ErrorKind.NETWORK and r.secrets == {}
    assert not p.exists()


def test_error_text_never_contains_values(plugin, world, home, cfg):
    bad = world.cipher("bad", "BAD", org=True, password="supersecretvalue")
    bad["login"]["password"] = bad["login"]["password"][:-6] + "AAAAA="
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error and "supersecretvalue" not in r.error and "synthetic-secret" not in r.error


def test_every_request_sends_bitwarden_client_version(plugin, world, home, cfg):
    """Vaultwarden >= 1.38 answers 400 version_header_missing to a login without this header."""
    seen = []
    inner = world.transport_fn

    def spy(method, url, headers, body, timeout):
        seen.append(headers.get("Bitwarden-Client-Version"))
        return inner(method, url, headers, body, timeout)

    world.cipher("p1", "PERSONAL_TOKEN", password="pw-personal")
    r = plugin.VaultwardenSource(transport=spy).fetch(cfg, home)
    assert r.error is None, r.error
    assert seen and all(v == "2026.11.0" for v in seen), seen


# --- slow server -------------------------------------------------------------------
@pytest.fixture
def slow_server(request):
    """Url of a real HTTP server that never completes a sync, in the way named by the parameter."""
    released = threading.Event()  # set at teardown; the waits below pace the server, no test step relies on them

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, code, body, length=None):
            self.send_response(code)
            self.send_header("Content-Length", str(length or len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if request.param == "rate_limits":
                self._reply(429, b"Try again in 2s")
            elif request.param == "trickles":
                self._reply(200, b"{", length=1_000_000)
                while not released.wait(0.05):
                    self.wfile.write(b" ")
            elif request.param == "cuts_the_body":
                self._reply(200, b"{", length=1000)
            elif request.param == "drops_the_connection":
                pass  # the server closes the socket when this handler returns
            else:
                released.wait(0.6)
                self._reply(200, b'{"access_token": "tok-synthetic"}')

        def do_GET(self):
            released.wait()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    released.set()
    server.shutdown()
    server.server_close()


@pytest.fixture
def apply_all(plugin, monkeypatch):
    """Hermes' real apply pass with only this plugin registered."""
    registry._reset_registry_for_tests()
    monkeypatch.setattr(registry, "_ensure_builtin_sources", lambda: None)
    assert registry.register_source(plugin.VaultwardenSource())
    yield registry.apply_all
    registry._reset_registry_for_tests()


@pytest.mark.parametrize("slow_server", ["stalls_on_sync", "trickles", "rate_limits", "cuts_the_body",
                                         "drops_the_connection"], indirect=True)
def test_stale_key_is_applied_when_the_server_never_finishes(plugin, world, home, cfg, slow_server, apply_all):
    world.cipher("o1", "ORG_TOKEN", org=True, password="pw-last-good")
    cfg["server"] = slow_server
    _src(plugin, world).fetch(cfg, home)  # last good fetch, over the in-memory transport
    _expire(next((home / ".cache" / "vaultwarden-secrets").glob("*.json")))
    cfg["timeout_seconds"] = 1
    env = {}
    report = apply_all({"vaultwarden": cfg}, home, environ=env)
    assert env == {"ORG_TOKEN": "pw-last-good"}, report.sources[0].result.error
    assert any("served stale cache" in w for w in report.sources[0].result.warnings)


# --- malformed settings ------------------------------------------------------------
@pytest.mark.parametrize("raw, expected", [
    ("junk", 30.0), (None, 30.0), (True, 30.0), (float("nan"), 30.0), (float("inf"), 30.0), (0, 30.0), (-5, 30.0),
    (1e9, 3600.0), pytest.param(10 ** 400, 3600.0, id="int-beyond-float"), ("12.5", 12.5),
])
def test_unusable_timeout_becomes_30_and_huge_one_is_capped(plugin, home, cfg, raw, expected):
    cfg["timeout_seconds"] = raw
    assert plugin.VaultwardenSource().fetch_timeout_seconds(cfg) == expected + 5
    assert plugin.vwcore.resolve_seat(cfg, home).timeout == expected


@pytest.mark.parametrize("seat", ["hnic", " Hnic "])
def test_protected_vars_are_the_ones_the_credentials_were_read_from(plugin, world, home, cfg, seat):
    env = (home / ".env").read_text().replace(f"VW_{world.SEAT}_", f"VW_{seat.strip()}_")
    (home / ".env").write_text(env)
    world.cipher("p1", "PERSONAL_TOKEN", password="pw-personal")
    cfg.update(seat=seat, server="http://127.0.0.1:8222")
    r = _src(plugin, world).fetch(cfg, home)
    assert r.error is None and r.secrets == {"PERSONAL_TOKEN": "pw-personal"}
    assert plugin.VaultwardenSource().protected_env_vars(cfg) == {l.split("=")[0] for l in env.splitlines()}


def test_no_seat_protects_nothing(plugin):
    assert plugin.VaultwardenSource().protected_env_vars({"seat": None}) == frozenset()


def test_default_seat_map_is_found_in_hermes_home_after_the_nested_path(plugin, world, home, cfg):
    del cfg["seat_map"]
    (home / "vaultwarden-agents.map").write_text(f"{world.SEAT} | http://127.0.0.1:1111 | seat@example\n")
    assert plugin.vwcore.resolve_seat(cfg, home).server == "http://127.0.0.1:1111"
    (home / ".hermes").mkdir()
    (home / ".hermes" / "vaultwarden-agents.map").write_text(f"{world.SEAT} | http://127.0.0.1:2222 | seat@example\n")
    assert plugin.vwcore.resolve_seat(cfg, home).server == "http://127.0.0.1:2222"


@pytest.mark.parametrize("raw", ["pasted-secret", ["pasted-secret"], 7])
def test_env_that_is_not_a_mapping_is_ignored_with_one_warning(plugin, world, home, cfg, raw):
    world.cipher("p1", "PERSONAL_TOKEN", password="pw-personal")
    r = _src(plugin, world).fetch(dict(cfg, env=raw), home)
    assert r.error is None and r.secrets == {"PERSONAL_TOKEN": "pw-personal"}
    assert len(r.warnings) == 1 and "secrets.vaultwarden.env" in r.warnings[0]
    assert "pasted-secret" not in r.warnings[0]


@pytest.mark.parametrize("var, ref", [
    ("BAD-NAME", "PORTAL"), (5, "PORTAL"), ("NO_REF", None), ("NUMBER_REF", 7), ("BLANK_REF", " "),
    ("LIST_FIELD", "PORTAL/uris"),
])
def test_bad_env_entry_is_skipped_and_the_others_still_load(plugin, world, home, cfg, var, ref):
    world.cipher("p1", "PORTAL", username="alice", password="pw", uris=["https://portal.example.org"])
    r = _src(plugin, world).fetch(dict(cfg, env={var: ref, "PORTAL_USER": "PORTAL/username"}), home)
    assert r.error is None, r.error
    assert r.secrets == {"PORTAL": "pw", "PORTAL_USER": "alice"}
    assert len(r.warnings) == 1 and str(var if ref != "PORTAL/uris" else ref) in r.warnings[0]


class _HostContext:
    """What a plugin gets in Hermes' plugin host, where login backends cannot register."""

    def __init__(self, settings):
        self.sources, self.get_config = [], settings.get

    def register_secret_source(self, source):
        self.sources.append(source)

    def register_login_backend(self, backend):
        raise RuntimeError("cannot run in the plugin host")


def test_source_registers_without_browser_login_and_the_settings_form_wins(plugin, world, home, cfg):
    ctx = _HostContext({"seat": world.SEAT, "timeout_seconds": 7})
    plugin.register(ctx)
    [source] = ctx.sources
    assert source.is_enabled(cfg)
    assert source.fetch_timeout_seconds(dict(cfg, timeout_seconds=99)) == 7 + 5
    assert f"VW_{world.SEAT}_USER_KEY" in source.protected_env_vars({"enabled": True, "seat": "OTHER"})
