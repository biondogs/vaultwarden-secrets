"""Synthetic Vaultwarden fixtures built with bwcrypto (enc2/enc4). No network, no real secrets."""
import base64
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent
HERMES_ROOT = os.environ.get("HERMES_ROOT", "/opt/hermes")
if HERMES_ROOT not in sys.path:
    sys.path.insert(0, HERMES_ROOT)
sys.path.insert(0, str(HERE))

import bwcrypto  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402


def _load_plugin():
    name = "vaultwarden_secrets_under_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "__init__.py",
                                                  submodule_search_locations=[str(PLUGIN_DIR)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def plugin():
    return _load_plugin()


@pytest.fixture(scope="session")
def login_mod(plugin):
    import importlib
    return importlib.import_module(plugin.__name__ + ".login_backend")


class World:
    """One seat: user key + RSA keypair, one org; builds ciphers and serves token/sync."""

    SEAT = "TESTSEAT"
    ORG = "org-1"

    def __init__(self):
        self.user_key = os.urandom(64)
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_der = self.priv.public_key().public_bytes(serialization.Encoding.DER,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pub_b64 = base64.b64encode(pub_der).decode()
        pk_der = self.priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())
        self.org_key = os.urandom(64)
        self.profile = {
            "privateKey": bwcrypto.enc2(pk_der, self.user_key),
            "organizations": [{"id": self.ORG, "name": "Compound", "key": bwcrypto.enc4(self.org_key, self.pub_b64)}],
        }
        self.ciphers = []
        self.calls = []
        self.fail_with = None  # status code to return for every call, or "network"
        self.transport_fn = None  # set by the fixture

    def cipher(self, cid, name, *, org=False, item_key=True, password=None, username=None, uris=(),
               totp=None, notes=None, fields=(), raw=None):
        base = self.org_key if org else self.user_key
        ik = os.urandom(64) if item_key else None
        k = ik or base
        e = (lambda s: None if s is None else bwcrypto.enc2(s.encode(), k))
        c = {
            "id": cid, "type": 1, "organizationId": self.ORG if org else None,
            "key": bwcrypto.enc2(ik, base) if ik else None,
            "name": e(name), "notes": e(notes), "creationDate": "2026-12-18T00:00:00Z",
            "login": {"username": e(username), "password": e(password), "totp": e(totp),
                      "uris": [{"uri": e(u), "match": None} for u in uris]},
            "fields": [{"name": e(fn), "value": e(fv), "type": 0} for fn, fv in fields],
            "collectionIds": ["col-1"] if org else [],
        }
        if raw:
            c.update(raw)
        self.ciphers.append(c)
        return c

    def transport(self, method, url, headers, body, timeout):
        self.calls.append((method, url.split("?")[0]))
        if isinstance(self.fail_with, int):
            return self.fail_with, '{"error":"x"}'
        if url.endswith("/identity/connect/token"):
            return 200, json.dumps({"access_token": "tok-synthetic", "Key": "unused"})
        if "/api/sync" in url:
            assert headers.get("Authorization") == "Bearer tok-synthetic"
            return 200, json.dumps({"profile": self.profile, "ciphers": self.ciphers, "collections": []})
        return 404, ""


@pytest.fixture
def world(plugin):
    w = World()

    def transport(method, url, headers, body, timeout):
        if w.fail_with == "network":
            w.calls.append((method, url.split("?")[0]))
            raise plugin.vwcore.VaultError("POST /identity/connect/token: ConnectionRefusedError", "network")
        return World.transport(w, method, url, headers, body, timeout)

    w.transport_fn = transport
    return w


@pytest.fixture
def home(tmp_path, world):
    (tmp_path / ".env").write_text(
        f"VW_{world.SEAT}_CLIENT_ID=user.synthetic\n"
        f"VW_{world.SEAT}_CLIENT_SECRET=synthetic-secret\n"
        f"VW_{world.SEAT}_USER_KEY={base64.b64encode(world.user_key).decode()}\n")
    (tmp_path / "seats.map").write_text(f"{world.SEAT} | http://127.0.0.1:8222 | seat@example\n")
    return tmp_path


@pytest.fixture
def cfg(home, world):
    return {"enabled": True, "seat": world.SEAT, "seat_map": str(home / "seats.map")}
