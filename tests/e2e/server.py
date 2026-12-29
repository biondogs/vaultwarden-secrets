"""A throwaway, real Vaultwarden server in Docker, provisioned over its HTTP API with client-side crypto.

    with VaultServer() as server:
        vault = server.provision()      # user, API key, encrypted items, organization
        with server.paused(): ...       # accepts connections, never answers
        with server.stopped(): ...      # connection refused; same data and port afterwards

``bwcrypto`` (the plugin's tests/bwcrypto.py) must be importable. All data is random and synthetic.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Final

import bwcrypto
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

IMAGE: Final = "vaultwarden/server:1.38.0"
KDF_ITERATIONS: Final = 600_000
READY_DEADLINE_SECONDS: Final = 30.0
# The container ends itself after this long, so even a SIGKILLed harness leaves nothing running.
MAX_LIFETIME_SECONDS: Final = 1800
CLIENT_HEADERS: Final = {"Accept": "application/json", "Bitwarden-Client-Version": "2026.11.0"}
LOGIN, SECURE_NOTE = 1, 2


class ServerError(RuntimeError):
    """Docker or the Vaultwarden API did not do what the harness needs."""


@dataclass(frozen=True, slots=True)
class Vault:
    """What a client of the provisioned account needs, and the plaintext it should end up with."""

    client_id: str
    client_secret: str
    user_key_b64: str
    master_password: str
    expected: Mapping[str, str]  # env var -> value, for every item whose name is an env-var name
    login: Mapping[str, str]  # the browser login: name, username, password, uri, totp

    def __repr__(self) -> str:
        return f"Vault(expected={sorted(self.expected)})"


@dataclass(frozen=True, slots=True)
class _Account:
    """The logged-in throwaway user; kept so items can be changed later."""

    token: str
    user_key: bytes
    foo_id: str
    expected: Mapping[str, str]


def _docker(*args: str, stdin: bytes | None = None) -> bytes:
    proc = subprocess.run(["docker", *args], input=stdin, capture_output=True, timeout=60, check=False)
    if proc.returncode:
        raise ServerError(f"docker {args[0]} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _keypair(wrapping_key: bytes) -> dict[str, str]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"publicKey": base64.b64encode(public).decode(),
            "encryptedPrivateKey": bwcrypto.enc2(der, wrapping_key)}


def _cipher(key: bytes, name: str, *, login: Mapping[str, str] | None = None,
            fields: Mapping[str, str] | None = None, notes: str | None = None,
            item_key: bool = True) -> dict[str, Any]:
    """An encrypted cipher request body: a login when *login* is given, else a secure note."""
    own_key = os.urandom(64) if item_key else key

    def enc(text: str) -> str:
        return bwcrypto.enc2(text.encode(), own_key)

    body: dict[str, Any] = {
        "type": SECURE_NOTE if login is None else LOGIN,
        "key": bwcrypto.enc2(own_key, key) if item_key else None,
        "name": enc(name), "notes": enc(notes) if notes else None, "favorite": False, "reprompt": 0,
        "fields": [{"type": 0, "name": enc(n), "value": enc(v)} for n, v in (fields or {}).items()],
    }
    if login is None:
        body["secureNote"] = {"type": 0}
    else:
        body["login"] = {
            **{k: enc(login[k]) for k in ("username", "password", "totp") if k in login},
            "uris": [{"uri": enc(login["uri"]), "match": None}] if "uri" in login else []}
    return body


class VaultServer:
    """Context manager around one container on 127.0.0.1. No volume outlives it."""

    def __init__(self) -> None:
        self.name = f"vwsecrets-e2e-{os.getpid()}-{secrets.token_hex(4)}"
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self._account: _Account | None = None

    def __enter__(self) -> VaultServer:
        try:
            self._launch()
        except BaseException:
            self._remove()
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        self._remove()

    def _launch(self, data: bytes | None = None) -> None:
        # Vaultwarden refuses to start without a volume unless told so. The login rate limit (10 per
        # minute by default) is raised because every Hermes start here comes from one address.
        _docker("create", "--rm", "--name", self.name, "-p", f"127.0.0.1:{self.port}:80",
                "-e", "I_REALLY_WANT_VOLATILE_STORAGE=true", "-e", "LOGIN_RATELIMIT_MAX_BURST=1000",
                "--entrypoint", "timeout", IMAGE, str(MAX_LIFETIME_SECONDS), "/start.sh")
        if data is not None:
            _docker("cp", "-", f"{self.name}:/", stdin=data)
        _docker("start", self.name)
        self._wait_ready()

    def _wait_ready(self) -> None:
        deadline = time.monotonic() + READY_DEADLINE_SECONDS
        while True:
            try:
                with urllib.request.urlopen(f"{self.url}/alive", timeout=2):
                    return
            except OSError as exc:
                if time.monotonic() > deadline:
                    raise ServerError(f"{IMAGE} not ready after {READY_DEADLINE_SECONDS:.0f}s: {exc}") from exc
            time.sleep(0.1)

    def _remove(self) -> None:
        proc = subprocess.run(["docker", "rm", "-f", "-v", self.name], capture_output=True, timeout=60,
                              check=False)
        if proc.returncode and b"No such container" not in proc.stderr:
            raise ServerError(f"could not remove {self.name}: {proc.stderr.decode(errors='replace').strip()}")

    @contextmanager
    def paused(self) -> Iterator[None]:
        """The server hangs: connections open but nothing answers."""
        _docker("pause", self.name)
        try:
            yield
        finally:
            _docker("unpause", self.name)
            self._wait_ready()

    @contextmanager
    def stopped(self) -> Iterator[None]:
        """The server is gone (connection refused), then back on the same port with the same data."""
        data = _docker("cp", f"{self.name}:/data", "-")
        self._remove()
        yield
        self._launch(data)

    def _call(self, method: str, path: str, *, body: Mapping[str, Any] | None = None,
              form: Mapping[str, str] | None = None, token: str = "") -> Any:
        headers = dict(CLIENT_HEADERS)
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:500]
            raise ServerError(f"{method} {path}: http {exc.code}: {detail}") from exc

    def provision(self, *, argon2: bool = False) -> Vault:
        """Register a user, log in, read its API key and create the encrypted items."""
        email = f"e2e-{secrets.token_hex(6)}@example.com"
        password = secrets.token_urlsafe(24)
        if argon2:
            kdf = {"kdf": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4}
            master = Argon2id(salt=hashlib.sha256(email.encode()).digest(), length=32, iterations=3, lanes=4,
                              memory_cost=64 * 1024).derive(password.encode())
        else:
            kdf = {"kdf": 0, "kdfIterations": KDF_ITERATIONS}
            master = bwcrypto.master_key(password, email, KDF_ITERATIONS)
        login_hash = base64.b64encode(hashlib.pbkdf2_hmac("sha256", master, password.encode(), 1, 32)).decode()
        user_key = os.urandom(64)
        user_pair = _keypair(user_key)
        # With no mail server configured, the verification token comes back in the response.
        email_token = self._call("POST", "/identity/accounts/register/send-verification-email",
                                 body={"email": email, "name": "E2E"})
        self._call("POST", "/identity/accounts/register/finish", body={
            "email": email, "emailVerificationToken": email_token, "masterPasswordHash": login_hash,
            "key": bwcrypto.enc2(user_key, bwcrypto.stretch(master)),
            **kdf, "keys": user_pair})
        token = self._call("POST", "/identity/connect/token", form={
            "grant_type": "password", "username": email, "password": login_hash, "scope": "api offline_access",
            "client_id": "cli", "deviceType": "8", "deviceIdentifier": str(uuid.uuid4()),
            "deviceName": "e2e"})["access_token"]
        user_id = self._call("GET", "/api/accounts/profile", token=token)["id"]
        api_key = self._call("POST", "/api/accounts/api-key", token=token,
                             body={"masterPasswordHash": login_hash})["apiKey"]

        def value(kind: str) -> str:
            return f"{kind} {secrets.token_urlsafe(18)} $x#='\"%"

        expected = {name: value(name.lower()) for name in
                    ("FOO_API_KEY", "E2E_FIELD_KEY", "E2E_NOTE", "E2E_ORG_KEY")}
        expected["E2E_NOTE"] += "\nsecond line, žluťoučký"
        login = {"name": "Example Login", "username": "e2e-user", "password": value("login"),
                 "uri": "https://example.com",
                 "totp": base64.b32encode(os.urandom(20)).decode()}

        foo = self._call("POST", "/api/ciphers", token=token, body=_cipher(
            user_key, "FOO_API_KEY", login={"password": expected["FOO_API_KEY"]}))
        for body in (
            _cipher(user_key, "E2E_FIELD_KEY", login={}, fields={"token": expected["E2E_FIELD_KEY"]}),
            _cipher(user_key, "E2E_NOTE", notes=expected["E2E_NOTE"]),
            _cipher(user_key, login["name"], login=login),
        ):
            self._call("POST", "/api/ciphers", token=token, body=body)
        self._add_organization_item(token, email, user_pair["publicKey"], expected["E2E_ORG_KEY"])

        self._account = _Account(token, user_key, foo["id"], expected)
        return Vault(f"user.{user_id}", api_key, base64.b64encode(user_key).decode(), password, dict(expected), login)

    def _add_organization_item(self, token: str, email: str, public_key: str, password: str) -> None:
        org_key = os.urandom(64)
        org_id = self._call("POST", "/api/organizations", token=token, body={
            "name": "E2E Org", "billingEmail": email, "planType": 0,
            "collectionName": bwcrypto.enc2(b"E2E Collection", org_key),
            "key": bwcrypto.enc4(org_key, public_key), "keys": _keypair(org_key)})["id"]
        collections = self._call("GET", f"/api/organizations/{org_id}/collections", token=token)["data"]
        # No item key: this one is encrypted directly with the organization key.
        cipher = _cipher(org_key, "E2E_ORG_KEY", login={"password": password}, item_key=False)
        self._call("POST", "/api/ciphers/create", token=token, body={
            "cipher": {**cipher, "organizationId": org_id}, "collectionIds": [collections[0]["id"]]})

    def rotate_password(self) -> dict[str, str]:
        """Give FOO_API_KEY a new password in the vault; returns the updated expected values."""
        account = self._account
        if account is None:
            raise ServerError("provision() must run before rotate_password()")
        new = f"rotated {secrets.token_urlsafe(18)}"
        self._call("PUT", f"/api/ciphers/{account.foo_id}", token=account.token,
                   body=_cipher(account.user_key, "FOO_API_KEY", login={"password": new}))
        return {**account.expected, "FOO_API_KEY": new}
