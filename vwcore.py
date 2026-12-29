"""Vaultwarden seat client: token grant, /api/sync, and strict client-side decryption.

Security posture (v0.2.0):
- Every encrypted field is decrypted with the right key (personal -> user key, org -> org key,
  item key when present, falling back to the org/user key when ``key`` is NULL).
- A value that is not an EncString, fails its MAC, is not UTF-8, or decrypts to something that
  still looks like an EncString raises :class:`DecryptError`. Ciphertext is never passed through.
- Error text names the cipher id and field only, never a value. Nothing here logs.
- HTTP goes through urllib in-process with proxies disabled (no secret in a child argv).
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import math
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

# "<type>.<b64>[|<b64>...]" — the Bitwarden EncString shape.
_ENC_RE = re.compile(r"^[0-9]\.[A-Za-z0-9+/]+={0,2}(\|[A-Za-z0-9+/]+={0,2}){0,2}$")


class VaultError(Exception):
    """Base error. ``kind`` is one of: config, auth, network, timeout, rate_limited, decrypt, shape."""

    kind = "shape"

    def __init__(self, message: str, kind: Optional[str] = None, http_code: int = 0):
        super().__init__(message)
        if kind:
            self.kind = kind
        self.http_code = http_code


class DecryptError(VaultError):
    kind = "decrypt"


def looks_encrypted(value: Any) -> bool:
    return isinstance(value, str) and bool(_ENC_RE.match(value.strip()))


# --- primitives ----------------------------------------------------------------
def _crypto():
    from cryptography.hazmat.primitives import hashes, padding as sympad, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asympad
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return hashes, sympad, serialization, asympad, Cipher, algorithms, modes


def dec2_bytes(enc: str, key: bytes) -> bytes:
    """AesCbc256_HmacSha256_B64 (type 2). Raises ValueError on any defect."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 64:
        raise ValueError("key must be 64 bytes")
    t, _, rest = enc.strip().partition(".")
    if t != "2":
        raise ValueError(f"unsupported symmetric enc type {t!r}")
    parts = rest.split("|")
    if len(parts) != 3:
        raise ValueError("type 2 needs iv|ct|mac")
    iv, ct, mac = (base64.b64decode(p, validate=True) for p in parts)
    if len(iv) != 16 or not ct or len(ct) % 16:
        raise ValueError("bad iv/ct length")
    exp = hmac.new(bytes(key[32:]), iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(exp, mac):
        raise ValueError("bad mac")
    _, sympad, _, _, Cipher, algorithms, modes = _crypto()
    d = Cipher(algorithms.AES(bytes(key[:32])), modes.CBC(iv)).decryptor()
    padded = d.update(ct) + d.finalize()
    u = sympad.PKCS7(128).unpadder()
    return u.update(padded) + u.finalize()


def dec_rsa(enc: str, priv) -> bytes:
    """RSA EncStrings: 3/5 = OAEP-SHA256, 4/6 = OAEP-SHA1 (the |mac suffix of 5/6 is not used)."""
    hashes, _, _, asympad, _, _, _ = _crypto()
    t, _, rest = enc.strip().partition(".")
    if t in ("4", "6"):
        h = hashes.SHA1()
    elif t in ("3", "5"):
        h = hashes.SHA256()
    else:
        raise ValueError(f"unsupported rsa enc type {t!r}")
    ct = base64.b64decode(rest.split("|")[0], validate=True)
    return priv.decrypt(ct, asympad.OAEP(mgf=asympad.MGF1(h), algorithm=h, label=None))


def decrypt_key(enc: Any, key: bytes, where: str) -> bytes:
    if not looks_encrypted(enc):
        raise DecryptError(f"{where}: key is not an encrypted value")
    try:
        out = dec2_bytes(enc, key)
    except Exception:
        raise DecryptError(f"{where}: key failed to decrypt") from None
    if len(out) != 64:
        raise DecryptError(f"{where}: key has wrong length")
    return out


def decrypt_text(enc: Any, key: bytes, where: str) -> str:
    """Strict: EncString in, plaintext out, or DecryptError. Never returns ciphertext."""
    if not looks_encrypted(enc):
        raise DecryptError(f"{where}: not an encrypted value (refusing to pass it through)")
    try:
        raw = dec2_bytes(enc, key)
    except Exception:
        raise DecryptError(f"{where}: failed to decrypt") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DecryptError(f"{where}: decrypted bytes are not UTF-8") from None
    if looks_encrypted(text):
        raise DecryptError(f"{where}: decrypted to ciphertext")
    return text


def assert_plaintext(value: Any, where: str) -> str:
    """Gate for every value leaving this plugin (fresh, cached or stale)."""
    if not isinstance(value, str):
        raise DecryptError(f"{where}: value is not text")
    if looks_encrypted(value):
        raise DecryptError(f"{where}: value is ciphertext")
    return value


# --- keyring -------------------------------------------------------------------
class Keyring:
    def __init__(self, user_key: bytes, profile: dict):
        if not isinstance(user_key, (bytes, bytearray)) or len(user_key) != 64:
            raise VaultError("seat user key must decode to 64 bytes", "config")
        self._user_key = bytes(user_key)
        self._org_keys: dict[str, bytes] = {}
        orgs = [o for o in (profile.get("organizations") or []) if o.get("key")]
        if orgs:
            pk = profile.get("privateKey")
            if not isinstance(pk, str) or not looks_encrypted(pk):
                raise VaultError("seat has organizations but no private key", "auth")
            try:
                der = dec2_bytes(pk, self._user_key)
            except Exception:
                raise VaultError("seat private key does not decrypt with the seat user key "
                                 "(wrong VW_<SEAT>_USER_KEY?)", "auth") from None
            _, _, serialization, _, _, _, _ = _crypto()
            priv = serialization.load_der_private_key(der, password=None)
            for o in orgs:
                try:
                    k = dec_rsa(o["key"], priv)
                except Exception:
                    raise VaultError(f"org {o.get('id')}: membership key does not decrypt", "auth") from None
                if len(k) != 64:
                    raise VaultError(f"org {o.get('id')}: org key has wrong length", "auth")
                self._org_keys[o["id"]] = k

    @property
    def org_ids(self):
        return frozenset(self._org_keys)

    def org_key(self, org_id: str) -> bytes:
        try:
            return self._org_keys[org_id]
        except KeyError:
            raise DecryptError(f"org {org_id}: no org key for this seat") from None

    def cipher_key(self, cipher: dict) -> bytes:
        cid = cipher.get("id")
        org = cipher.get("organizationId")
        base = self.org_key(org) if org else self._user_key
        if cipher.get("key"):
            return decrypt_key(cipher["key"], base, f"cipher {cid}.key")
        return base  # key NULL -> org (or user) key


def _opt(enc: Any, key: bytes, where: str) -> Optional[str]:
    return None if enc in (None, "") else decrypt_text(enc, key, where)


def decrypt_cipher(cipher: dict, keyring: Keyring) -> dict:
    """Decrypt every encrypted field of one cipher strictly. Returns a plain dict."""
    cid = cipher.get("id")
    k = keyring.cipher_key(cipher)
    out: dict[str, Any] = {
        "id": cid, "type": cipher.get("type"), "organizationId": cipher.get("organizationId"),
        "collectionIds": list(cipher.get("collectionIds") or []),
        "creationDate": cipher.get("creationDate") or "", "revisionDate": cipher.get("revisionDate") or "",
        "deletedDate": cipher.get("deletedDate"),
        "name": decrypt_text(cipher.get("name"), k, f"cipher {cid}.name"),
        "notes": _opt(cipher.get("notes"), k, f"cipher {cid}.notes"),
        "login": None, "fields": [],
    }
    login = cipher.get("login")
    if isinstance(login, dict):
        uris = []
        for i, u in enumerate(login.get("uris") or []):
            uri = _opt(u.get("uri"), k, f"cipher {cid}.login.uris[{i}]")
            if uri is not None:
                uris.append({"uri": uri, "match": u.get("match")})
        out["login"] = {
            "username": _opt(login.get("username"), k, f"cipher {cid}.login.username"),
            "password": _opt(login.get("password"), k, f"cipher {cid}.login.password"),
            "totp": _opt(login.get("totp"), k, f"cipher {cid}.login.totp"),
            "uris": uris,
        }
    for i, f in enumerate(cipher.get("fields") or []):
        out["fields"].append({
            "name": _opt(f.get("name"), k, f"cipher {cid}.fields[{i}].name"),
            "value": _opt(f.get("value"), k, f"cipher {cid}.fields[{i}].value"),
            "type": f.get("type"),
        })
    return out


# --- seat config ----------------------------------------------------------------
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def validate_server_url(url: str) -> str:
    import ipaddress
    candidate = (url or "").strip()
    if not candidate:
        raise ValueError("vaultwarden server url is empty")
    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError as exc:
        raise ValueError(f"vaultwarden server {candidate!r} is not a valid URL: {exc}") from exc
    if parts.scheme not in ("https", "http"):
        raise ValueError(f"vaultwarden server {candidate!r} must be an https:// URL")
    if not parts.hostname:
        raise ValueError(f"vaultwarden server {candidate!r} has no host")
    if parts.username or parts.password:
        raise ValueError("vaultwarden server must not embed credentials (user:pass@host)")
    if parts.scheme == "http":
        host = parts.hostname.lower()
        allowed = host in _LOOPBACK
        if not allowed:
            try:
                ip = ipaddress.ip_address(host)
                allowed = ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10")
            except ValueError:
                allowed = host.endswith(".ts.net") or host.endswith(".local")
        if not allowed:
            raise ValueError(f"vaultwarden server {candidate!r} uses plaintext http:// outside "
                             "loopback/tailnet/private ranges — the token would cross the network unencrypted")
    return candidate


def env_file_get(home_path: Path, key: str) -> str:
    try:
        for line in (Path(home_path) / ".env").read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def seat_row(home_path: Path, seat: str, map_path: str):
    if map_path:
        paths = [Path(map_path).expanduser()]
    else:  # home_path is normally ~/.hermes itself; the nested path came first in older versions
        paths = [Path(home_path) / ".hermes" / "vaultwarden-agents.map", Path(home_path) / "vaultwarden-agents.map"]
    for p in paths:
        try:
            for line in p.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [x.strip() for x in line.split("|")]
                if parts[0] == seat:
                    return {"url": parts[1] if len(parts) > 1 else "", "account": parts[2] if len(parts) > 2 else ""}
        except OSError:
            pass
    return None


def seat_name(cfg: dict) -> str:
    return str(cfg.get("seat", "") or "").strip()


def seat_env_names(seat: str) -> tuple[str, str, str]:
    """The .env names a seat's client id, client secret and user key are read from (case kept)."""
    return f"VW_{seat}_CLIENT_ID", f"VW_{seat}_CLIENT_SECRET", f"VW_{seat}_USER_KEY"


DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 3600.0


def timeout_seconds(cfg: dict) -> float:
    """The ``timeout_seconds`` setting: 30 unless it is a finite number above zero, never above 3600."""
    raw = cfg.get("timeout_seconds")
    try:
        value = float(raw)
    except OverflowError:  # an int too large for a float
        return MAX_TIMEOUT if raw > 0 else DEFAULT_TIMEOUT
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT
    if isinstance(raw, bool) or not math.isfinite(value) or value <= 0:
        return DEFAULT_TIMEOUT
    return min(value, MAX_TIMEOUT)


@dataclass(frozen=True)
class Seat:
    name: str
    server: str
    client_id: str
    client_secret: str
    user_key: bytes
    timeout: float = DEFAULT_TIMEOUT

    def __repr__(self) -> str:  # never show secrets
        return f"Seat(name={self.name!r}, server={self.server!r})"


def resolve_seat(cfg: dict, home_path: Path) -> Seat:
    seat = seat_name(cfg)
    id_var, secret_var, key_var = seat_env_names(seat)
    server = str(cfg.get("server", "") or "").strip()
    cid = str(cfg.get("client_id", "") or "").strip()
    csec = str(cfg.get("client_secret", "") or "").strip()
    map_path = str(cfg.get("seat_map", "") or "").strip()
    row = seat_row(home_path, seat, map_path) if seat else None
    if seat:
        cid = cid or env_file_get(home_path, id_var)
        csec = csec or env_file_get(home_path, secret_var)
    if row:
        server = server or row["url"]
    if not seat and not (cid and csec):
        raise VaultError("secrets.vaultwarden.enabled is true but no seat or client credentials are configured.",
                         "config")
    if not cid or not csec:
        raise VaultError(f"seat {seat}: {id_var} / {secret_var} missing from .env", "config")
    if not server:
        raise VaultError("secrets.vaultwarden has no server url (set server or a seat_map row).", "config")
    try:
        server = validate_server_url(server)
    except ValueError as exc:
        raise VaultError(str(exc), "config") from None
    uk_b64 = env_file_get(home_path, key_var) if seat else ""
    if not uk_b64:
        raise VaultError(f"seat {seat or '(direct)'}: {key_var} missing from .env — v0.2.0 decrypts "
                         "client-side and needs the seat's 64-byte user key", "config")
    try:
        uk = base64.b64decode(uk_b64, validate=True)
    except Exception:
        raise VaultError(f"seat {seat}: {key_var} is not valid base64", "config") from None
    if len(uk) != 64:
        raise VaultError(f"seat {seat}: {key_var} must decode to 64 bytes", "config")
    return Seat(seat, server.rstrip("/"), cid, csec, uk, timeout_seconds(cfg))


# --- transport ------------------------------------------------------------------
# A transport is ``fn(method, url, headers, body_bytes, timeout) -> (status:int, body:str)``.
Transport = Callable[[str, str, dict, Optional[bytes], float], "tuple[int, str]"]


def urllib_transport(method, url, headers, body, timeout):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            text = e.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        return e.code, text
    except (socket.timeout, TimeoutError):
        raise VaultError(f"{method} {urllib.parse.urlsplit(url).path} timed out", "timeout") from None
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), (socket.timeout, TimeoutError)):
            raise VaultError(f"{method} {urllib.parse.urlsplit(url).path} timed out", "timeout") from None
        raise VaultError(f"{method} {urllib.parse.urlsplit(url).path}: {type(e.reason).__name__}",
                         "network") from None
    except (OSError, http.client.HTTPException) as e:  # the connection broke after it was opened
        raise VaultError(f"{method} {urllib.parse.urlsplit(url).path}: {type(e).__name__}", "network") from None


# Vaultwarden >= 1.38 rejects every login without a ``Bitwarden-Client-Version`` header (400
# version_header_missing) and parses it as semver; accounts on V2 encryption need >= 2026.10.1.
# Sent on every request so token grant and sync behave like an official client of this version.
CLIENT_VERSION = "2026.11.0"


def _status_kind(code: int) -> str:
    if code in (400, 401, 403):
        return "auth"
    if code == 429:
        return "rate_limited"
    if code == 0 or 500 <= code <= 599:
        return "network"
    return "shape"


def _device_id(seat: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"hermes-vaultwarden-secrets.{seat or 'direct'}"))


def fetch_sync(seat: Seat, transport: Optional[Transport] = None, retries: int = 2,
               sleep: Optional[Callable[[float], None]] = None) -> dict:
    """Token grant + /api/sync. Returns the sync JSON (still encrypted).

    ``seat.timeout`` covers everything together: DNS, both requests, 429 retries and body reads. A socket
    timeout cannot do that (it restarts with every byte), so the exchange runs in a daemon thread that is
    abandoned at the deadline; only the one-shot future connects it to the caller.
    """
    deadline = time.monotonic() + seat.timeout
    outcome: concurrent.futures.Future = concurrent.futures.Future()

    def run():
        try:
            outcome.set_result(_exchange(seat, transport or urllib_transport, retries, sleep or time.sleep, deadline))
        except Exception as exc:  # re-raised in the caller by outcome.result()
            outcome.set_exception(exc)

    threading.Thread(target=run, name="vaultwarden-fetch", daemon=True).start()
    try:
        return outcome.result(timeout=seat.timeout)
    except concurrent.futures.TimeoutError:
        raise VaultError(f"no complete answer from the server within {seat.timeout:g}s", "timeout") from None


def _exchange(seat: Seat, transport: Transport, retries: int, sleep: Callable[[float], None],
              deadline: float) -> dict:
    def call(method, path, headers, body):
        code, text = 0, ""
        headers = {**headers, "Bitwarden-Client-Version": CLIENT_VERSION}
        for attempt in range(retries + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise VaultError(f"no time left for {method} {path.split('?')[0]}", "timeout")
            code, text = transport(method, seat.server + path, headers, body, remaining)
            if code != 429 or attempt >= retries:
                break
            m = re.search(r"try again in (\d+)\s*s", text, re.IGNORECASE)
            delay = min(float(m.group(1)) + 0.5, 5.0) if m else 1.0
            if time.monotonic() + delay >= deadline:
                break  # report the 429 now instead of sleeping into a timeout
            sleep(delay)
        return code, text

    form = urllib.parse.urlencode({
        "grant_type": "client_credentials", "scope": "api",
        "client_id": seat.client_id, "client_secret": seat.client_secret,
        "deviceType": "14", "deviceIdentifier": _device_id(seat.name), "deviceName": "hermes-vaultwarden-secrets",
    }).encode()
    code, text = call("POST", "/identity/connect/token",
                      {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, form)
    del form
    if code != 200:
        raise VaultError(f"token grant http {code}", _status_kind(code), code)
    try:
        tok = json.loads(text)["access_token"]
    except (ValueError, KeyError, TypeError):
        raise VaultError("token grant response unusable", "auth", code) from None
    code, text = call("GET", "/api/sync?excludeDomains=true",
                      {"Authorization": "Bearer " + tok, "Accept": "application/json"}, None)
    del tok
    if code != 200:
        raise VaultError(f"sync http {code}", _status_kind(code), code)
    try:
        sync = json.loads(text)
    except ValueError:
        raise VaultError("sync response is not JSON", "shape", code) from None
    if not isinstance(sync, dict) or not isinstance(sync.get("profile"), dict) \
            or not isinstance(sync.get("ciphers"), list):
        raise VaultError("sync response missing profile/ciphers", "shape", code)
    return sync


def decrypt_vault(sync: dict, user_key: bytes) -> list[dict]:
    """Decrypt every live (not deleted) cipher in a sync payload. Any failure raises."""
    kr = Keyring(user_key, sync["profile"])
    return [decrypt_cipher(c, kr) for c in sync["ciphers"] if not c.get("deletedDate")]
