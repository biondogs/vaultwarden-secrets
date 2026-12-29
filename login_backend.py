"""browser_vault LoginBackend over a Vaultwarden seat.

Registered with ``ctx.register_login_backend``; the core turns it on per profile with
``vault.vaultwarden.enabled: true`` and wraps it in ``PluginLoginBackend``. Seat settings
come from ``secrets.vaultwarden`` (same seat as the secret source), read lazily from the
active profile on every call, with ``vault.vaultwarden.{seat,seat_map,server,timeout_seconds}``
overriding.

- list_items / get_meta: metadata only (decrypted name, username, origins, has_otp).
- resolve_password / resolve_otp: one value, server-side, for the fill path only.
- Every field is decrypted strictly (vwcore); a decrypt failure raises — never ciphertext,
  never an empty "not found" that hides a broken item.
- No disk cache. The encrypted sync payload is kept in memory for ``_TTL`` seconds.
- Nothing is logged except counts.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultItemMeta, normalize_origin, normalize_otp_secret, totp_now

from . import vwcore

logger = logging.getLogger(__name__)

_TTL = 60.0
_HOSTLIKE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:[0-9]+)?(/.*)?$")
_VAULT_OVERRIDES = ("seat", "seat_map", "server", "timeout_seconds")


class BackendError(RuntimeError):
    """Fixed-text failure (the core wrapper replaces it again; still never carries a value)."""


def _default_cfg_loader():
    from hermes_cli.config import load_config_readonly
    from hermes_constants import get_hermes_home
    cfg = load_config_readonly() or {}
    return cfg, Path(get_hermes_home())


class VaultwardenLoginBackend(LoginBackend):
    name = "vaultwarden"
    prefix = "vaultwarden:"
    display_name = "Vaultwarden (self-hosted)"
    needs_unlock = False

    def __init__(self, source=None, cfg_loader: Optional[Callable] = None, transport=None):
        self._source = source
        self._cfg_loader = cfg_loader or _default_cfg_loader
        self._transport = transport
        self._lock = threading.Lock()
        self._cache: dict = {}  # seat-key -> (at, sync)

    # --- config / data ---------------------------------------------------------------
    def _seat(self) -> vwcore.Seat:
        cfg, home = self._cfg_loader()
        sec = ((cfg.get("secrets") or {}).get("vaultwarden") or {})
        sec = dict(sec) if isinstance(sec, dict) else {}
        if self._source is not None:
            sec = self._source._effective(sec)
        vsec = ((cfg.get("vault") or {}).get("vaultwarden") or {})
        if isinstance(vsec, dict):
            sec.update({k: vsec[k] for k in _VAULT_OVERRIDES if vsec.get(k) not in (None, "")})
        try:
            return vwcore.resolve_seat(sec, home)
        except vwcore.VaultError as exc:
            raise BackendError(f"vaultwarden login backend not configured: {exc}") from None

    def _logins(self) -> list[dict]:
        """Decrypted login ciphers (type 1, not deleted) for the configured seat."""
        seat = self._seat()
        key = (seat.server, seat.name, seat.client_id)
        with self._lock:
            hit = self._cache.get(key)
            if hit and time.monotonic() - hit[0] <= _TTL:
                sync = hit[1]
            else:
                try:
                    sync = vwcore.fetch_sync(seat, self._transport)
                except vwcore.VaultError as exc:
                    raise BackendError(f"vaultwarden fetch failed ({exc.kind})") from None
                self._cache = {key: (time.monotonic(), sync)}
        try:
            kr = vwcore.Keyring(seat.user_key, sync["profile"])
            return [vwcore.decrypt_cipher(c, kr) for c in sync["ciphers"]
                    if c.get("type") == 1 and not c.get("deletedDate")]
        except vwcore.VaultError as exc:
            # The message names cipher id + field only.
            raise BackendError(f"vaultwarden decrypt failed: {exc}") from None

    def invalidate(self):
        with self._lock:
            self._cache = {}

    @staticmethod
    def _origins(login: dict) -> tuple:
        origins: list[str] = []
        for u in login.get("uris") or []:
            if u.get("match") == 5:  # "Never": not a fill target
                continue
            raw = str(u.get("uri") or "").strip()
            if raw and "://" not in raw and _HOSTLIKE.match(raw):
                raw = "https://" + raw  # Bitwarden clients treat a bare host as https
            try:
                o = normalize_origin(raw)
            except Exception:
                continue
            if o and o not in origins:
                origins.append(o)
        if not origins:
            return ()
        web = tuple(o for o in origins if o.startswith(("http://", "https://")))
        return web or (origins[0],)

    def _meta(self, c: dict) -> Optional[VaultItemMeta]:
        login = c.get("login") or {}
        origins = self._origins(login)
        if not origins:
            return None
        username = (login.get("username") or "").strip() or None
        return VaultItemMeta(
            id=f"{self.prefix}{c['id']}", kind="login", label=c.get("name") or origins[0],
            origin=origins[0], created_at=str(c.get("creationDate") or ""),
            identifier_type="username" if username else None, identifier=username,
            has_otp=bool(login.get("totp")), allowed_origins=tuple(origins))

    def _find(self, handle: str) -> dict:
        if not isinstance(handle, str) or not handle.startswith(self.prefix):
            raise BackendError("handle outside the vaultwarden namespace")
        cid = handle[len(self.prefix):]
        for c in self._logins():
            if c["id"] == cid:
                return c
        raise BackendError("vaultwarden login not found for this seat")

    # --- LoginBackend ------------------------------------------------------------------
    def list_items(self) -> list[VaultItemMeta]:
        out = [m for m in (self._meta(c) for c in self._logins()) if m is not None]
        logger.debug("vaultwarden login backend: %d fillable logins", len(out))
        return out

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        try:
            c = self._find(handle)
        except BackendError as exc:
            if "not found" in str(exc) or "outside" in str(exc):
                return None
            raise
        return self._meta(c)

    def match_url(self, url: str) -> list[VaultItemMeta]:
        """Logins bound to the exact origin of ``url`` (no subdomain inference, like the core)."""
        try:
            origin = normalize_origin(url)
        except Exception:
            return []
        return [m for m in self.list_items() if origin in m.allowed_origins]

    def resolve_password(self, handle: str) -> str:
        pw = (self._find(handle).get("login") or {}).get("password")
        if not pw:
            raise BackendError("vaultwarden login has no password")
        return vwcore.assert_plaintext(pw, "password")

    def resolve_otp(self, handle: str) -> Optional[str]:
        seed = (self._find(handle).get("login") or {}).get("totp")
        if not seed:
            return None
        vwcore.assert_plaintext(seed, "totp")
        try:
            return totp_now(normalize_otp_secret(seed))
        except Exception:
            raise BackendError("vaultwarden TOTP seed is not a supported authenticator key") from None
