"""Vaultwarden secret source — self-hosted replacement for the bundled
Bitwarden Secrets Manager source.

Resolves environment variables from a seat's Vaultwarden vault at process
startup. Mirrors the bundled `bitwarden` source's posture (override-by-default,
disk cache, fail-open) but speaks the Vaultwarden vault API instead of BSM, so
a self-hosted estate needs no cloud account and no Enterprise license.

Config (secrets.vaultwarden):
  enabled: true
  seat: HNIC                  # seat name; resolved via seat_map or direct creds
  seat_map: ~/.hermes/vaultwarden-agents.map   # seat | url | account
  server: http://...          # overrides seat_map url when set
  client_id / client_secret:  # direct creds; else VW_<SEAT>_CLIENT_ID/_SECRET from .env
  override_existing: true     # default true, like the bundled bitwarden source
  cache_ttl_seconds: 300      # plaintext disk cache fallback
  env:                        # optional mapped refs: VAR: "cipher" or "cipher/field"
  timeout_seconds: 30

Bulk shape: every cipher in the seat's vault becomes an env var named after the
cipher; its value is login.password, else the first custom field, else notes.
Mapped refs (env:) win over bulk claims for the same var.
"""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
    run_secret_cli,
)


def _env_file_get(home_path: Path, key: str) -> str:
    try:
        for line in (home_path / ".env").read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def _seat_row(home_path: Path, seat: str, map_path: str) -> dict | None:
    p = Path(map_path).expanduser() if map_path else home_path / ".hermes" / "vaultwarden-agents.map"
    try:
        for line in p.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [x.strip() for x in line.split("|")]
            if parts[0] == seat:
                return {"url": parts[1], "account": parts[2] if len(parts) > 2 else ""}
    except OSError:
        pass
    return None


class VaultwardenSource(SecretSource):
    name = "vaultwarden"
    label = "Vaultwarden (self-hosted)"
    shape = "bulk"
    scheme = "vw"

    # --- hooks -------------------------------------------------------------
    def override_existing(self, cfg: dict) -> bool:
        return bool(cfg.get("override_existing", True))

    def fetch_timeout_seconds(self, cfg: dict) -> float:
        return float(cfg.get("timeout_seconds", 30))

    def protected_env_vars(self, cfg: dict):
        seat = str(cfg.get("seat", "")).upper()
        names = {f"VW_{seat}_CLIENT_ID", f"VW_{seat}_CLIENT_SECRET"} if seat else set()
        return frozenset(names)

    def remediation(self, kind, cfg):
        if kind == ErrorKind.NOT_CONFIGURED:
            return "Set secrets.vaultwarden.seat (or client_id/client_secret) and ensure VW_<SEAT>_CLIENT_ID/_CLIENT_SECRET are in ~/.hermes/.env."
        if kind == ErrorKind.AUTH_FAILED:
            return "Check the seat's client credentials; rotate with: vaultwarden web vault > account settings > security > API key."
        if kind == ErrorKind.NETWORK:
            return "Vaultwarden unreachable — check secrets.vaultwarden.server / seat_map url and that the container is up."
        return ""

    # --- fetch -------------------------------------------------------------
    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        result = FetchResult()
        seat = str(cfg.get("seat", "")).strip()
        server = str(cfg.get("server", "")).strip()
        cid = str(cfg.get("client_id", "")).strip()
        csec = str(cfg.get("client_secret", "")).strip()
        map_path = str(cfg.get("seat_map", "")).strip()

        if not cid or not csec:
            row = _seat_row(home_path, seat, map_path) if seat else None
            if row:
                server = server or row["url"]
                cid = cid or _env_file_get(home_path, f"VW_{seat}_CLIENT_ID")
                csec = csec or _env_file_get(home_path, f"VW_{seat}_CLIENT_SECRET")
        if not seat and not (cid and csec):
            result.error = "secrets.vaultwarden.enabled is true but no seat or client credentials are configured."
            result.error_kind = ErrorKind.NOT_CONFIGURED
            return result
        if not server:
            result.error = "secrets.vaultwarden has no server url (set server or a seat_map row)."
            result.error_kind = ErrorKind.NOT_CONFIGURED
            return result

        cache = Path(cfg.get("cache_path", str(home_path / ".cache" / "vaultwarden-secrets.json")))
        ttl = float(cfg.get("cache_ttl_seconds", 300))

        try:
            tok = self._token(server, cid, csec, result)
            if result.error:
                return result
            ciphers = self._ciphers(server, tok, result)
            if result.error:
                return self._fall_back(cache, ttl, result)
        except RuntimeError as exc:
            result.error = str(exc)
            result.error_kind = ErrorKind.BINARY_MISSING if "not found" in str(exc) else ErrorKind.NETWORK
            return self._fall_back(cache, ttl, result)

        secrets = {}
        for c in ciphers:
            name = c.get("name")
            if not name:
                continue
            login = c.get("login") or {}
            val = login.get("password") or ""
            if not val:
                for f in c.get("fields") or []:
                    if f.get("value"):
                        val = f["value"]
                        break
            if not val:
                val = c.get("notes") or ""
            if val:
                secrets[name] = val
        for var, ref in (cfg.get("env") or {}).items():
            cipher, _, field = str(ref).partition("/")
            for c in ciphers:
                if c.get("name") == cipher:
                    login = c.get("login") or {}
                    val = (login.get(field) if field else login.get("password")) or ""
                    if not val:
                        for f in c.get("fields") or []:
                            if field and (f.get("name") == field or f.get("type") == field):
                                val = f.get("value") or ""
                                break
                    if val:
                        secrets[var] = val
                    break
        result.secrets = secrets
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps({"at": time.time(), "secrets": secrets}))
            os.chmod(cache, 0o600)
        except OSError:
            pass
        return result

    # --- helpers -----------------------------------------------------------
    def _token(self, server, cid, csec, result) -> str:
        form = (f"grant_type=client_credentials&client_id={cid}&client_secret={csec}"
                f"&scope=api&device_identifier=hermes-secrets&device_name=hermes&device_type=0")
        try:
            proc = run_secret_cli(
                ["curl", "-s", "-m", "20", "-X", "POST",
                 "-H", "Content-Type: application/x-www-form-urlencoded",
                 "-d", form, server.rstrip("/") + "/identity/connect/token"],
                allow_env=["PATH"], timeout=25)
        except RuntimeError as exc:
            result.error = str(exc)
            result.error_kind = ErrorKind.BINARY_MISSING
            return ""
        if proc.returncode != 0:
            result.error = f"token grant exited {proc.returncode}: {proc.stderr[:200]}"
            result.error_kind = ErrorKind.NETWORK
            return ""
        try:
            tok = json.loads(proc.stdout)["access_token"]
        except (ValueError, KeyError):
            result.error = f"token grant response unusable: {proc.stdout[:160]}"
            result.error_kind = ErrorKind.AUTH_FAILED
            return ""
        return tok

    def _ciphers(self, server, tok, result) -> list:
        try:
            proc = run_secret_cli(
                ["curl", "-s", "-m", "20", "-H", f"Authorization: Bearer {tok}",
                 server.rstrip("/") + "/api/ciphers"],
                allow_env=["PATH"], timeout=25)
        except RuntimeError as exc:
            result.error = str(exc)
            result.error_kind = ErrorKind.NETWORK
            return []
        if proc.returncode != 0:
            result.error = f"ciphers fetch exited {proc.returncode}: {proc.stderr[:200]}"
            result.error_kind = ErrorKind.NETWORK
            return []
        try:
            return json.loads(proc.stdout)["data"]
        except (ValueError, KeyError):
            result.error = f"ciphers response unusable: {proc.stdout[:160]}"
            result.error_kind = ErrorKind.AUTH_FAILED
            return []

    def _fall_back(self, cache: Path, ttl: float, result: FetchResult) -> FetchResult:
        try:
            blob = json.loads(cache.read_text())
            if time.time() - float(blob.get("at", 0)) <= ttl:
                result.secrets = blob.get("secrets") or {}
                result.error = (result.error or "") + " (served from disk cache)"
                result.error_kind = None
                return result
        except (OSError, ValueError):
            pass
        return result


def register(ctx):
    ctx.register_secret_source(VaultwardenSource())