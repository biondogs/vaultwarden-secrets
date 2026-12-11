"""Vaultwarden secret source — self-hosted replacement for the bundled
Bitwarden Secrets Manager source.

Resolves environment variables from a seat's Vaultwarden vault at process
startup. Mirrors the bundled `bitwarden` source's posture in full —
override-by-default, fresh + stale disk cache, rate-limit retry with backoff,
status-classified errors, fail-open startup, protected bootstrap vars,
remediation hints — but speaks the Vaultwarden vault API instead of BSM, so a
self-hosted estate needs no cloud account and no Enterprise license. Adds two
things BSM does not have: seat enforcement (a seat reads only its own vault)
and mapped refs (`env:` map, like the 1Password source).

Config (secrets.vaultwarden):
  enabled: true
  seat: HNIC                  # seat name; resolved via seat_map or direct creds
  seat_map: ~/.hermes/vaultwarden-agents.map   # seat | url | account
  server: http://...          # overrides seat_map url when set
  client_id / client_secret:  # direct creds; else VW_<SEAT>_CLIENT_ID/_SECRET from .env
  override_existing: true     # default true, like the bundled bitwarden source
  cache_ttl_seconds: 300      # fresh disk+memory cache TTL; 0 disables fresh reuse
  cache_max_stale_seconds: 86400  # stale last-good window for transport failures
  env:                        # optional mapped refs: VAR: "cipher" or "cipher/field"
  timeout_seconds: 30

Bulk shape: every cipher in the seat's vault becomes an env var named after the
cipher; its value is login.password, else the first custom field, else notes.
Mapped refs (env:) win over bulk claims for the same var.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.parse
from pathlib import Path

from agent.secret_sources.base import (
    ErrorKind,
    FetchResult,
    SecretSource,
    classify_cli_error,
    coerce_float,
    is_valid_env_name,
    run_secret_cli,
)

# Rate-limit retry, mirroring the bundled bitwarden source (#126831 posture).
_RATE_LIMIT_RETRIES = 2
_RETRY_AFTER_RE = re.compile(r"try again in (\d+)\s*s", re.IGNORECASE)
_RETRY_MAX_DELAY = 5.0
_CURL_TIMEOUT = 25

# Plaintext http is tolerated for loopback and the tailnet/CGNAT + private
# ranges (a self-hosted vault behind Tailscale or a LAN has no public hop to
# sniff); everything else must be https, like validate_server_url in bitwarden.py.
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def validate_server_url(url: str) -> str:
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


def _env_file_get(home_path: Path, key: str) -> str:
    try:
        for line in (home_path / ".env").read_text().splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def _seat_row(home_path: Path, seat: str, map_path: str):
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


def _classify(http_code, body: str) -> ErrorKind:
    """Status-first classification, mirroring bitwarden.py's status rules."""
    try:
        code = int(http_code)
    except (TypeError, ValueError):
        code = 0
    if code == 0:
        return ErrorKind.NETWORK  # curl transport failure (refused/unreachable)
    if code in (400, 401, 403):
        return ErrorKind.AUTH_FAILED
    if code == 429:
        return ErrorKind.RATE_LIMITED
    if 500 <= code <= 599:
        return ErrorKind.NETWORK
    return classify_cli_error(body, (
        (ErrorKind.BINARY_MISSING, ("not found", "failed to invoke")),
        (ErrorKind.AUTH_FAILED, ("unauthorized", "invalid")),
        (ErrorKind.RATE_LIMITED, ("too many", "rate limit")),
        (ErrorKind.TIMEOUT, ("timed out",)),
        (ErrorKind.NETWORK, ("network", "connection", "resolve", "dns")),
    ))


class VaultwardenSource(SecretSource):
    name = "vaultwarden"
    label = "Vaultwarden (self-hosted)"
    shape = "bulk"
    scheme = "vw"
    override_existing_default = True

    _AUTH_HINT = ("Rotate the seat's API key: Vaultwarden web vault > account settings > "
                  "security > API key, then update VW_<SEAT>_CLIENT_SECRET in ~/.hermes/.env.")
    remediation_hints = {ErrorKind.AUTH_FAILED: _AUTH_HINT, ErrorKind.AUTH_EXPIRED: _AUTH_HINT}

    # Keys the webapp settings form (plugin.yaml config_schema -> plugins.entries
    # .<id>.settings) can write; merged over the secrets.<name> section by _effective.
    _SCHEMA_KEYS = frozenset({
        "seat", "seat_map", "server", "client_id", "client_secret",
        "cache_ttl_seconds", "cache_max_stale_seconds", "override_existing",
        "env", "timeout_seconds",
    })

    def __init__(self, ctx=None):
        self._ctx = ctx

    def _effective(self, cfg: dict) -> dict:
        """secrets.<name> section merged with the webapp settings form values
        (ctx.get_config reads plugins.entries.<id>.settings); form wins where set."""
        cfg = cfg if isinstance(cfg, dict) else {}
        if self._ctx is None:
            return cfg
        merged = dict(cfg)
        for key in self._SCHEMA_KEYS:
            try:
                val = self._ctx.get_config(key)
            except Exception:
                val = None
            if val is not None:
                merged[key] = val
        return merged

    def is_enabled(self, cfg: dict) -> bool:
        return bool(self._effective(cfg).get("enabled"))

    def override_existing(self, cfg: dict) -> bool:
        return bool(self._effective(cfg).get("override_existing", True))

    def fetch_timeout_seconds(self, cfg: dict) -> float:
        return float(self._effective(cfg).get("timeout_seconds", 30))

    def protected_env_vars(self, cfg: dict):
        seat = str(self._effective(cfg).get("seat", "")).upper()
        if not seat:
            return frozenset()
        return frozenset({f"VW_{seat}_CLIENT_ID", f"VW_{seat}_CLIENT_SECRET"})

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "seat": {"description": "Seat name resolved via seat_map", "default": ""},
            "seat_map": {"description": "Seat map file (seat | url | account)",
                         "default": "~/.hermes/vaultwarden-agents.map"},
            "server": {"description": "Vaultwarden base url (overrides seat_map)", "default": ""},
            "client_id": {"description": "Direct client id (else VW_<SEAT>_CLIENT_ID)", "default": ""},
            "client_secret": {"description": "Direct client secret (else VW_<SEAT>_CLIENT_SECRET)", "default": ""},
            "cache_ttl_seconds": {"description": "Fresh disk+memory cache TTL; 0 disables", "default": 300},
            "cache_max_stale_seconds": {"description": "Stale last-good window on transport failure", "default": 86400},
            "override_existing": {"description": "Vault values overwrite .env/shell values", "default": True},
            "env": {"description": "Mapped refs: VAR -> 'cipher' or 'cipher/field'", "default": {}},
            "timeout_seconds": {"description": "Per-call curl timeout", "default": 30},
        }

    def remediation(self, kind, cfg):
        base = super().remediation(kind, cfg)
        if kind == ErrorKind.NOT_CONFIGURED:
            return ("Set secrets.vaultwarden.seat (or client_id/client_secret) and ensure "
                    "VW_<SEAT>_CLIENT_ID/_CLIENT_SECRET are in ~/.hermes/.env.")
        if kind == ErrorKind.RATE_LIMITED:
            return "Vaultwarden rate-limited the token grant — stagger restarts; retries already applied."
        return base

    # --- fetch -------------------------------------------------------------
    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        cfg = self._effective(cfg)
        result = FetchResult()
        seat = str(cfg.get("seat", "")).strip()
        server = str(cfg.get("server", "")).strip()
        cid = str(cfg.get("client_id", "")).strip()
        csec = str(cfg.get("client_secret", "")).strip()
        map_path = str(cfg.get("seat_map", "")).strip()

        row = _seat_row(home_path, seat, map_path) if seat else None
        if not cid or not csec:
            if row:
                cid = cid or _env_file_get(home_path, f"VW_{seat}_CLIENT_ID")
                csec = csec or _env_file_get(home_path, f"VW_{seat}_CLIENT_SECRET")
        if row:
            server = server or row["url"]
        if not seat and not (cid and csec):
            return result.fail("secrets.vaultwarden.enabled is true but no seat or client "
                               "credentials are configured.", ErrorKind.NOT_CONFIGURED)
        if not server:
            return result.fail("secrets.vaultwarden has no server url (set server or a seat_map row).",
                               ErrorKind.NOT_CONFIGURED)
        try:
            server = validate_server_url(server)
        except ValueError as exc:
            return result.fail(str(exc), ErrorKind.NOT_CONFIGURED)

        ttl = coerce_float(cfg.get("cache_ttl_seconds", 300), 300.0)
        stale_window = coerce_float(cfg.get("cache_max_stale_seconds", 86400), 86400.0)
        cache_path = home_path / ".cache" / "vaultwarden-secrets" / (
            hashlib.sha256(f"{server}|{cid}|{seat}".encode()).hexdigest()[:16] + ".json")

        if ttl > 0:
            cached = self._read_cache(cache_path, ttl)
            if cached is not None:
                result.secrets = cached
                return result

        tok, kind, err = self._token(server, cid, csec)
        if err:
            result.fail(err, kind)
            return self._stale_fallback(cache_path, stale_window, kind, result)
        ciphers, kind, err = self._ciphers(server, tok)
        if err:
            result.fail(err, kind)
            return self._stale_fallback(cache_path, stale_window, kind, result)

        secrets, warnings = self._map_secrets(ciphers, cfg)
        result.secrets = secrets
        result.warnings.extend(warnings)
        self._write_cache(cache_path, secrets)
        return result

    # --- helpers -----------------------------------------------------------
    def _call(self, server, args):
        """curl with http_code appended; returns (code, body)."""
        try:
            proc = run_secret_cli(["curl", "-s", "-m", str(_CURL_TIMEOUT), "-w", "\n%{http_code}"]
                                  + args, allow_env=["PATH"], timeout=_CURL_TIMEOUT + 5)
        except RuntimeError as exc:
            return 0, str(exc)
        body, _, code = proc.stdout.rpartition("\n")
        return code, body

    def _with_retry(self, server, args):
        kind = ErrorKind.NETWORK
        code, body = "0", ""
        for attempt in range(_RATE_LIMIT_RETRIES + 1):
            code, body = self._call(server, args)
            kind = _classify(code, body)
            if kind != ErrorKind.RATE_LIMITED or attempt >= _RATE_LIMIT_RETRIES:
                return code, body, kind
            m = _RETRY_AFTER_RE.search(body)
            delay = min(float(m.group(1)) + 0.5, _RETRY_MAX_DELAY) if m else 1.0
            time.sleep(delay)
        return code, body, kind

    def _token(self, server, cid, csec):
        form = (f"grant_type=client_credentials&client_id={cid}&client_secret={csec}"
                f"&scope=api&device_identifier=hermes-secrets&device_name=hermes&device_type=0")
        code, body, kind = self._with_retry(server, [
            "-X", "POST", "-H", "Content-Type: application/x-www-form-urlencoded",
            "-d", form, server.rstrip("/") + "/identity/connect/token"])
        if code != "200":
            return "", kind, f"token grant http {code}: {body[:160]}"
        try:
            return json.loads(body)["access_token"], None, ""
        except (ValueError, KeyError):
            return "", ErrorKind.AUTH_FAILED, f"token grant response unusable: {body[:160]}"

    def _ciphers(self, server, tok):
        code, body, kind = self._with_retry(server, [
            "-H", f"Authorization: Bearer {tok}", server.rstrip("/") + "/api/ciphers"])
        if code != "200":
            return [], kind, f"ciphers fetch http {code}: {body[:160]}"
        try:
            return json.loads(body)["data"], None, ""
        except (ValueError, KeyError):
            return [], ErrorKind.AUTH_FAILED, f"ciphers response unusable: {body[:160]}"

    def _map_secrets(self, ciphers, cfg):
        cfg = self._effective(cfg)
        secrets, warnings = {}, []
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
            if not val:
                continue
            if not is_valid_env_name(name):
                warnings.append(f"Skipping cipher {name!r}: not a valid env-var name")
                continue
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
                    else:
                        warnings.append(f"Mapped ref {ref!r} resolved to empty; not applied")
                    break
            else:
                warnings.append(f"Mapped ref {ref!r}: cipher {cipher!r} not in vault")
        return secrets, warnings

    def _read_cache(self, path: Path, ttl: float):
        try:
            blob = json.loads(path.read_text())
            if time.time() - float(blob.get("at", 0)) <= ttl:
                return blob.get("secrets") or {}
        except (OSError, ValueError):
            pass
        return None

    def _write_cache(self, path: Path, secrets):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"at": time.time(), "secrets": secrets}))
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _stale_fallback(self, cache_path: Path, window: float, kind, result: FetchResult):
        # Stale last-good ONLY for transport failures — never AUTH (BSM policy).
        if kind in (ErrorKind.NETWORK, ErrorKind.TIMEOUT, ErrorKind.RATE_LIMITED):
            try:
                blob = json.loads(cache_path.read_text())
                age = time.time() - float(blob.get("at", 0))
                if 0 <= age <= window:
                    result.secrets = blob.get("secrets") or {}
                    result.warnings.append(
                        f"live fetch failed ({result.error}); served stale cache ({int(age)}s old)")
                    result.error = ""
                    result.error_kind = None
            except (OSError, ValueError):
                pass
        return result


def clear_caches(home_path=None):
    base = Path(home_path) if home_path else Path("/opt/data")
    d = base / ".cache" / "vaultwarden-secrets"
    try:
        for p in d.glob("*.json"):
            p.unlink()
    except OSError:
        pass


def register(ctx):
    ctx.register_secret_source(VaultwardenSource(ctx))