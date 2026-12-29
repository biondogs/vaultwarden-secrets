"""End-to-end test of browser login: real Vaultwarden, real Hermes startup, real Chromium login page.

    HERMES_ROOT=<hermes checkout> python run_login_e2e.py <plugin dir> --chromium <chromium binary>

Installs the plugin the two ways README.md describes, in both isolation modes. In a private copy of the Hermes
source, under plugins/, the login must register and Hermes' browser_vault tool must fill it into the page. As a
normal user plugin, keys must load and the refusal must be logged. Same requirements as run_e2e.py.
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import run_e2e as e2e

PAGE = b"""<!doctype html><title>Sign in</title><form><label>Username <input name=username autocomplete=username></label>
<label>Password <input type=password name=password autocomplete=current-password></label><button>Sign in</button></form>"""

# Runs in the fresh Hermes process. Expected values arrive on stdin; only booleans leave.
HERMES_START = r"""
import json, logging, os, sys
want = json.load(sys.stdin)
logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
logging.getLogger("hermes_cli.plugins").setLevel(logging.INFO)  # relays the plugin host's warnings as INFO
from hermes_cli.env_loader import load_hermes_dotenv
load_hermes_dotenv()
from hermes_cli.plugins import discover_plugins
discover_plugins()
import hermes_cli
from agent.vault_backends.base import enabled_backends
out = {"root": os.path.dirname(os.path.dirname(os.path.realpath(hermes_cli.__file__))),
       "keys": all(os.environ.get(k) == v for k, v in want["keys"].items())}
backend = next((b for b in enabled_backends() if b.name == "vaultwarden"), None)
out["registered"] = backend is not None
if backend:
    from agent.vault_store import totp_now
    from browser.supervisor import SUPERVISOR_REGISTRY
    from tools.browser_vault_tool import _handle_vault
    login = want["login"]
    [item] = [i for i in backend.list_items() if i.label == login["name"]]
    out["metadata"] = (item.origin, item.identifier, item.has_otp) == (login["uri"], login["username"], True)
    out["password"] = backend.resolve_password(item.id) == login["password"]
    before = totp_now(login["totp"])
    out["code"] = backend.resolve_otp(item.id) in (before, totp_now(login["totp"]))
    out["tool_lists_it"] = item.id in _handle_vault({"action": "list"})
    page = SUPERVISOR_REGISTRY.get_or_start("e2e", want["cdp"])
    def js(expression):
        return (page.evaluate_runtime(expression) or {}).get("result")
    def fill():
        return _handle_vault({"action": "fill", "handle": item.id}, task_id="e2e")
    reply = fill()
    out["fill_reply"] = json.loads(reply).get("success") is True or reply
    out["page_has_password"] = js("document.querySelector('[type=password]').value") == login["password"]
    out["reply_hides_password"] = login["password"] not in reply
    page.evaluate_runtime("location.href = 'https://other.example/'")
    import time
    end = time.monotonic() + 10
    while js("location.host + document.readyState") != "other.examplecomplete" and time.monotonic() < end:
        time.sleep(0.05)
    reply = fill()
    out["other_site_refused"] = json.loads(reply).get("success") is not True
    out["other_site_stays_empty"] = js("location.host + document.querySelector('[type=password]').value") == "other.example"
    SUPERVISOR_REGISTRY.stop_all()
print("E2E-RESULT " + json.dumps(out), flush=True)
os._exit(0)
"""


def copy_hermes(root: Path) -> None:
    """The checkout's tracked files, so the plugin can be installed under plugins/ without touching the original."""
    listed = subprocess.run(["git", "-C", str(e2e.HERMES_ROOT), "ls-files", "-z"], capture_output=True, text=True,
                            check=True).stdout
    for name in listed.split("\0"):
        source = e2e.HERMES_ROOT / name
        if name and not name.startswith(("apps/", "tests/")) and (source.is_file() or source.is_symlink()):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, root / name, follow_symlinks=False)


class LoginSite:
    """https://example.com and every other host, as seen by one headless Chromium."""

    def __init__(self, tmp: Path, chromium: str) -> None:
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                        "/CN=example.com", "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(PAGE)))
                self.end_headers()
                self.wfile.write(PAGE)

            def log_message(self, *_: object) -> None:
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.http.socket = context.wrap_socket(self.http.socket, server_side=True)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        # --no-sandbox: Chromium's sandbox cannot start inside sandbox-exec (AGENTS.md); it only opens the page above.
        self.chromium = subprocess.Popen(
            [chromium, "--headless=new", "--no-sandbox", "--remote-debugging-port=0", "--no-first-run", "--ignore-certificate-errors",
             f"--host-resolver-rules=MAP * 127.0.0.1:{self.http.server_port}, EXCLUDE 127.0.0.1",
             f"--user-data-dir={tmp / 'chromium'}", "https://example.com/login"],
            stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True, start_new_session=True)
        guard = threading.Timer(30, self.close)
        guard.start()
        for line in self.chromium.stderr:
            if found := re.search(r"DevTools listening on (ws://\S+)", line):
                self.cdp = found[1]
                break
        else:
            raise SystemExit("Chromium did not start")
        guard.cancel()
        threading.Thread(target=self.chromium.stderr.read, daemon=True).start()

    def close(self) -> None:
        if self.chromium.poll() is None:
            os.killpg(self.chromium.pid, signal.SIGKILL)
        self.chromium.wait()
        self.http.shutdown()


def start(home: e2e.Home, tools: Path, root: Path, want: dict) -> tuple[dict, str]:
    env = {**e2e.hermes_env(home.path, tools), "PYTHONPATH": str(root)}
    done = subprocess.run([e2e.HERMES_PYTHON, "-c", HERMES_START], input=json.dumps(want), env=env, cwd=home.path,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=e2e.START_DEADLINE_SECONDS)
    logs = "\n".join(p.read_text(errors="replace") for p in home.path.glob("logs/*.log"))
    output = done.stdout + logs
    if any(v in output for v in (*want["keys"].values(), want["login"]["password"], want["login"]["totp"])):
        return {}, "a secret value appeared in Hermes' output (not shown)"
    line = next((l for l in done.stdout.splitlines() if l.startswith("E2E-RESULT ")), "E2E-RESULT {}")
    return json.loads(line.removeprefix("E2E-RESULT ")), output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("plugin", type=Path)
    parser.add_argument("--chromium", required=True)
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    sys.path.insert(0, str(plugin / "tests"))
    from server import VaultServer

    failures = 0
    with tempfile.TemporaryDirectory(prefix="vw-login-e2e-", ignore_cleanup_errors=True) as tmp, VaultServer() as server:
        vault = server.provision()
        path, tools, root = (Path(tmp) / n for n in ("home", "tools", "hermes"))
        for folder in (path, tools, root):
            folder.mkdir()
        e2e.copy_tool_store(path, tools)
        copy_hermes(root)
        for operator in (True, False):
            for mode in e2e.MODES:
                home = e2e.Home(path, plugin, mode, server, vault, {})
                config = json.loads((path / "config.yaml").read_text())
                (path / "config.yaml").write_text(json.dumps({**config, "vault": {"vaultwarden": {"enabled": True}}}))
                bundled = root / "plugins" / e2e.PLUGIN
                shutil.rmtree(bundled, ignore_errors=True)
                if operator:
                    shutil.move(path / "plugins" / e2e.PLUGIN, bundled)
                site = LoginSite(Path(tempfile.mkdtemp(dir=tmp)), args.chromium)
                try:
                    got, output = start(home, tools, root,
                                        {"keys": dict(vault.expected), "login": dict(vault.login), "cdp": site.cdp})
                finally:
                    site.close()
                ok = got.pop("root", None) == str(root.resolve())
                if operator:
                    ok = ok and len(got) == 11 and all(v is True for v in got.values())
                else:
                    refused = "login backend rejected" in output or "browser login is off" in output
                    ok = ok and got == {"keys": True, "registered": False} and refused
                    got["refusal_logged"] = refused
                failures += not ok
                print("PASS" if ok else "FAIL", mode, "bundled" if operator else "user plugin", json.dumps(got), flush=True)
                if not ok:
                    print("\n".join(output.splitlines()[-25:]), flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
