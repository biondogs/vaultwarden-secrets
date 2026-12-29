"""End-to-end test: this plugin, inside a real Hermes startup, against a real Vaultwarden in Docker.

    HERMES_ROOT=<hermes checkout> python run_e2e.py <plugin dir> [--isolation in_process|host|both]

Needs Docker, ``cryptography`` and 2 GB of free disk. Every scenario gets a clean HERMES_HOME in a temp
directory, and every start is a new Hermes process; the user's ~/.hermes is never used. Prints one PASS/FAIL
line per scenario and isolation mode, never a secret value, and exits non-zero on any FAIL.
"""
# SIZE_OK: the harness is two files by design: the server, and everything Hermes-side in this one
from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from server import Vault, VaultServer

HERMES_ROOT: Final = Path(os.environ.get("HERMES_ROOT", "/opt/hermes"))
VENV_PYTHON: Final = HERMES_ROOT / "venv" / "bin" / "python"
HERMES_PYTHON: Final = str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable
PLUGIN: Final = "vaultwarden-secrets"
SEAT: Final = "E2ESEAT"
MODES: Final = ("in_process", "host")
START_DEADLINE_SECONDS: Final = 90
PAUSED_TIMEOUT_SECONDS: Final = 5
# Interpreter start and plugin load, on top of the fetch budget, in the paused-server scenario.
STARTUP_ALLOWANCE_SECONDS: Final = 10

# Runs in the fresh Hermes process. Expected values arrive on stdin; only booleans leave.
HERMES_START: Final = r"""
import json, logging, os, sys, time
expected = json.load(sys.stdin)
logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
began = time.monotonic()
from hermes_cli.env_loader import load_hermes_dotenv
load_hermes_dotenv()
from hermes_cli.plugins import discover_plugins
discover_plugins()
plugins = os.path.realpath(os.path.join(os.environ["HERMES_HOME"], "plugins")) + os.sep
print("E2E-RESULT " + json.dumps({
    "correct": {k: os.environ.get(k) == v for k, v in expected.items()},
    "present": {k: k in os.environ for k in expected},
    "plugin_in_hermes_process": any(os.path.realpath(getattr(m, "__file__", None) or "").startswith(plugins)
                                    for m in list(sys.modules.values())),
    "seconds": time.monotonic() - began,
}))
"""


@dataclass(frozen=True, slots=True)
class Start:
    """What one Hermes start did."""

    correct: Mapping[str, bool]
    present: Mapping[str, bool]
    seconds: float
    log: tuple[str, ...]

    def says(self, text: str) -> bool:
        return any(text in line for line in self.log)


class ScenarioFailed(Exception):
    """The plugin did not behave as the scenario requires."""


def require(condition: bool, problem: str, start: Start) -> None:
    if not condition:
        raise ScenarioFailed("\n      ".join((problem, *start.log)))


def hermes_env(home: Path, tools: Path) -> dict[str, str]:
    """HOME points into the temp home too, so nothing can fall back to the user's ~/.hermes."""
    return {"HERMES_HOME": str(home), "HOME": str(home), "HERMES_RUNTIME_DIR": str(tools),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "PYTHONPATH": str(HERMES_ROOT),
            "PYTHONDONTWRITEBYTECODE": "1", "LANG": "en_US.UTF-8", "TMPDIR": tempfile.gettempdir()}


def copy_tool_store(home: Path, tools: Path) -> None:
    """Copy the Python, uv and other packages that Hermes would use for host isolation into *tools*.

    Hermes finds them through the checkout, not HERMES_HOME, and a cold host start reinstalls them in place:
    without HERMES_RUNTIME_DIR this test would replace the interpreter of the user's running Hermes.
    """
    env = hermes_env(home, tools)
    del env["HERMES_RUNTIME_DIR"]
    found = subprocess.run([HERMES_PYTHON, "-c", "from pm.paths import store_root; print(store_root())"],
                           env=env, capture_output=True, text=True, check=True, timeout=30)
    store = Path(found.stdout.strip())
    if not (store / "facts.json").is_file():
        return  # nothing to copy: Hermes downloads its own into *tools*
    clone = "-Rc" if sys.platform == "darwin" else "-R"
    packages = json.loads((store / "facts.json").read_text())["packages"]
    entries = [str(store / package["entry"]) for package in packages.values()]
    subprocess.run(["cp", clone, *entries, str(store / "facts.json"), str(tools)], check=True, timeout=120)


class Home:
    """A clean HERMES_HOME at *path* with the plugin installed and enabled; replaces any earlier one there."""

    def __init__(self, path: Path, plugin: Path, mode: str, server: VaultServer, vault: Vault,
                 settings: Mapping[str, Any]) -> None:
        self.path, self.mode, self.vault = path, mode, vault
        for old in path.iterdir():
            # Keep only the 1.2 GB dependency environment Hermes builds for host isolation on the first
            # start. It holds no plugin, config, cache or secret, and takes 15 seconds to build.
            if old.name == "installs":
                continue
            if old.is_dir() and not old.is_symlink():
                shutil.rmtree(old)
            else:
                old.unlink()
        shutil.copytree(plugin, path / "plugins" / PLUGIN,
                        ignore=shutil.ignore_patterns(".git", "tests", "__pycache__"))
        seat_map = path / "vaultwarden-agents.map"
        seat_map.write_text(f"{SEAT} | {server.url} | e2e@example.com\n")
        # JSON is valid YAML. Host isolation: the first cold load of a new home can overrun Hermes'
        # default 10 second plugin load limit, which would test this machine's speed, not the plugin.
        (path / "config.yaml").write_text(json.dumps({
            "plugins": {"enabled": [PLUGIN], "isolation": mode, "load_timeout_seconds": 60},
            "secrets": {"vaultwarden": {"enabled": True, "seat": SEAT, "seat_map": str(seat_map), **settings}},
        }))
        self.write_env(vault.client_secret)

    def write_env(self, client_secret: str) -> None:
        (self.path / ".env").write_text(f"VW_{SEAT}_CLIENT_ID={self.vault.client_id}\n"
                                        f"VW_{SEAT}_CLIENT_SECRET={client_secret}\n"
                                        f"VW_{SEAT}_USER_KEY={self.vault.user_key_b64}\n")

    def cache_files(self) -> list[Path]:
        return [p for p in (self.path / ".cache").rglob("*") if p.is_file()]

    def _cache(self) -> tuple[Path, dict[str, Any]]:
        files = [p for p in self.cache_files() if p.suffix == ".json" and p.parent.name == PLUGIN]
        if len(files) != 1:
            raise ScenarioFailed(f"expected one plugin cache file, found {len(files)}")
        return files[0], json.loads(files[0].read_text())

    def cached_at(self) -> float:
        return self._cache()[1]["at"]

    def expire_cache(self) -> None:
        """Age the cache by an hour: past the 300 second TTL, inside the one day stale window."""
        path, blob = self._cache()
        blob["at"] -= 3600
        path.write_text(json.dumps(blob))

    def start(self, expected: Mapping[str, str]) -> Start:
        """Run a new Hermes process through its startup path and report on the *expected* variables."""
        proc = subprocess.Popen([HERMES_PYTHON, "-c", HERMES_START], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                env=hermes_env(self.path, self.path.with_name("tools")), cwd=self.path,
                                start_new_session=True)
        try:
            output, _ = proc.communicate(json.dumps(expected), timeout=START_DEADLINE_SECONDS)
        except subprocess.TimeoutExpired:
            raise ScenarioFailed(f"Hermes start did not finish in {START_DEADLINE_SECONDS}s") from None
        finally:
            # Also ends a plugin host that outlived the start. Either error means nothing is left to kill:
            # macOS answers EPERM when only exited processes remain in the group.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        return self._parse(output, expected)

    def _parse(self, output: str, expected: Mapping[str, str]) -> Start:
        for value in (*expected.values(), self.vault.client_secret, self.vault.user_key_b64):
            if value in output:
                raise ScenarioFailed("a secret value appeared in Hermes' output (not shown)")
        lines = output.splitlines()
        results = [line for line in lines if line.startswith("E2E-RESULT ")]
        if len(results) != 1:
            raise ScenarioFailed("Hermes start crashed:\n      " + "\n      ".join(lines[-15:]))
        result = json.loads(results[0].removeprefix("E2E-RESULT "))
        log = tuple(line.strip() for line in lines
                    if "vaultwarden" in line.lower() or line.startswith(("WARNING", "ERROR")))
        start = Start(result["correct"], result["present"], result["seconds"], log)
        in_process = self.mode == "in_process"
        require(result["plugin_in_hermes_process"] == in_process,
                f"plugin did not run with isolation {self.mode}", start)
        return start


@dataclass(frozen=True, slots=True)
class Context:
    """One scenario's access to the server, the vault and new Hermes homes."""

    server: VaultServer
    vault: Vault
    new_home: Callable[..., Home]

    def home_with_expired_cache(self, **settings: Any) -> Home:
        home = self.new_home(**settings)
        require_loaded(home.start(self.vault.expected))
        home.expire_cache()
        return home


def require_loaded(start: Start) -> None:
    wrong = sorted(k for k, ok in start.correct.items() if not ok)
    require(not wrong, f"not loaded with the right value: {', '.join(wrong)}", start)


def first_start(ctx: Context) -> None:
    start = ctx.new_home().start(ctx.vault.expected)
    require_loaded(start)
    require(start.says(f"Skipping cipher {ctx.vault.login['name']!r}"),
            "no warning about the item whose name is not a variable name", start)


def fresh_cache(ctx: Context) -> None:
    home = ctx.new_home()
    require_loaded(home.start(ctx.vault.expected))
    cached_at = home.cached_at()
    start = home.start(ctx.vault.expected)
    require_loaded(start)
    require(home.cached_at() == cached_at, "second start fetched again instead of using the cache", start)


def rotated_password(ctx: Context) -> None:
    home = ctx.home_with_expired_cache()
    require_loaded(home.start(ctx.server.rotate_password()))


def wrong_client_secret(ctx: Context) -> None:
    home = ctx.home_with_expired_cache()
    home.write_env("wrong-" + "x" * 24)
    start = home.start(ctx.vault.expected)
    loaded = sorted(k for k, present in start.present.items() if present)
    require(not loaded, f"loaded despite the wrong client secret: {', '.join(loaded)}", start)
    require(start.says("token grant http 40"), "no authentication failure reported", start)


def server_stopped(ctx: Context) -> None:
    home = ctx.home_with_expired_cache()
    with ctx.server.stopped():
        start = home.start(ctx.vault.expected)
    require_loaded(start)
    require(start.says("stale cache"), "served without saying the values are stale", start)


def server_paused(ctx: Context) -> None:
    home = ctx.home_with_expired_cache(timeout_seconds=PAUSED_TIMEOUT_SECONDS)
    with ctx.server.paused():
        start = home.start(ctx.vault.expected)
    require_loaded(start)
    require(start.says("stale cache"), "served without saying the values are stale", start)
    limit = PAUSED_TIMEOUT_SECONDS + STARTUP_ALLOWANCE_SECONDS
    require(start.seconds <= limit, f"startup took {start.seconds:.1f}s, more than {limit}s", start)


def malformed_env_mapping(ctx: Context) -> None:
    require_loaded(ctx.new_home(env=["not", "a", "mapping"]).start(ctx.vault.expected))


def non_numeric_timeout(ctx: Context) -> None:
    require_loaded(ctx.new_home(timeout_seconds="soon").start(ctx.vault.expected))


def ttl_zero(ctx: Context) -> None:
    home = ctx.new_home(cache_ttl_seconds=0)
    start = home.start(ctx.vault.expected)
    require_loaded(start)
    written = [str(p.relative_to(home.path)) for p in home.cache_files()]
    require(not written, f"cache_ttl_seconds is 0 but these were written: {', '.join(written)}", start)


def user_key_script(ctx: Context) -> None:
    """get_user_key.py, answered on stdin, prints exactly the .env lines the other scenarios use."""
    vault = ctx.vault
    script = ctx.new_home().path / "plugins" / PLUGIN / "get_user_key.py"
    done = subprocess.run([HERMES_PYTHON, "-B", str(script), SEAT, ctx.server.url], text=True, capture_output=True,
                          input=f"{vault.client_id}\n{vault.client_secret}\n{vault.master_password}\n",
                          timeout=60, check=False, start_new_session=True)
    if vault.master_password in done.stdout + done.stderr:
        raise ScenarioFailed("the master password was printed (not shown)")
    if done.stdout != (f"\nVW_{SEAT}_CLIENT_ID={vault.client_id}\nVW_{SEAT}_CLIENT_SECRET={vault.client_secret}\n"
                       f"VW_{SEAT}_USER_KEY={vault.user_key_b64}\n"):
        raise ScenarioFailed(f"wrong lines, exit {done.returncode}: {done.stderr[-300:]}")


# rotated_password is last: it changes the vault the other scenarios compare against.
SCENARIOS: Final = (user_key_script, first_start, fresh_cache, wrong_client_secret, server_stopped, server_paused,
                    malformed_env_mapping, non_numeric_timeout, ttl_zero, rotated_password)


def run_mode(plugin: Path, mode: str) -> int:
    """Run every scenario in one isolation mode against its own server; returns the number of failures."""
    from server import VaultServer  # needs bwcrypto, which main() put on sys.path

    failures = 0
    with tempfile.TemporaryDirectory(prefix=f"vw-e2e-{mode}-") as tmp, VaultServer() as server:
        vault = server.provision(argon2=mode == "host")  # one run covers both key derivations
        path, tools = Path(tmp) / "home", Path(tmp) / "tools"
        path.mkdir()
        tools.mkdir()
        copy_tool_store(path, tools)

        def new_home(**settings: Any) -> Home:
            return Home(path, plugin, mode, server, vault, settings)

        for scenario in SCENARIOS:
            began = time.monotonic()
            try:
                scenario(Context(server, vault, new_home))
                verdict, detail = "PASS", ""
            except ScenarioFailed as exc:
                verdict, detail = "FAIL", f"\n      {exc}"
                failures += 1
            print(f"{verdict}  {mode:<10}  {scenario.__name__:<21}  {time.monotonic() - began:5.1f}s{detail}",
                  flush=True)
    return failures


def run_both(plugin: Path) -> int:
    """Each mode in its own process with its own server, so pausing one never disturbs the other."""
    children = [subprocess.Popen([sys.executable, __file__, str(plugin), "--isolation", mode]) for mode in MODES]
    try:
        return sum(child.wait() != 0 for child in children)
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()  # SIGTERM lets it remove its container
        for child in children:
            child.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description="End-to-end test against a real Vaultwarden server.")
    parser.add_argument("plugin", type=Path, help="plugin directory to test")
    parser.add_argument("--isolation", choices=(*MODES, "both"), default="both")
    args = parser.parse_args()
    plugin = args.plugin.resolve()
    if not (plugin / "tests" / "bwcrypto.py").is_file():
        parser.error(f"{plugin} is not a {PLUGIN} checkout (no tests/bwcrypto.py)")
    if not (HERMES_ROOT / "hermes_cli").is_dir():
        parser.error(f"no Hermes source at {HERMES_ROOT}; set HERMES_ROOT")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.path.insert(0, str(plugin / "tests"))
    failures = run_both(plugin) if args.isolation == "both" else run_mode(plugin, args.isolation)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
