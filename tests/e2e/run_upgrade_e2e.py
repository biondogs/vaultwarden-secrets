"""Upgrade test: replace an installed old version of the plugin with this one, keeping config, .env and cache.

    HERMES_ROOT=<hermes checkout> python run_upgrade_e2e.py <old plugin dir> <new plugin dir> [--isolation in_process|host]

Same requirements and isolation as run_e2e.py. Get an old version with: git archive v0.2.1 | tar -x -C <empty dir>
"""
from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

import run_e2e as e2e


def main() -> int:
    parser = argparse.ArgumentParser(description="Upgrade test against a real Vaultwarden server.")
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--isolation", choices=e2e.MODES, default="in_process")
    args = parser.parse_args()
    new = args.new.resolve()
    sys.path.insert(0, str(new / "tests"))
    from server import VaultServer

    with tempfile.TemporaryDirectory(prefix="vw-upgrade-", ignore_cleanup_errors=True) as tmp, VaultServer() as server:
        vault = server.provision()
        path, tools = Path(tmp) / "home", Path(tmp) / "tools"
        path.mkdir()
        tools.mkdir()
        e2e.copy_tool_store(path, tools)

        def check(step: str) -> None:
            e2e.require_loaded(home.start(vault.expected))
            print("PASS", args.isolation, step, flush=True)

        try:
            home = e2e.Home(path, args.old.resolve(), args.isolation, server, vault, {})
            check("old version loads")
            cached_at = home.cached_at()
            installed = path / "plugins" / e2e.PLUGIN
            shutil.rmtree(installed)
            shutil.copytree(new, installed, ignore=shutil.ignore_patterns(".git", "tests", "__pycache__"))
            check("new version loads with the same config")
            if home.cached_at() != cached_at:
                raise e2e.ScenarioFailed("the old version's cache was not reused")
            home.expire_cache()
            check("new version fetches live")
            if home.cached_at() < cached_at:
                raise e2e.ScenarioFailed("the live fetch did not renew the cache")
            home.expire_cache()
            with server.stopped():
                check("new version serves saved keys while the server is down")
        except e2e.ScenarioFailed as exc:
            print("FAIL", args.isolation, exc, flush=True)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
