"""Run one `hermes` command in a throwaway home with a private tool store, so the live ~/.hermes stays untouched.

    HERMES_ROOT=<hermes checkout> python run_hermes.py plugins validate <plugin dir>
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

import run_e2e as e2e

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="vw-cli-", ignore_cleanup_errors=True) as tmp:
        home, tools = Path(tmp) / "home", Path(tmp) / "tools"
        home.mkdir()
        tools.mkdir()
        e2e.copy_tool_store(home, tools)
        sys.exit(subprocess.run([e2e.HERMES_PYTHON, "-m", "hermes_cli.main", *sys.argv[1:]], cwd=tmp,
                                env=e2e.hermes_env(home, tools), stdin=subprocess.DEVNULL, check=False).returncode)
