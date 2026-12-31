# Working on vaultwarden-secrets

Read `HANDOFF.md` first for the current state, decisions and open points.

`__init__.py` is the Hermes secret source (settings, cache, mapping to env vars). `vwcore.py` is the Vaultwarden
client (seat settings, HTTP, decryption) and imports nothing from Hermes. `get_user_key.py` is a script users run once during
setup; Hermes never loads it.

`login_backend.py` offers the vault's logins to Hermes' `browser_vault` tool. `hermes_sdk` cannot register one, so the
plugin uses the native `register(ctx)` and does not pass `hermes plugins validate --require-sdk`. Hermes accepts the
backend only from its own plugins folder (README, "Browser login"); a refused backend must never stop keys from loading.

## Tests

Set `HERMES_ROOT` to a Hermes git checkout. Its `tests/` folder supplies the conformance kit.

    cd "$HERMES_ROOT"
    SP=$(venv/bin/python -c 'import site; print(site.getsitepackages()[0])')
    export HERMES_ROOT="$PWD" PYTHONPATH="$PWD:$SP" PYTHONDONTWRITEBYTECODE=1 HERMES_HOME="$(mktemp -d)"
    RUN="uv run --no-project --python venv/bin/python --with pytest python"
    $RUN -m pytest -q -p no:cacheprovider <repo>/tests                 # unit + conformance, 10 s
    $RUN <repo>/tests/e2e/run_e2e.py <repo>                            # real Vaultwarden in Docker, 75 s
    $RUN <repo>/tests/e2e/run_login_e2e.py <repo> --chromium <binary>  # fills a real Chromium login page, 75 s
    $RUN <repo>/tests/e2e/run_upgrade_e2e.py <old version dir> <repo>  # upgrade keeps config, .env and cache, 20 s
    $RUN <repo>/tests/e2e/run_hermes.py plugins validate <repo>        # any hermes command, away from the live install

The end-to-end run starts its own Vaultwarden container with a synthetic encrypted vault and a clean Hermes home per
scenario, in both `plugins.isolation` modes. It removes everything afterwards. It needs Docker and 4 GB of free disk.

Tests alone do not count as done: before a merge, run the end-to-end script for whatever the change touches.

## Keep the live Hermes out of it

A temporary `HERMES_HOME` is not enough. Hermes finds its tool store (`~/.hermes/tools`) through the checkout, and a
cold start with `plugins.isolation: host`, or `hermes plugins validate`, can reinstall Python there. Set
`HERMES_RUNTIME_DIR` to a private copy, as `copy_tool_store` in `tests/e2e/run_e2e.py` does. On macOS, also block writes:

    sandbox-exec -p '(version 1)(allow default)(deny file-write* (subpath "'"$HOME"'/.hermes"))' $RUN ...
