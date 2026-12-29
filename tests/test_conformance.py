"""Hermes' own secret-source contract checks, run against this plugin."""
import importlib.util
import os
from pathlib import Path

import pytest


def _load_kit():
    """By file path: this folder and Hermes' test package are both called ``tests``."""
    path = Path(os.environ.get("HERMES_ROOT", "/opt/hermes")) / "tests" / "secret_sources" / "conformance.py"
    spec = importlib.util.spec_from_file_location("hermes_secret_source_conformance", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestVaultwardenConformance(_load_kit().SecretSourceConformance):
    @pytest.fixture
    def source(self, plugin):
        return plugin.VaultwardenSource()
