"""Test isolation comes from core; here is what this plugin adds for its child processes."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # for tests.support

pytest_plugins = ["agentctl_core.testing.isolation"]


@pytest.fixture(autouse=True, scope="session")
def _record_blocked():
    # Imported here: core's isolation module has to be registered as a pytest plugin first.
    from tests.support import netguard

    netguard.install()


@pytest.fixture
def plugin_env() -> dict[str, str]:
    """For every subprocess: it loads the plugin and cannot reach the network either."""
    paths = [str(ROOT), str(ROOT / "src"), os.environ.get("PYTHONPATH", "")]
    return {
        "ACTL_CONTRIB": "actl_login_oidc:contributor,tests.support.netguard:CONTRIBUTOR",
        "PYTHONPATH": os.pathsep.join(p for p in paths if p),
    }
