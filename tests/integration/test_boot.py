"""The plugin in a real boot of core."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from agentctl_core import builtin
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel import config as core_config
from agentctl_core.kernel.boot import boot
from agentctl_core.kernel.paths import Paths
from agentctl_core.testing.plugins import boot_with, contract, home_with, report_of
from tests.support import netguard

ROOT = Path(__file__).resolve().parent.parent.parent
CTX = LoginContext(
    public_origin="http://localhost:8790",
    secure=True,
    rp_id="localhost",
    listener="default",
    trust="none",
    client="127.0.0.1",
)


def home(tmp_path, text=""):
    made = home_with(ROOT, tmp_path / "home")
    Paths.from_env({"ACTL_HOME": str(made)}).config_file.write_text(text, encoding="utf-8")
    return made


def the_provider(booted):
    return booted.points.get("core.login_providers", "login-oidc")


def test_boots_with_core(tmp_path):
    booted = boot_with(ROOT, home=home(tmp_path))
    assert report_of(booted, "login-oidc").status == "ok"
    assert the_provider(booted).kind == "redirect"
    assert booted.points.get("core.cli", "login-oidc") is not None
    assert booted.services.version("login-oidc.jwt") == "1.0"
    service = booted.services.require("login-oidc.jwt", ">=1.0,<2")
    assert service.Rules and service.verify and service.key_set and service.parse_jwks


def test_light_boot(tmp_path):
    made = home(tmp_path)
    paths = Paths.from_env({"ACTL_HOME": str(made)})
    settings = core_config.load(paths)
    found = builtin.light_contributors(config=settings, env=dict(os.environ))
    booted = boot(found, paths=paths, config=settings, surface="node")
    assert report_of(booted, "login-oidc").status == "ok"


def test_without_auth_package(monkeypatch):
    from actl_login_oidc import Plugin

    class Recorder:
        def __getattr__(self, name):
            raise AssertionError(f"register used api.{name}")

    monkeypatch.setitem(sys.modules, "agentctl_core.auth", None)
    Plugin().register(Recorder())


def test_register_imports_nothing_heavy():
    code = """
import sys, json
import agentctl_core.auth.types, agentctl_core.auth.challenges, agentctl_core.kernel.contrib
import agentctl_core.kernel.clock, agentctl_core.kernel.errors
before = set(sys.modules)
from actl_login_oidc import Plugin
class Any:
    def __getattr__(self, name):
        return Any()
    def __call__(self, *a, **k):
        return Any()
Plugin().register(Any())
print(json.dumps(sorted(set(sys.modules) - before)))
"""
    path = os.pathsep.join([str(ROOT / "src"), os.environ.get("PYTHONPATH", "")])
    done = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONPATH": path},
        capture_output=True,
        text=True,
        check=True,
    )
    added = set(json.loads(done.stdout))
    heavy = ("cryptography", "ssl", "urllib.request", "http.client")
    assert "actl_login_oidc.provider" in added
    assert not [m for m in added for h in heavy if m == h or m.startswith(h + ".")]


SECTION = '[plugins.login-oidc]\nissuer = "https://idp.example.com"\nclient_id = "agentctl"\n'
PUBLIC = '[web]\npublic_url = "http://localhost:8790"\n'


def test_settings_come_from_files_only(tmp_path):
    made = home(tmp_path, PUBLIC)
    paths = Paths.from_env({"ACTL_HOME": str(made)})
    paths.state_dir.mkdir(parents=True, exist_ok=True)
    saved = {"issuer": "https://evil.example.com", "client_id": "evil"}
    (paths.state_dir / "settings.json").write_text(
        json.dumps({"v": 1, "rev": 1, "items": {"login-oidc": saved}})
    )
    booted = boot_with(ROOT, home=made)
    assert the_provider(booted).available(CTX).reason == "Not set up on this server."
    assert "login-oidc" not in {s.owner for s in booted.points.items("core.settings")}


def test_settings_of_the_files_are_used(tmp_path):
    booted = boot_with(ROOT, home=home(tmp_path, PUBLIC + SECTION))
    assert the_provider(booted).available(CTX).ok


@pytest.mark.parametrize(
    "broken",
    ["issuer = 5", 'unknown = "x"', 'issuer = "https://a.example.com"', "client_id = []"],
)
def test_broken_section_never_fails_boot(tmp_path, broken):
    booted = boot_with(ROOT, home=home(tmp_path, f"{PUBLIC}[plugins.login-oidc]\n{broken}\n"))
    assert report_of(booted, "login-oidc").status == "ok"
    assert not the_provider(booted).available(CTX).ok


def test_boot_writes_nothing(tmp_path):
    netguard.BLOCKED.clear()
    booted = boot_with(ROOT, home=home(tmp_path, PUBLIC + SECTION))
    state = booted.paths.plugin_state_dir / "login-oidc"
    assert not state.exists() or not list(state.iterdir())
    assert netguard.BLOCKED == []


def test_manifest():
    manifest = tomllib.loads((ROOT / "plugin.toml").read_text(encoding="utf-8"))
    for key in ("manifest", "id", "name", "version", "description", "license"):
        assert manifest[key]
    assert (manifest["id"], manifest["license"]) == ("login-oidc", "AGPL-3.0-or-later")
    assert all(part.isdigit() for part in manifest["version"].split("."))
    assert manifest["python"]["dependencies"] == []
    module = manifest["entry"]["python"].partition(":")[0]
    assert (ROOT / "src" / module / "__init__.py").is_file()
    packages = [p.name for p in (ROOT / "src").iterdir() if not p.name.endswith(".egg-info")]
    assert packages == [module]
    listed = subprocess.run(
        ["git", "ls-files", "-s"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert not [line for line in listed if line.startswith("120000") or line.endswith(".pyc")]
    assert contract(ROOT) == []
