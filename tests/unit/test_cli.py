from __future__ import annotations

import argparse
import io
import json
from types import SimpleNamespace

import pytest
from agentctl_core.auth.identities import Identities
from agentctl_core.kernel.config import Config
from agentctl_core.kernel.paths import Paths
from agentctl_core.kernel.store import JsonStore
from tests.fakeidp import FakeIdp

from actl_login_oidc import cli, seen

PUBLIC = "http://localhost:8790"


@pytest.fixture
def idp(tmp_path):
    with FakeIdp(tmp_path / "idp") as running:
        yield running


def section(idp, **over):
    return {
        "issuer": idp.issuer,
        "client_id": idp.client_id,
        "ca_file": str(idp.ca_file),
        "client_secret_file": str(idp.secret_file),
        **over,
    }


def run(*argv, plugin=None, public=PUBLIC):
    booted = SimpleNamespace(
        config=Config({"web": {"public_url": public}, "plugins": {"login-oidc": plugin or {}}}),
        paths=Paths.from_env(),
    )
    parser = argparse.ArgumentParser()
    cli.COMMAND.configure(parser)
    args = parser.parse_args(argv)
    args.booted = booted
    out = io.StringIO()
    return cli.COMMAND.run(args, out), out.getvalue()


def by_id(text):
    return {c["id"]: c for c in json.loads(text)["checks"]}


def test_check_unconfigured_fails():
    code, text = run("check")
    assert code == 1
    assert "fail  config      the plugin is not set up" in text
    assert "      [plugins.login-oidc]" in text
    assert "not checked: fix config first" in text


def test_check_json_shape(idp):
    code, text = run("check", "--json", plugin={"issuer": 5})
    data = json.loads(text)
    assert code == 1 and data["ok"] is False
    assert [c["id"] for c in data["checks"]] == [
        "config",
        "public_url",
        "discovery",
        "fit",
        "keys",
        "identity",
        "max_age",
    ]
    assert all(set(c) == {"id", "status", "detail", "fix"} for c in data["checks"])
    assert "issuer" in data["checks"][0]["fix"]


def test_check_against_fakeidp_ok(idp):
    Identities(Paths.from_env()).add("login-oidc", "x y")
    code, text = run("check", "--json", plugin=section(idp))
    found = by_id(text)
    assert code == 0, found
    assert {c["status"] for c in found.values()} == {"ok"}
    assert found["public_url"]["detail"] == (
        f"redirect URI to register: {PUBLIC}/login/login-oidc/callback"
    )
    assert found["keys"]["detail"] == "1 usable keys"
    assert idp.client_secret not in text


def test_check_changes_nothing(idp):
    """Not even the server's key cache: a check of other settings must not replace it."""
    state = Paths.from_env().plugin_state_dir / "login-oidc"
    before = sorted(state.rglob("*")) if state.exists() else []
    assert run("check", plugin=section(idp))[0] in (0, 1)
    assert (sorted(state.rglob("*")) if state.exists() else []) == before


def test_check_warns_nobody_listed_and_fit(idp):
    idp.lies.alg = "ES256"
    found = by_id(run("check", "--json", plugin=section(idp))[1])
    assert found["identity"]["status"] == "warn"
    assert found["fit"]["status"] == "warn"
    assert found["keys"]["status"] == "ok"


def test_check_leads_through_the_first_sign_in(idp):
    def identity():
        return by_id(run("check", "--json", plugin=section(idp))[1])["identity"]

    listed = Identities(Paths.from_env())
    assert identity()["status"] == "warn"
    assert identity()["fix"] == "actl web login try login-oidc\nactl login-oidc seen"
    listed.add("login-oidc", f"{idp.issuer} alice")
    assert identity()["status"] == "ok"


@pytest.mark.parametrize("others", [(), ("alice",)])
def test_check_wants_an_old_helper_entry_gone(idp, others):
    helper = f"{idp.issuer} first sign-in"
    for subject in (helper, *(f"{idp.issuer} {name}" for name in others)):
        Identities(Paths.from_env()).add("login-oidc", subject)
    found = by_id(run("check", "--json", plugin=section(idp))[1])["identity"]
    remove = f"actl web login remove identity login-oidc '{helper}'"
    # the helper alone may be all that lets the server start, so it goes last
    fix = remove if others else f"actl login-oidc seen\n{remove}"
    assert (found["status"], found["fix"]) == ("warn", fix)


@pytest.mark.parametrize("public", ["", "http://agents.example.com", "ftp://x"])
def test_check_public_url(idp, public):
    code, text = run("check", "--json", plugin=section(idp), public=public)
    assert code == 1 and by_id(text)["public_url"]["status"] == "fail"


def test_check_issuer_mismatch_does_not_print_remote_text(idp):
    idp.lies.discovery_issuer = "https://remote-text.example.com"
    code, text = run("check", plugin=section(idp))
    assert code == 1 and "remote-text" not in text
    assert "set issuer exactly" in text


def test_check_fetch_failure_names_the_code(idp):
    idp.lies.redirect_discovery = True
    text = run("check", plugin=section(idp))[1]
    assert f"cannot fetch {idp.issuer}/.well-known/openid-configuration: redirect" in text


def test_check_unusable_keys(idp):
    idp.lies.redirect_jwks = True
    assert by_id(run("check", "--json", plugin=section(idp))[1])["keys"]["status"] == "fail"


def test_check_warns_max_age_on_public(idp):
    public = "https://agents.example.com"
    found = by_id(run("check", "--json", plugin=section(idp), public=public)[1])
    assert found["max_age"]["status"] == "warn" and "max_age_s" in found["max_age"]["detail"]
    found = by_id(run("check", "--json", plugin=section(idp, max_age_s=600), public=public)[1])
    assert found["max_age"]["status"] == "ok"


def test_seen_text_and_json():
    assert run("seen")[1] == "Nobody has signed in with Single sign-on yet.\n"
    store = JsonStore(Paths.from_env().plugin_state_dir / "login-oidc" / "seen.json")
    seen.Seen(store).note("https://idp.example.com alice", "alice@example.com", "192.0.2.7")
    code, text = run("seen")
    command = (
        "actl web login add identity login-oidc 'https://idp.example.com alice'"
        " --label alice@example.com"
    )
    assert code == 0 and "add only your own identity" in text
    assert "  alice@example.com  from 192.0.2.7\n" in text and f"  {command}\n" in text
    rows = json.loads(run("seen", "--json")[1])["seen"]
    assert rows[0]["command"] == command
    assert set(rows[0]) == {"subject", "label", "at", "client", "command"}
