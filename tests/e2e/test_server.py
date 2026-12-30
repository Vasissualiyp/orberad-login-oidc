"""A real server, a real provider over https, a client that behaves as a browser does."""

from __future__ import annotations

import json
import shlex

import pytest
from tests.fakeidp import FakeIdp
from tests.support.real import Site, pair_in, sign_in, start_sign_in

SESSION = "/api/session"
VERIFY = "/login/login-oidc/verify"


@pytest.fixture
def idp(tmp_path):
    with FakeIdp(tmp_path / "idp") as running:
        yield running


@pytest.fixture
def site(idp, tmp_path):
    with Site(tmp_path, idp=idp) as made:
        made.configure()
        yield made


def list_identity(site, user="alice"):
    site.orberad("web", "login", "add", "identity", "login-oidc", f"{site.idp.issuer} {user}")


@pytest.fixture
def listed(site):
    site.start("--fixture")
    list_identity(site)
    return site


def no_session(reply, session):
    assert reply.status == 403, reply.body
    assert not reply.cookies and not session.cookie
    assert session.get(SESSION).status == 401


def refusals(site):
    return [e.get("code") for e in site.audit() if e.get("result") != "ok"]


def test_unlisted_then_listed(site):
    site.start("--fixture")

    def offered():
        methods = site.browser().get("/login/state").json()["methods"]
        return "login-oidc" in {m["id"] for m in methods}

    assert not offered()  # nobody is listed yet
    site.orberad("web", "login", "try", "login-oidc")
    assert offered()
    reply, session = sign_in(site)
    no_session(reply, session)
    assert "not_owner" in refusals(site)
    seen = json.loads(site.orberad("login-oidc", "seen", "--json").stdout)["seen"]
    assert [row["subject"] for row in seen] == [f"{site.idp.issuer} alice"]
    words = shlex.split(seen[0]["command"])
    assert words[0] == "orberad"
    site.orberad(*words[1:])
    methods = site.browser().get("/login/state").json()["methods"]
    assert "login-oidc" in {m["id"] for m in methods}
    reply, session = sign_in(site)
    assert reply.status == 200, reply.body
    device = session.get(SESSION).json()["device"]
    assert (device["method"], device["role"]) == ("login-oidc", "owner")


def test_the_helper_of_the_first_sign_in_is_nobody(site):
    """Not even a provider that names its user so gets in."""
    site.start("--fixture")
    list_identity(site, "first sign-in")
    for name in ("alice", "first sign-in"):
        site.idp.user["sub"] = name
        no_session(*sign_in(site))
    assert "sub" in refusals(site)


def test_replayed_callback_refused(listed):
    listed.idp.lies.accept_reused_code = True
    session = listed.browser()
    body = start_sign_in(listed, session)
    assert session.post(VERIFY, body).status == 200
    other = listed.browser()
    no_session(other.post(VERIFY, body), other)


@pytest.mark.parametrize(
    "headers",
    [{"sec-fetch-site": "cross-site"}, {"origin": "https://evil.example.com"}],
    ids=["fetch-metadata", "origin"],
)
def test_cross_site_finish_refused(listed, headers):
    session = listed.browser()
    body = start_sign_in(listed, session)
    no_session(session.post(VERIFY, body, headers=headers), session)


def test_login_gives_step_up_proof(listed):
    reply, session = sign_in(listed)
    assert reply.status == 200
    # the proof of a fresh login is what lets a new device be added without being asked again
    made = session.post("/api/pair", {"name": "phone"}, headers={"x-orberad-via": "click"})
    assert made.status == 200, made.body


def test_provider_down(listed):
    listed.idp.lies.down = True
    reply = listed.browser().post("/login/login-oidc/begin", {"purpose": "login"})
    assert reply.status == 403 and b"127.0.0.1" not in reply.body
    assert pair_in(listed).get(SESSION).status == 200


def test_check_command(listed):
    done = listed.orberad("login-oidc", "check", "--json")
    found = json.loads(done.stdout)
    assert found["ok"] is True
    assert {c["status"] for c in found["checks"]} == {"ok"}
    assert listed.idp.client_secret not in done.stdout


def test_max_age_end_to_end(idp, tmp_path):
    with Site(tmp_path, idp=idp) as site:
        site.configure(idp.section() + "max_age_s = 120\n")
        site.start("--fixture")
        list_identity(site)
        assert sign_in(site)[0].status == 200
        idp.lies.claims = {"auth_time": 1_000_000_000}
        reply, session = sign_in(site)
        no_session(reply, session)


def test_wrong_public_url_unavailable(idp, tmp_path):
    with Site(tmp_path, idp=idp) as site:
        site.configure(public_url="https://agents.example.com")
        list_identity(site)  # a public server starts only with someone listed
        site.start("--fixture")
        methods = {m["id"]: m for m in site.browser().get("/login/state").json()["methods"]}
        assert methods["login-oidc"]["ok"] is False
        assert methods["login-oidc"]["reason"] == "Works only at https://agents.example.com."
        reply = site.browser().post("/login/login-oidc/begin", {"purpose": "login"})
        assert reply.status == 403
        assert not [r for r in idp.requests if r[1] == "/authorize"]


def test_settings_cannot_be_changed_over_the_web(site):
    # without the fixture backend: the real one is what would write settings.json
    site.start()
    list_identity(site)
    listed = site
    reply, session = sign_in(listed)
    assert reply.status == 200
    schemas = session.get("/api/settings/schema").json()["schemas"]
    assert "login-oidc" not in {s["owner"] for s in schemas}
    assert session.get("/api/settings").status == 200
    values = {
        "issuer": "https://evil.example.com",
        "client_id": "evil",
        "client_secret_file": "/etc/hostname",
        "token_auth": "none",
        "scopes": ["openid"],
        "algorithms": ["ES256"],
        "label": "Evil",
        "ca_file": "/etc/hostname",
        "max_age_s": 0,
        "prompt": "",
    }
    for key, value in values.items():
        answer = session.post("/api/settings", {"owner": "login-oidc", "values": {key: value}})
        assert answer.status in (400, 404), (key, answer.status, answer.body)
    listed.stop()
    saved = {"v": 1, "rev": 1, "items": {"login-oidc": values}}
    (listed.paths.state_dir / "settings.json").write_text(json.dumps(saved))
    listed.start()
    methods = {m["id"]: m for m in listed.browser().get("/login/state").json()["methods"]}
    assert methods["login-oidc"]["label"] == "Single sign-on" and methods["login-oidc"]["ok"]
    assert sign_in(listed)[0].status == 200
