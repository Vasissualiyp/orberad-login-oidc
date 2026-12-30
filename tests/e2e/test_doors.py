"""What stays shut and what stays open, on a real server without the fixture backend."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

import pytest
from orberad.auth import totp
from orberad.auth.identities import Identities
from orberad.testing.web import PERSON, ServerProcess
from tests.fakeidp import FakeIdp
from tests.support import keys
from tests.support.real import ROOT, Site, keep_cookie, pair_in, sign_in, start_sign_in

PASSWORD = "correct horse battery staple 9"
VERIFY = "/login/login-oidc/verify"
BEGIN = "/login/login-oidc/begin"


@pytest.fixture
def idp(tmp_path):
    with FakeIdp(tmp_path / "idp") as running:
        yield running


@pytest.fixture
def site(idp, tmp_path):
    with Site(tmp_path, idp=idp) as made:
        made.configure()
        yield made


def subject(site):
    return f"{site.idp.issuer} alice"


def list_alice(site):
    site.orberad("web", "login", "add", "identity", "login-oidc", subject(site))


# -- the broken states


def without(section, key):
    return "".join(line for line in section.splitlines(True) if not line.startswith(f"{key} ="))


def raising_tree(base):
    """This plugin, failing after it has contributed everything."""
    tree = base / "raising"
    shutil.copytree(ROOT / "src", tree / "src", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("plugin.toml", "LICENSE"):
        shutil.copy(ROOT / name, tree / name)
    init = tree / "src" / "orberad_login_oidc" / "__init__.py"
    text = init.read_text().replace("contributor = Plugin()", "")
    init.write_text(
        text + "class Raising(Plugin):\n"
        "    def register(self, api):\n"
        "        super().register(api)\n"
        '        raise RuntimeError("broken on purpose")\n\n\n'
        "contributor = Raising()\n"
    )
    return tree


def secret_with_mode(site, tmp_path, mode):
    copy = tmp_path / "other_secret"
    copy.write_text(site.idp.client_secret + "\n")
    copy.chmod(mode)
    return site.idp.section().replace(str(site.idp.secret_file), str(copy))


def wrong_ca(site, tmp_path):
    (tmp_path / "other-ca").mkdir()
    other = keys.Ca(tmp_path / "other-ca")
    return site.idp.section().replace(str(site.idp.ca_file), str(other.pem))


def lie(**lies):
    def apply(site, tmp_path):
        for name, value in lies.items():
            setattr(site.idp.lies, name, value)
        return site.idp.section()

    return apply


STATES = {
    "empty-section": lambda s, t: "",
    "issuer-missing": lambda s, t: without(s.idp.section(), "issuer"),
    "client-id-missing": lambda s, t: without(s.idp.section(), "client_id"),
    "wrong-type": lambda s, t: without(s.idp.section(), "issuer") + "issuer = 5\n",
    "unknown-key": lambda s, t: s.idp.section() + 'insecure = "yes"\n',
    "secret-unreadable": lambda s, t: secret_with_mode(s, t, 0o000),
    "secret-world-readable": lambda s, t: secret_with_mode(s, t, 0o644),
    "bad-ca": wrong_ca,
    "provider-down": lie(down=True),
    "provider-signs-with-another-key": lie(other_key=True),
    "register-raises": lambda s, t: s.idp.section(),
}


def shut(site):
    """Nothing the plugin offers ends in a session."""
    session = site.browser()
    started = session.post(BEGIN, {"purpose": "login"})
    bodies = [{}, {"purpose": "login", "state": "x" * 22, "code": "x", "iss": site.idp.issuer}]
    if started.status == 200:  # go all the way through with a real answer
        bodies.append(start_sign_in(site, session))
    for body in bodies:
        reply = session.post(VERIFY, body)
        assert reply.status in (403, 404), (reply.status, reply.body)
        assert not reply.cookies
    assert session.get("/api/session").status == 401
    return started


@pytest.mark.parametrize("state", STATES)
def test_fail_closed_and_the_local_way_stays(site, tmp_path, state):
    list_alice(site)  # so that nothing but the broken state stands in the way
    if state == "register-raises":
        paths = json.dumps([str(raising_tree(tmp_path))])
        (site.paths.config_d / "10-plugins.toml").write_text(f"[plugins]\npaths = {paths}\n")
    site.configure(STATES[state](site, tmp_path))
    site.start()
    started = shut(site)
    assert (started.status == 200) == (state == "provider-signs-with-another-key")
    # the local way in
    assert site.browser().get("/login").status == 200
    assert site.browser().get("/login/state").status == 200
    assert pair_in(site).get("/api/session").status == 200
    listed = json.loads(site.orberad("web", "login", "list", "--json").stdout)
    assert subject(site) in json.dumps(listed)
    site.orberad("web", "login", "remove", "identity", "login-oidc", subject(site))
    assert subject(site) not in site.orberad("web", "login", "list", "--json").stdout


@pytest.mark.parametrize("endpoint", ["discovery", "token"])
def test_a_hanging_provider_holds_up_nothing_else(site, endpoint):
    list_alice(site)
    site.start()
    body = None
    if endpoint == "token":
        waiting = site.browser()
        body = start_sign_in(site, waiting)
    site.idp.lies.hang_s = 8.0
    path, sent = (VERIFY, body) if body else (BEGIN, {"purpose": "login"})
    statuses = []

    def hang():
        statuses.append(
            site.browser()
            .raw(
                "POST",
                path,
                json.dumps(sent).encode(),
                {"origin": site.url, "content-type": "application/json"},
                timeout=30,
            )
            .status
        )

    held = threading.Thread(target=hang)
    held.start()
    time.sleep(0.5)
    for check in (
        lambda: site.browser().get("/login").status,
        lambda: site.browser().get("/login/state").status,
        lambda: pair_in(site).get("/api/session").status,
    ):
        began = time.monotonic()
        assert check() == 200
        assert time.monotonic() - began < 2.0
    # a second sign-in does not queue behind the first: with discovery cached it starts, else
    # it is refused at once
    began = time.monotonic()
    assert site.browser().post(BEGIN, {"purpose": "login"}).status == (200 if body else 403)
    assert time.monotonic() - began < 2.0
    assert held.is_alive()
    held.join(30)
    assert statuses == [403]


def test_a_hanging_provider_holds_up_no_shutdown(site):
    """A stop while a token request hangs ends within the request's own time limit."""
    list_alice(site)
    site.start()
    body = start_sign_in(site, site.browser())
    site.idp.lies.hang_s = 30.0

    def hang():
        with contextlib.suppress(OSError):
            site.browser().raw(
                "POST",
                VERIFY,
                json.dumps(body).encode(),
                {"origin": site.url, "content-type": "application/json"},
                timeout=40,
            )

    threading.Thread(target=hang, daemon=True).start()
    time.sleep(1.0)
    began = time.monotonic()
    site.server.process.send_signal(signal.SIGTERM)
    site.server.process.wait(30)
    site.server = None
    assert time.monotonic() - began < 7.0  # the token request waits 5 s at most (TOKEN_TIMEOUT_S)


# -- a public server

PUBLIC = "https://agents.example.com"


def test_a_public_server_with_nobody_listed_does_not_start(site):
    site.configure("", public_url=PUBLIC)
    done = subprocess.run(
        [sys.executable, "-P", "-c", PERSON, "web", "serve", "--json", "--port", str(site.port)],
        env={**os.environ, **site.env},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 2, done.stderr
    assert "No sign-in method fits" in done.stderr


@pytest.mark.parametrize("state", ["empty-section", "wrong-type", "register-raises"])
def test_a_public_server_with_only_this_broken_method_does_not_start(site, tmp_path, state):
    """The listed identity counts for nothing while the settings cannot work."""
    list_alice(site)
    if state == "register-raises":
        paths = json.dumps([str(raising_tree(tmp_path))])
        (site.paths.config_d / "10-plugins.toml").write_text(f"[plugins]\npaths = {paths}\n")
    site.configure(STATES[state](site, tmp_path), public_url=PUBLIC)
    with pytest.raises(AssertionError, match="No sign-in method fits"):
        site.start()


def test_a_public_server_starts_while_the_provider_does_not_answer(site):
    """A passing fault: the sessions there are must go on working."""
    list_alice(site)
    site.idp.lies.down = True
    site.configure(public_url=PUBLIC)
    site.start()


# -- side by side


def set_password(site):
    """`orberad web login add password --totp`, answering as a person would."""
    command = ["web", "login", "add", "password", "--totp", "--password-stdin"]
    with subprocess.Popen(
        [sys.executable, "-P", "-u", "-c", PERSON, *command],
        env={**os.environ, **site.env},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        process.stdin.write(PASSWORD + "\n")
        process.stdin.flush()
        secret = None
        for line in process.stdout:
            if found := re.search(r"type the secret: ([A-Z2-7 ]+)", line):
                secret = found[1].replace(" ", "")
                break
        assert secret, "no authenticator secret was shown"
        step = int(time.time() // 30)
        process.communicate(totp.at(secret, step) + "\n", timeout=60)
        assert process.returncode == 0
    return secret, step


def password_in(site, secret, step, password=PASSWORD):
    session = site.browser()
    body = {"purpose": "login", "password": password, "otp": totp.at(secret, step + 1)}
    reply = session.post("/login/password/verify", body)
    if reply.status == 200:
        keep_cookie(session, reply)
    return reply, session


def test_an_identity_of_one_method_never_signs_in_through_another(site):
    others = Identities(site.paths)
    for provider in ("password", "login-proxy", "login-cloudflare", "tailscale"):
        others.add(provider, subject(site))
    site.start()
    reply, session = sign_in(site)
    assert reply.status == 403 and not session.cookie
    others.add("login-oidc", "owner")  # the subject the password signs in as
    secret, step = set_password(site)
    others.remove("password", "owner")
    reply, session = password_in(site, secret, step)
    assert reply.status == 403 and not session.cookie


def test_answers_and_failures_of_one_method_do_not_touch_another(site):
    list_alice(site)
    secret, step = set_password(site)
    site.start()
    waiting = site.browser()
    callback = start_sign_in(site, waiting)
    for body in (callback, {**callback, "password": PASSWORD}):
        reply = waiting.post("/login/password/verify", body)
        assert reply.status == 403 and not reply.cookies
    attempt = {"purpose": "login", "password": PASSWORD, "otp": totp.at(secret, step + 1)}
    reply = site.browser().post(VERIFY, attempt)
    assert reply.status == 403 and not reply.cookies
    assert waiting.post(VERIFY, callback).status == 200  # its state was left alone
    for _ in range(5):
        assert site.browser().post(VERIFY, {**callback, "state": "y" * 22}).status == 403
    assert password_in(site, secret, step)[0].status == 200
    wrong = [password_in(site, secret, step, "wrong password")[0].status for _ in range(8)]
    assert set(wrong) <= {403, 429} and wrong[-1] == 429  # the password is locked for a while
    assert sign_in(site)[0].status == 200  # and this method is not


@pytest.mark.parametrize("gone", ["login-oidc", "password"])
def test_removing_one_method_leaves_the_other_signed_in(site, gone):
    list_alice(site)
    secret, step = set_password(site)
    site.start()
    reply, by_oidc = sign_in(site)
    assert reply.status == 200
    reply, by_password = password_in(site, secret, step)
    assert reply.status == 200
    if gone == "login-oidc":
        site.orberad("web", "login", "remove", "identity", "login-oidc", subject(site))
        out, kept = by_oidc, by_password
    else:
        site.orberad("web", "login", "remove", "password")
        out, kept = by_password, by_oidc
    assert out.get("/api/session").status == 401
    assert kept.get("/api/session").status == 200


def test_revoking_one_device_leaves_the_other(site):
    list_alice(site)
    site.start()
    reply, by_oidc = sign_in(site)
    assert reply.status == 200
    paired = pair_in(site)
    site.orberad("web", "revoke", by_oidc.get("/api/session").json()["device"]["id"])
    assert by_oidc.get("/api/session").status == 401
    assert paired.get("/api/session").status == 200


def test_a_broken_provider_hides_no_other_method(site):
    list_alice(site)
    secret, step = set_password(site)
    site.configure("[plugins.login-oidc]\nissuer = 5\n")
    site.start()
    methods = {m["id"]: m for m in site.browser().get("/login/state").json()["methods"]}
    assert methods["password"]["ok"] and methods["pair"]["ok"]
    assert methods["login-oidc"]["ok"] is False
    assert password_in(site, secret, step)[0].status == 200


def test_proxy_headers_are_ignored_without_trust(site):
    Identities(site.paths).add("login-proxy", "alice")
    list_alice(site)
    site.start()
    headers = {
        "remote-user": "alice",
        "x-forwarded-user": "alice",
        "tailscale-user-login": "alice@example.com",
        "cf-access-authenticated-user-email": "alice@example.com",
    }
    assert site.browser().get("/api/session", headers=headers).status == 401
    session = site.browser()
    body = start_sign_in(site, session)
    reply = session.post(VERIFY, body, headers=headers)
    assert reply.status == 200, reply.body
    keep_cookie(session, reply)
    assert session.get("/api/session").json()["device"]["method"] == "login-oidc"


def test_the_server_is_a_real_one(site):
    site.start()
    assert isinstance(site.server, ServerProcess)
    assert "--fixture" not in site.server.process.args
