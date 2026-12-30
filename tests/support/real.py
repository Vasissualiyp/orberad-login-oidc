"""A real server with the plugin, the stand-in provider and the person at the keyboard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from orberad.kernel.paths import Paths
from orberad.testing.plugins import home_with
from orberad.testing.web import (
    PERSON,
    SESSION_COOKIE,
    HttpSession,
    ServerProcess,
    free_port,
)
from tests.fakeidp import FakeIdp, browse

ROOT = Path(__file__).resolve().parent.parent.parent
CALLBACK = "/login/login-oidc/callback"
NETGUARD = "tests.support.netguard:CONTRIBUTOR"


class Site:
    """One installation: its own ORBERAD_HOME, a port, and a provider that may be configured."""

    def __init__(self, base: Path, *, idp: FakeIdp | None = None, trees=(ROOT,)) -> None:
        self.port = free_port()
        self.url = f"http://localhost:{self.port}"
        self.home = home_with(list(trees), base / "home")
        self.paths = Paths.from_env({"ORBERAD_HOME": str(self.home)})
        self.idp = idp
        if idp:
            idp.redirect_uris.append(self.url + CALLBACK)
        self.server: ServerProcess | None = None
        path = [str(ROOT), os.environ.get("PYTHONPATH", "")]
        self.env = {
            "ORBERAD_HOME": str(self.home),
            # Only the guard: the plugin itself comes through [plugins] paths, as installed.
            "ORBERAD_CONTRIB": NETGUARD,
            "PYTHONPATH": os.pathsep.join(p for p in path if p),
        }

    def configure(self, section: str | None = None, *, public_url: str | None = None) -> None:
        """Write config.toml; `section` replaces the provider's own."""
        if section is None:
            section = self.idp.section() if self.idp else ""
        text = (
            f'[web]\npublic_url = "{self.url if public_url is None else public_url}"\n'
            f'[[web.listen]]\naddress = "127.0.0.1:{self.port}"\n{section}'
        )
        self.paths.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.paths.config_file.write_text(text, encoding="utf-8")

    def start(self, *args: str) -> Site:
        self.server = ServerProcess(*args, env=self.env, port=self.port)
        return self

    def stop(self) -> None:
        if self.server:
            self.server.stop()
            self.server = None

    def __enter__(self) -> Site:
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def orberad(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        done = subprocess.run(
            [sys.executable, "-P", "-c", PERSON, *args],
            env={**os.environ, **self.env},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if check and done.returncode != 0:
            raise AssertionError(
                f"orberad {args} said {done.returncode}: {done.stderr}{done.stdout}"
            )
        return done

    def browser(self) -> HttpSession:
        return HttpSession(self.url + "/")

    def audit(self) -> list[dict]:
        path = self.paths.auth_dir / "audit.jsonl"
        lines = path.read_text().splitlines() if path.exists() else []
        return [json.loads(line) for line in lines]


def keep_cookie(session: HttpSession, reply) -> None:
    for line in reply.cookies:
        cookie = line.partition(";")[0]
        if SESSION_COOKIE.fullmatch(cookie):
            session.cookie, session.token = cookie, cookie.partition("=")[2]


def start_sign_in(site: Site, session: HttpSession, provider: str = "login-oidc") -> dict:
    """Begin, visit the provider, return the body the callback page would post."""
    started = session.post(f"/login/{provider}/begin", {"purpose": "login"})
    assert started.status == 200, started.body
    url = started.json()["redirect"]
    assert urlsplit(url).scheme == "https"
    return {"purpose": "login", **browse(url, site.idp.ca_file)}


def sign_in(site: Site, session: HttpSession | None = None):
    """(reply of verify, session); the session holds the cookie when it was let in."""
    session = session or site.browser()
    reply = session.post("/login/login-oidc/verify", start_sign_in(site, session))
    if reply.status == 200:
        keep_cookie(session, reply)
    return reply, session


def pair_in(site: Site) -> HttpSession:
    """The local way: `orberad web pair` in a terminal, the code given to the login page."""
    found = json.loads(site.orberad("web", "pair", "--json").stdout)
    session = site.browser()
    reply = session.post("/login/pair", {"code": found["code"], "name": "test"})
    assert reply.status == 200, reply.body
    keep_cookie(session, reply)
    return session
