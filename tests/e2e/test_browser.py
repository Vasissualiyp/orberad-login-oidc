"""Sign-in as a person sees it: the login page, the provider's page, the app or the refusal."""

from __future__ import annotations

import json
import shlex

import pytest
from orberad.testing.browser import (
    DESKTOP,
    PHONE,
    assert_clean,
    browser_page,
    watch_console,
)
from tests.fakeidp import FakeIdp
from tests.support.real import Site

pytestmark = pytest.mark.e2e

LOOKS = [
    pytest.param(size, scheme, id=f"{name}-{scheme}")
    for name, size in (("desktop", DESKTOP), ("phone", PHONE))
    for scheme in ("light", "dark")
]


@pytest.fixture
def site(tmp_path):
    with FakeIdp(tmp_path / "idp", form=True) as idp, Site(tmp_path, idp=idp) as made:
        made.configure()
        made.start("--fixture")
        made.orberad("web", "login", "add", "identity", "login-oidc", f"{idp.issuer} alice")
        yield made


def open_provider(page, site, shot):
    page.goto(f"{site.url}/login")
    button = page.get_by_role("button", name="Continue with Single sign-on")
    button.wait_for()
    shot("login")
    button.click()
    approve = page.get_by_role("button", name="Sign in as")
    approve.wait_for()
    shot("idp")
    return approve


def shooter(page, tmp_path, request):
    def shot(name):
        path = tmp_path / f"{request.node.callspec.id}-{name}.png"
        page.screenshot(path=str(path))
        print(path)

    return shot


@pytest.mark.parametrize(("size", "scheme"), LOOKS)
def test_sign_in_with_single_sign_on(site, tmp_path, request, size, scheme):
    with browser_page(viewport=size, color_scheme=scheme, ignore_https_errors=True) as page:
        watch = watch_console(page)
        page.add_init_script(
            "if (!localStorage.getItem('orberad.view'))"
            " localStorage.setItem('orberad.view', JSON.stringify('list'))"
        )
        shot = shooter(page, tmp_path, request)
        open_provider(page, site, shot).click()
        page.wait_for_url("**/app/**")
        page.locator(".list").wait_for()
        shot("signed-in")
        assert page.evaluate("fetch('/api/session').then((r) => r.json())")["device"]["method"] == (
            "login-oidc"
        )
        assert_clean(watch)


@pytest.mark.parametrize(("size", "scheme"), LOOKS)
def test_refused_sign_in_shows_the_plain_error(site, tmp_path, request, size, scheme):
    site.idp.user["sub"] = "mallory"
    with browser_page(viewport=size, color_scheme=scheme, ignore_https_errors=True) as page:
        watch = watch_console(page)
        watch.allow("403")  # the browser's own note about the refused request
        shot = shooter(page, tmp_path, request)
        open_provider(page, site, shot).click()
        page.get_by_text("That sign-in did not work.").wait_for()
        page.get_by_role("link", name="Back to sign in").wait_for()
        assert "code=" not in page.url and "state=" not in page.url
        shot("refused")
        assert page.evaluate("fetch('/api/session').then((r) => r.status)") == 401
        watch.allow("401")
        assert_clean(watch)


def test_first_sign_in_with_only_what_the_commands_say(tmp_path):
    """A new owner: no button, then the button, a refusal, the listing, and in."""

    def identity():
        checks = json.loads(site.orberad("login-oidc", "check", "--json").stdout)["checks"]
        return next(c for c in checks if c["id"] == "identity")

    with FakeIdp(tmp_path / "idp", form=True) as idp, Site(tmp_path, idp=idp) as site:
        site.configure()
        site.start("--fixture")
        with browser_page(ignore_https_errors=True) as page:
            button = page.get_by_role("button", name="Continue with Single sign-on")
            page.goto(f"{site.url}/login")
            page.get_by_role("button", name="Pair", exact=True).wait_for()
            assert button.count() == 0
            show, see = [shlex.split(line)[1:] for line in identity()["fix"].splitlines()]
            site.orberad(*show)
            open_provider(page, site, lambda name: None).click()
            page.get_by_text("That sign-in did not work.").wait_for()
            assert page.evaluate("fetch('/api/session').then((r) => r.status)") == 401
            row = json.loads(site.orberad(*see, "--json").stdout)["seen"][0]
            site.orberad(*shlex.split(row["command"])[1:])
            assert identity()["status"] == "ok"
            open_provider(page, site, lambda name: None).click()
            page.wait_for_url("**/app/**")
        listed = json.loads(site.orberad("web", "login", "list", "--json").stdout)
        assert [e["subject"] for e in listed["identities"]] == [f"{idp.issuer} alice"]
