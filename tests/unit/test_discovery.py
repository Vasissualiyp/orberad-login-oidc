from __future__ import annotations

import json
import threading

import pytest
from tests.fakeidp import FakeIdp

from orberad_login_oidc import discovery


@pytest.fixture
def idp(tmp_path):
    with FakeIdp(tmp_path / "idp") as running:
        yield running


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def make(idp, **over):
    return discovery.Discovery(over.pop("issuer", idp.issuer), ca_file=str(idp.ca_file), **over)


def fails(found, code):
    with pytest.raises(discovery.DiscoveryError) as caught:
        found.get()
    assert caught.value.code == code == str(caught.value)
    return caught.value


def test_good_discovery(idp):
    ends = make(idp).get()
    assert ends.issuer == idp.issuer and ends.token_endpoint == f"{idp.issuer}/token"
    assert ends.algorithms == ("RS256",) and ends.pkce_methods == ("S256",)
    assert not ends.iss_parameter


def test_issuer_must_match_byte_for_byte(idp):
    fails(make(idp, issuer=idp.issuer + "/"), "issuer")
    idp.lies.discovery_issuer = "https://evil.example.com"
    fails(make(idp), "issuer")


def test_http_endpoint(idp):
    idp.lies.http_endpoint = True
    fails(make(idp), "endpoint")


@pytest.mark.parametrize(
    "url", ["https://a@x.example.com/t", "https://x.example.com/t#f", "https:///t", "file:///t"]
)
def test_other_bad_endpoints(url):
    doc = json.dumps(
        {
            "issuer": "https://i.example.com",
            "authorization_endpoint": url,
            "token_endpoint": "https://i.example.com/t",
            "jwks_uri": "https://i.example.com/k",
        }
    )
    found = discovery.Discovery("https://i.example.com", fetch=lambda _: doc.encode())
    fails(found, "endpoint")


def test_redirecting_discovery(idp):
    idp.lies.redirect_discovery = True
    assert fails(make(idp), "fetch").detail == "redirect"
    assert ("GET", "/elsewhere") not in idp.requests


def test_huge_discovery(idp):
    idp.lies.huge_discovery = True
    assert fails(make(idp), "fetch").detail == "size"


@pytest.mark.parametrize("name", ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"])
def test_missing_field(idp, name):
    idp.lies.drop_discovery = (name,)
    fails(make(idp), "fields")


def test_no_s256(idp):
    idp.lies.no_pkce_s256 = True
    fails(make(idp), "fields")


def test_cached_for_an_hour(idp):
    clock = Clock()
    found = make(idp, clock=clock)
    for minute in range(60):
        clock.now = 1000.0 + minute * 60
        found.get()
    assert len(idp.requests) == 1
    clock.now = 1000.0 + 3600
    found.get()
    assert len(idp.requests) == 2


def test_backoff_after_failure(idp):
    idp.lies.down = True
    clock = Clock()
    found = make(idp, clock=clock)
    fails(found, "fetch")
    for second in range(1, 30):
        clock.now = 1000.0 + second
        fails(found, "backoff")
    assert len(idp.requests) == 1
    clock.now = 1030.0
    idp.lies.down = False
    found.get()
    assert len(idp.requests) == 2


def test_single_flight():
    entered, release = threading.Event(), threading.Event()
    calls = []

    def slow(url):
        calls.append(url)
        entered.set()
        assert release.wait(10)
        raise OSError("down")

    found = discovery.Discovery("https://i.example.com", fetch=slow)
    first = threading.Thread(target=lambda: fails(found, "fetch"))
    first.start()
    assert entered.wait(10)
    fails(found, "busy")
    release.set()
    first.join(10)
    assert calls == ["https://i.example.com/.well-known/openid-configuration"]


def test_iss_parameter_flag(idp):
    idp.lies.announce_iss = True
    assert make(idp).get().iss_parameter
