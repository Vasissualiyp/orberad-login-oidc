from __future__ import annotations

import json
import threading

import pytest
from agentctl_core.kernel.store import JsonStore
from cryptography.hazmat.primitives.asymmetric import rsa
from tests.support.keys import Ca, jwk, rsa_key
from tests.support.keys import jwks as document
from tests.support.tlsserver import TlsServer

from actl_login_oidc import jwks, jwt

URL = "https://idp.example.com/jwks"
START = 1_900_000_000.0


class Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> float:
        return self.now


class Fetch:
    """Answers with the current keys, or raises."""

    def __init__(self, *kids: str) -> None:
        self.calls = 0
        self.body = b""
        self.error: Exception | None = None
        self.serve(*(kids or ("k1",)))

    def serve(self, *kids: str) -> None:
        self.body = json.dumps(document(*(jwk(rsa_key(), kid=kid) for kid in kids))).encode()

    def __call__(self, url: str) -> bytes:
        self.calls += 1
        if self.error:
            raise self.error
        return self.body


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path):
    return JsonStore(tmp_path / "jwks.json")


def make(store, clock, fetch, url=URL):
    return jwks.KeySet(url, store, fetch=fetch, clock=clock)


def kids(keys):
    return None if keys is None else [k.kid for k in keys]


def test_first_use_fetches_and_stores(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    assert keys.status()["closed"] and fetch.calls == 0
    assert kids(keys.keys("k1")) == ["k1"]
    doc = store.read()
    assert (doc["v"], doc["url"], doc["fetched_at"], doc["failed_at"]) == (1, URL, START, None)
    assert [sorted(e) for e in doc["keys"]] == [["e", "kid", "kty", "n", "use"]]
    assert keys.status() == {
        "url": URL,
        "kids": ["k1"],
        "count": 1,
        "fetched_at": START,
        "failed_at": None,
        "age_s": 0,
        "closed": False,
    }
    assert doc["keys"][0]["n"] not in json.dumps(keys.status())


def test_refresh_after_an_hour(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys()
    clock.now += 3600
    keys.keys("k1")
    assert fetch.calls == 2
    assert store.read()["fetched_at"] == clock.now


def test_no_refresh_before(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys()
    clock.now += 3599
    keys.keys("k1")
    keys.keys()
    assert fetch.calls == 1


def test_scheduled_tries_are_spaced(store, clock):
    fetch = Fetch()
    fetch.error = OSError("down")
    keys = make(store, clock, fetch)
    for _ in range(5):
        assert keys.keys("k1") is None
        clock.now += 10
    assert fetch.calls == 1
    clock.now += 10
    keys.keys()
    assert fetch.calls == 2
    clock.now -= 1000  # a try time in the future does not hold up the next one
    keys.keys()
    assert fetch.calls == 3


def test_unknown_kid_refetches_once_a_minute(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys("k1")
    for number in range(100):
        clock.now = START + number * 0.59
        keys.keys(f"random-{number}")
    assert fetch.calls == 2
    clock.now = START + 61
    keys.keys("random")
    assert fetch.calls == 3


def test_unknown_kid_first_of_all(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    for number in range(100):
        clock.now = START + number * 0.59
        keys.keys(f"random-{number}")
    assert fetch.calls == 1
    clock.now = START + 60
    keys.keys("random")
    assert fetch.calls == 2


def test_rotated_kid_is_found_at_once(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys("k1")
    fetch.serve("k2")
    clock.now += 5
    assert kids(keys.keys("k2")) == ["k2"]
    assert fetch.calls == 2


@pytest.mark.parametrize(
    "error", [OSError("down"), ValueError("bad"), RuntimeError("anything")], ids=type
)
def test_failed_fetch_keeps_old_keys(store, clock, error):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys()
    fetch.error = error
    clock.now += 4000
    assert kids(keys.keys("k1")) == ["k1"]
    assert store.read()["failed_at"] == clock.now
    assert store.read()["fetched_at"] == START
    fetch.error = None
    clock.now += 60
    keys.keys()
    assert store.read()["failed_at"] is None


def test_closed_after_a_day_without_a_good_fetch(store, clock):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys()
    fetch.error = OSError("down")
    clock.now = START + 86399
    assert kids(keys.keys("k1")) == ["k1"]
    clock.now = START + 86400
    assert keys.keys("k1") is None
    status = keys.status()
    assert status["closed"] and status["age_s"] == 86400 and status["count"] == 1


def test_keys_gone_from_a_good_fetch_are_gone(store, clock):
    fetch = Fetch("k1", "k2")
    keys = make(store, clock, fetch)
    assert kids(keys.keys()) == ["k1", "k2"]
    fetch.serve("k2")
    clock.now += 3600
    assert kids(keys.keys("k2")) == ["k2"]


def seed(store, *, url=URL, fetched_at=START, kid="old"):
    store.write(
        {
            "url": url,
            "fetched_at": fetched_at,
            "failed_at": None,
            "keys": [jwk(rsa_key(), kid=kid)],
        }
    )


def test_cache_of_another_url_is_ignored(store, clock):
    seed(store, url="https://other.example.com/jwks")
    fetch = Fetch()
    fetch.error = OSError("down")
    keys = make(store, clock, fetch)
    assert keys.keys("old") is None and fetch.calls == 1
    # The failure must not turn the other URL's keys into this one's.
    doc = store.read()
    assert (doc["url"], doc["keys"], doc["failed_at"]) == (URL, [], START)
    assert keys.keys("old") is None
    fetch.error = None
    clock.now += 60
    assert kids(keys.keys()) == ["k1"]


@pytest.mark.parametrize("ahead", [301, 10**9, float("inf"), "soon", True, None, 10**400])
def test_future_fetched_at_is_ignored(store, clock, ahead):
    value = START + ahead if type(ahead) is int and ahead < 10**100 else ahead
    seed(store, fetched_at=value)
    fetch = Fetch()
    fetch.error = OSError("down")
    keys = make(store, clock, fetch)
    assert keys.keys("old") is None
    assert fetch.calls == 1
    assert keys.status()["closed"]


def test_clock_set_back_is_closed(store, clock):
    seed(store)
    fetch = Fetch()
    fetch.error = OSError("down")
    keys = make(store, clock, fetch)
    clock.now = START - 300
    assert kids(keys.keys("old")) == ["old"]
    clock.now = START - 301
    assert keys.keys("old") is None


def test_one_fetch_at_a_time(store, clock):
    seed(store, fetched_at=START - 4000)
    entered, release = threading.Event(), threading.Event()
    fetch = Fetch()

    def slow(url):
        entered.set()
        assert release.wait(10)
        return fetch(url)

    keys = make(store, clock, slow)
    first = threading.Thread(target=keys.keys)
    first.start()
    assert entered.wait(10)
    clock.now += 100  # past the spacing: only the running fetch holds the second one back
    assert kids(keys.keys("unknown")) == ["old"]
    assert keys.refresh() is False
    release.set()
    first.join(10)
    assert fetch.calls == 1


def test_no_lock_held_during_fetch(store, clock):
    entered, release = threading.Event(), threading.Event()
    fetch = Fetch()

    def slow(url):
        entered.set()
        assert release.wait(10)
        return fetch(url)

    keys = make(store, clock, slow)
    first = threading.Thread(target=keys.keys)
    first.start()
    assert entered.wait(10)
    taken = threading.Event()

    def take():
        with store.lock():
            taken.set()

    other = threading.Thread(target=take, daemon=True)
    other.start()
    assert taken.wait(5)
    release.set()
    first.join(10)


@pytest.mark.parametrize(
    "body",
    [
        b'{"keys": []}',
        b"{}",
        b"not json",
        b'{"keys":[],"keys":[]}',
        json.dumps(
            document(jwk(rsa.generate_private_key(public_exponent=65537, key_size=1024)))
        ).encode(),
    ],
    ids=["empty", "no-keys", "not-json", "duplicate-member", "weak"],
)
def test_empty_or_weak_jwks_is_a_failure(store, clock, body):
    fetch = Fetch()
    keys = make(store, clock, fetch)
    keys.keys()
    fetch.body = body
    clock.now += 3600
    assert keys.refresh() is False
    assert kids(keys.keys("k1")) == ["k1"]
    assert store.read()["failed_at"] == clock.now


def test_refresh_is_spaced_too(store, clock):
    """A caller cannot make fetches faster than the key set allows."""
    fetch = Fetch()
    keys = make(store, clock, fetch)
    assert keys.refresh() is True
    for _ in range(5):
        assert keys.refresh() is False
    assert fetch.calls == 1
    clock.now += 60
    assert keys.refresh() is True and fetch.calls == 2


def test_another_process_refresh_is_seen(store, clock):
    fetch = Fetch()
    first = make(store, clock, fetch)
    assert kids(first.keys()) == ["k1"]
    other = Fetch("k2")
    assert make(JsonStore(store.path), clock, other).refresh()
    assert kids(first.keys("k2")) == ["k2"]
    assert fetch.calls == 1


def test_damaged_store_is_closed_not_an_error(store, clock):
    store.path.write_text('{"v": 99}')
    fetch = Fetch()
    keys = make(store, clock, fetch)
    assert keys.keys("k1") is None
    assert keys.status()["closed"]


@pytest.mark.parametrize(
    "url",
    [
        "http://idp.example.com/jwks",
        "https:///jwks",
        "https://user@idp.example.com/jwks",
        "https://idp.example.com/jwks#x",
        "https://idp.example.com/jwks#",
        "file:///etc/hostname",
        "idp.example.com",
    ],
)
def test_https_only_url(store, url):
    with pytest.raises(ValueError):
        jwks.KeySet(url, store)


def test_default_fetch_is_https_with_the_given_ca(store, tmp_path):
    ca = Ca(tmp_path / "ca")
    body = json.dumps(document(jwk(rsa_key()))).encode()

    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(body)

    with TlsServer(handler, ca) as server:
        assert jwks.KeySet(server.url, store).keys() is None
        trusting = jwks.KeySet(server.url, store, ca_file=str(ca.pem))
        found = trusting.keys()
        assert [k.kid for k in found] == ["k1"]
        assert isinstance(found[0], jwt.Key)
