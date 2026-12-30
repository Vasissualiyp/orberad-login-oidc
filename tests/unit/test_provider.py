from __future__ import annotations

import base64
import hashlib
import logging
import time
from urllib.parse import parse_qsl, urlsplit

import pytest
from agentctl_core.auth.challenges import PER_CLIENT
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.clock import FakeClock
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.store import JsonStore
from tests.fakeidp import FakeIdp, browse

from actl_login_oidc import config, fetch, jwt, provider, seen

PUBLIC = "http://localhost:8790"


def context(**over):
    base = {
        "public_origin": PUBLIC,
        "secure": True,
        "rp_id": "localhost",
        "listener": "default",
        "trust": "none",
        "client": "127.0.0.1",
    }
    return LoginContext(**{**base, **over})


@pytest.fixture
def idp(tmp_path):
    with FakeIdp(tmp_path / "idp") as running:
        running.redirect_uris.append(PUBLIC + provider.CALLBACK)
        yield running


def settings_for(idp, public_url=PUBLIC, **over):
    section = {
        "issuer": idp.issuer,
        "client_id": idp.client_id,
        "ca_file": str(idp.ca_file),
        "client_secret_file": str(idp.secret_file),
        **over,
    }
    found = config.parse(section, public_url)
    assert found.state == "ok", found.problems
    return found


@pytest.fixture
def make(idp, tmp_path):
    def build(*, clock=None, fetch_post=None, public_url=PUBLIC, **over):
        found = settings_for(idp, public_url, **over)
        return provider.OidcProvider(
            lambda: found,
            JsonStore(tmp_path / "jwks.json"),
            seen.Seen(JsonStore(tmp_path / "seen.json"), clock=clock),
            clock=clock,
            fetch_post=fetch_post,
        )

    return build


def answer(made, idp, ctx=None):
    """begin, then what the browser brings back from the provider."""
    ctx = ctx or context()
    url = made.begin(ctx, {"purpose": "login"})["redirect"]
    return {"purpose": "login", **browse(url, idp.ca_file)}


def login(made, idp, **over):
    return made.verify(context(), {**answer(made, idp), **over})


def refused(code, call):
    with pytest.raises(Denied) as caught:
        call()
    assert caught.value.code == code


def test_there_and_back(make, idp):
    identity = login(make(), idp)
    assert identity.provider == "login-oidc"
    assert identity.subject == f"{idp.issuer} alice"
    assert identity.amr == ("sso",) and identity.device_hint is None
    assert identity.label == "alice@example.com"


def test_authorize_url_parameters(make, idp):
    redirect = make().begin(context(), {})["redirect"]
    assert redirect.startswith(f"{idp.issuer}/authorize?")
    query = dict(parse_qsl(urlsplit(redirect).query))
    assert set(query) == {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    }
    assert query["response_type"] == "code" and query["client_id"] == idp.client_id
    assert query["redirect_uri"] == PUBLIC + "/login/login-oidc/callback"
    assert query["scope"] == "openid" and query["code_challenge_method"] == "S256"
    assert len(query["state"]) == 22 and len(query["nonce"]) >= 32
    made = make(max_age_s=300, prompt="login", scopes=["openid", "email"])
    query = dict(parse_qsl(urlsplit(made.begin(context(), {})["redirect"]).query))
    assert (query["max_age"], query["prompt"], query["scope"]) == ("300", "login", "openid email")


def test_the_challenge_is_of_the_verifier_sent(make, idp):
    made = make()
    url = made.begin(context(), {})["redirect"]
    made.verify(context(), {"purpose": "login", **browse(url, idp.ca_file)})
    verifier = idp.token_requests[-1]["code_verifier"]
    assert len(verifier) == 64
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    assert dict(parse_qsl(urlsplit(url).query))["code_challenge"] == challenge


@pytest.mark.parametrize(
    "method", ["client_secret_basic", "client_secret_post", "none"], ids=["basic", "post", "none"]
)
def test_each_token_auth(make, idp, method):
    idp.token_auth = method
    over = {"token_auth": method}
    if method == "none":
        over["client_secret_file"] = ""
    assert login(make(**over), idp).subject.endswith(" alice")
    sent = idp.token_requests[-1]
    assert ("client_secret" in sent) == (method == "client_secret_post")
    assert ("client_id" in sent) == (method != "client_secret_basic")


def test_state_unknown_reused_expired_other_origin_other_purpose(make, idp):
    clock = FakeClock(time.time())
    made = make(clock=clock)
    good = answer(made, idp)
    refused("state", lambda: made.verify(context(), {**good, "state": "x" * 22}))
    refused("state", lambda: made.verify(context(), {**good, "state": ["x"]}))
    refused("state", lambda: made.verify(context(), {"purpose": "login", "code": good["code"]}))
    made.verify(context(), good)
    refused("state", lambda: made.verify(context(), good))
    late = answer(made, idp)
    clock.advance(601)
    refused("state", lambda: made.verify(context(), late))
    clock.advance(-601)
    other = answer(made, idp)
    elsewhere = context(public_origin="http://localhost:1")
    refused("state", lambda: made.verify(elsewhere, other))
    refused("state", lambda: made.verify(context(), other))  # used up by the attempt
    purpose = answer(made, idp)
    refused("state", lambda: made.verify(context(), {**purpose, "purpose": "step_up"}))
    rp = answer(made, idp)
    refused("state", lambda: made.verify(context(rp_id="other"), rp))


def test_state_is_used_up_even_when_refused(make, idp):
    made = make()
    good = answer(made, idp)
    bad = {"purpose": "login", "state": good["state"], "error": "access_denied"}
    refused("idp_error", lambda: made.verify(context(), bad))
    refused("state", lambda: made.verify(context(), good))


@pytest.mark.parametrize("value", [["a"], 1, None, {"a": 1}, "a" * 4097])
def test_non_string_values_refused(make, idp, value):
    made = make()
    refused("callback", lambda: login(made, idp, code=value))
    refused("callback", lambda: login(made, idp, extra=value))


@pytest.mark.parametrize("code", ["", "a b", "a" * 2049, "é"])
def test_bad_code(make, idp, code):
    refused("code", lambda: login(make(), idp, code=code))


def test_idp_error_answer(make, idp):
    idp.lies.error = "access_denied"
    refused("idp_error", lambda: login(make(), idp))
    assert not idp.token_requests


@pytest.mark.parametrize(
    ("param", "announced", "code"),
    [("wrong", False, "iss_param"), ("omit", True, "iss_param"), ("wrong", True, "iss_param")],
)
def test_iss_parameter(make, idp, param, announced, code):
    idp.lies.iss_param, idp.lies.announce_iss = param, announced
    refused(code, lambda: login(make(), idp))
    assert not idp.token_requests


@pytest.mark.parametrize(("param", "announced"), [("omit", False), ("right", True)])
def test_iss_parameter_accepted(make, idp, param, announced):
    idp.lies.iss_param, idp.lies.announce_iss = param, announced
    assert login(make(), idp)


def test_replayed_code(make, idp):
    made = make()
    good = answer(made, idp)
    made.verify(context(), good)
    second = answer(made, idp)
    refused("token_endpoint", lambda: made.verify(context(), {**second, "code": good["code"]}))


def test_replayed_callback_with_lenient_idp(make, idp):
    idp.lies.accept_reused_code = True
    made = make()
    good = answer(made, idp)
    made.verify(context(), good)
    refused("state", lambda: made.verify(context(), good))


def test_code_of_another_attempt_fails_the_verifier(make, idp):
    """PKCE: a code taken from one attempt is worthless in another."""
    idp.lies.accept_reused_code = True
    made = make()
    stolen, mine = answer(made, idp), answer(made, idp)
    refused("token_endpoint", lambda: made.verify(context(), {**mine, "code": stolen["code"]}))


def test_token_answer_rules(make, idp):
    idp.lies.token_type = "mac"
    refused("token_answer", lambda: login(make(), idp))
    idp.lies.token_type = "bEARER"
    assert login(make(), idp)
    idp.lies.no_id_token = True
    refused("token_answer", lambda: login(make(), idp))


@pytest.mark.parametrize(
    ("status", "raw", "code"),
    [
        (400, b"{}", "token_endpoint"),
        (401, b"{}", "token_endpoint"),
        (200, b"nonsense", "token_answer"),
        (200, b'{"token_type":"Bearer","token_type":"Bearer","id_token":"a"}', "token_answer"),
        (200, b'{"token_type":1,"id_token":"a"}', "token_answer"),
        (200, b'{"token_type":"Bearer","id_token":"a"}', "jwt_format"),
    ],
)
def test_token_endpoint_answers(make, idp, status, raw, code):
    made = make(fetch_post=lambda *a, **k: (status, raw))
    refused(code, lambda: login(made, idp))


def later(seconds):
    return int(time.time()) + seconds


BAD_TOKENS = {
    "iss": ({"claims": {"iss": "https://evil.example.com"}}, "jwt_iss"),
    "other-client": ({"claims": {"aud": "someone-else"}}, "jwt_aud"),
    "extra-aud-no-azp": ({"claims": {"aud": ["agentctl-test", "x"]}}, "azp"),
    "azp-other": ({"claims": {"azp": "someone-else"}}, "azp"),
    "azp-null": ({"claims": {"azp": None}}, "azp"),
    "other-key": ({"other_key": True}, "jwt_sig"),
    "alg-none": ({"alg": "none"}, "jwt_format"),
    "hs256": ({"alg": "HS256"}, "jwt_alg"),
    "es256-not-configured": ({"alg": "ES256"}, "jwt_alg"),
    "expired": ({"claims": {"exp": later(-120)}}, "jwt_exp"),
    "iat-future": ({"claims": {"iat": later(600)}}, "jwt_iat"),
    "no-iat": ({"drop": ("iat",)}, "jwt_iat"),
    "two-days": ({"claims": {"exp": later(2 * 86400)}}, "jwt_lifetime"),
    "nonce-changed": ({"claims": {"nonce": "x" * 43}}, "nonce"),
    "nonce-dropped": ({"drop": ("nonce",)}, "nonce"),
    "nonce-number": ({"claims": {"nonce": 1}}, "nonce"),
    "sub-space": ({"claims": {"sub": "a b"}}, "sub"),
    "sub-long": ({"claims": {"sub": "a" * 256}}, "sub"),
    "sub-dropped": ({"drop": ("sub",)}, "sub"),
    "sub-number": ({"claims": {"sub": 7}}, "sub"),
    "at-hash": ({"wrong_at_hash": True}, "at_hash"),
    "too-big": ({"claims": {"groups": ["g" * 100] * 100}}, "jwt_size"),
}


@pytest.mark.parametrize(("lies", "code"), BAD_TOKENS.values(), ids=BAD_TOKENS.keys())
def test_bad_id_tokens(make, idp, tmp_path, lies, code):
    for name, value in lies.items():
        setattr(idp.lies, name, value)
    refused(code, lambda: login(make(), idp))
    assert not (tmp_path / "seen.json").exists()


def test_azp_equal_to_the_client_is_fine(make, idp):
    idp.lies.claims = {"aud": ["agentctl-test", "x"], "azp": "agentctl-test"}
    assert login(make(), idp)


@pytest.mark.parametrize("alg", jwt.ALGORITHMS)
def test_algorithms_from_config(make, idp, alg):
    idp.lies.alg = alg
    assert login(make(algorithms=[alg]), idp)


def test_rs256_is_refused_when_only_es256_is_configured(make, idp):
    refused("jwt_alg", lambda: login(make(algorithms=["ES256"]), idp))


def test_no_kid_single_key(make, idp):
    idp.lies.no_kid = True
    assert login(make(), idp)


def test_no_kid_two_keys(make, idp):
    idp.lies.no_kid = idp.lies.extra_key = True
    refused("jwt_kid", lambda: login(make(), idp))


def test_duplicate_kid_in_jwks(make, idp):
    idp.lies.duplicate_kid = True
    refused("jwt_kid", lambda: login(make(), idp))


def test_key_rotation(make, idp):
    made = make()
    login(made, idp)
    idp.rotate()
    before = idp.requests.count(("GET", "/jwks"))
    assert login(made, idp)
    assert idp.requests.count(("GET", "/jwks")) == before + 1


def test_provider_down(make, idp):
    idp.lies.down = True
    refused("discovery", lambda: make().begin(context(), {}))


def test_provider_down_after_discovery(make, idp):
    made = make()
    good = answer(made, idp)
    idp.lies.down = True
    refused("token_endpoint", lambda: made.verify(context(), good))


def test_slow_token(make, idp):
    def impatient(url, form, **options):
        assert options["timeout"] == provider.TOKEN_TIMEOUT_S
        return fetch.post_form(url, form, **{**options, "timeout": 0.5})

    idp.lies.slow_token_s = 5.0
    made = make(fetch_post=impatient)
    began = time.monotonic()
    refused("token_endpoint", lambda: login(made, idp))
    assert time.monotonic() - began < 3


def test_busy_token_endpoint(make, idp):
    """The bound on requests under way is fetch's (MAX_IN_FLIGHT); its refusal is "busy"."""

    def busy(*args, **kwargs):
        raise fetch.FetchError("busy")

    refused("busy", lambda: login(make(fetch_post=busy), idp))


def test_max_age(make, idp):
    made = make(max_age_s=300)
    assert login(made, idp)
    for claims in (
        {"auth_time": later(-3600)},
        {"auth_time": later(600)},
        {"auth_time": True},
        {"auth_time": str(later(0))},
    ):
        idp.lies.claims = claims
        refused("auth_time", lambda: login(made, idp))
    idp.lies.claims, idp.lies.drop = {}, ("auth_time",)
    refused("auth_time", lambda: login(made, idp))
    assert login(make(), idp)  # off: not asked for


@pytest.mark.parametrize(
    ("claims", "drop", "label"),
    [
        ({"email_verified": False}, (), "alice"),
        ({}, ("email",), "alice"),
        ({"email": 5, "preferred_username": "\x00", "name": "Alice A"}, (), "Alice A"),
        ({}, ("email", "preferred_username"), ""),
    ],
    ids=["unverified", "username", "name", "none"],
)
def test_label_choice(make, idp, claims, drop, label):
    idp.lies.claims, idp.lies.drop = claims, drop
    assert login(make(), idp).label == label


def test_step_up_and_enrol_refused(make, idp):
    made = make()
    for purpose in ("step_up", "enrol", "", None):
        refused("purpose", lambda p=purpose: made.begin(context(), {"purpose": p}))
    refused("purpose", lambda: made.enrol(context(), {}))
    assert made.forget(None) is None
    assert not idp.requests


def test_available_reasons(make, idp):
    made = make()
    assert made.available(context()).ok and made.label == "Single sign-on"
    assert made.available(context(secure=False)).reason == "Needs HTTPS or localhost."
    elsewhere = made.available(context(public_origin="http://127.0.0.1:8790"))
    assert elsewhere.reason == f"Works only at {PUBLIC}."
    assert make(public_url="").available(context()).reason == "Needs web.public_url."
    off = provider.OidcProvider(lambda: config.OFF, None, None)
    assert off.available(context()).reason == "Not set up on this server."
    assert off.label == "Single sign-on"
    broken = provider.OidcProvider(lambda: config.parse({"issuer": 5}), None, None)
    expected = "The settings are not valid; run actl login-oidc check on the host."
    assert broken.available(context()).reason == expected
    for unusable in (off, broken):
        refused("unavailable", lambda u=unusable: u.begin(context(), {}))
        refused("state", lambda u=unusable: u.verify(context(), {}))
    refused("unavailable", lambda: made.begin(context(secure=False), {}))
    assert not idp.requests


def test_configured_is_about_the_settings_alone(make, idp):
    idp.lies.down = True
    assert make().configured() is True
    assert not idp.requests
    for nowhere in ("", "http://192.0.2.5:8080", "http://agents.example.com"):
        assert make(public_url=nowhere).configured() is False
    assert make(public_url="http://localhost:8790").configured() is True
    for settings in (config.OFF, config.parse({"issuer": 5}, PUBLIC)):
        assert provider.OidcProvider(lambda s=settings: s, None, None).configured() is False


def test_one_address_cannot_push_out_the_sign_in_of_another(make, idp):
    made = make()
    mine = answer(made, idp, context(client="192.0.2.7"))
    first = answer(made, idp, context(client="2001:db8::1"))
    for last in range(2, 2 + PER_CLIENT):
        made.begin(context(client=f"2001:db8::{last}"), {"purpose": "login"})
    refused("state", lambda: made.verify(context(), first))
    assert made.verify(context(), mine).subject == f"{idp.issuer} alice"


def test_seen_only_after_full_verification(make, idp, tmp_path):
    made = make()
    idp.lies.claims = {"nonce": "wrong"}
    refused("nonce", lambda: login(made, idp))
    assert not (tmp_path / "seen.json").exists()
    idp.lies.claims = {}
    login(made, idp)
    rows = seen.Seen(JsonStore(tmp_path / "seen.json")).rows()
    assert [(r["subject"], r["client"]) for r in rows] == [(f"{idp.issuer} alice", "127.0.0.1")]


def test_no_secret_or_token_in_logs(make, idp, caplog):
    caplog.set_level(logging.DEBUG)
    made = make()
    secrets_seen = [idp.client_secret, "claim-value-nonce", "claim-value-sub x", "idp-error-text"]
    idp.lies.claims = {"nonce": "claim-value-nonce"}
    good = answer(made, idp)
    refused("nonce", lambda: made.verify(context(), good))
    idp.lies.claims = {"sub": "claim-value-sub x"}
    refused("sub", lambda: login(made, idp))
    idp.lies.claims, idp.lies.error = {}, "idp-error-text"
    refused("idp_error", lambda: login(made, idp))
    idp.lies.error, idp.lies.alg = "", "HS256"
    refused("jwt_alg", lambda: login(made, idp))
    secrets_seen += [good["code"], idp.token_requests[0]["code_verifier"]]
    for record in caplog.records:
        line = record.getMessage() + str(record.exc_info or "")
        if record.name.startswith("actl"):
            assert not any(value in line for value in secrets_seen), line


def test_codes_are_the_listed_ones():
    assert len(set(provider.CODES)) == len(provider.CODES) == 16
