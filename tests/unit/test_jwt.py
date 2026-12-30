from __future__ import annotations

import json
import time
import traceback

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from tests.support.keys import b64url, claims, ec_key, ed_key, jwk, jwks, mint, rsa_key

from actl_login_oidc import jwt

ISSUER = "https://idp.example.com"
NOW = time.time()


def rules(**over):
    base = {"issuer": ISSUER, "audiences": ("agentctl-test",), "algorithms": ("RS256",)}
    return jwt.Rules(**{**base, **over})


def keyset(private=None, **over):
    return jwt.parse_jwks(jwks(jwk(private or rsa_key(), **over)))


def check(token, keys=None, now=None, **over):
    return jwt.verify(token, keys or keyset(), rules(**over), now=now or time.time())


def refused(code, token, keys=None, now=None, **over):
    with pytest.raises(jwt.JwtError) as caught:
        check(token, keys, now, **over)
    assert caught.value.code == code


def token(**over):
    return mint(claims(**over), rsa_key())


PRIVATE = {"RS256": rsa_key, "PS256": rsa_key, "ES256": ec_key, "EdDSA": ed_key}


@pytest.mark.parametrize("alg", jwt.ALGORITHMS)
def test_valid_tokens_each_algorithm(alg):
    private = PRIVATE[alg]()
    wanted = claims()
    got = check(mint(wanted, private, alg=alg), keyset(private), algorithms=(alg,))
    assert got == wanted


def test_rsa_4096_and_extra_header_fields_are_fine():
    private = rsa_key(4096)
    signed = mint(claims(extra="x"), private, header={"jku": "https://x.example.com", "a": 1})
    assert check(signed, keyset(private))["extra"] == "x"


def test_alg_must_be_in_the_callers_list():
    private = ec_key()
    refused("alg", mint(claims(), private, alg="ES256"), keyset(private))
    refused("alg", mint(claims(), rsa_key(), header={"alg": ["RS256"]}))
    refused("alg", mint(claims(), rsa_key(), raw_header=b'{"kid":"k1"}'))


def test_alg_none_and_empty_signature():
    head = b64url(b'{"alg":"none","kid":"k1"}')
    body = b64url(json.dumps(claims()).encode())
    refused("alg", f"{head}.{body}.{b64url(b'x')}")
    refused("format", mint(claims(), rsa_key(), alg="none"))


def test_hs256_signed_with_the_public_key():
    forged = mint(claims(), rsa_key(), alg="HS256")
    refused("alg", forged)
    refused("alg", forged, algorithms=jwt.ALGORITHMS)


def test_key_type_must_fit_alg():
    refused("kid", token(), keyset(ec_key()))
    private = ec_key()
    refused("kid", mint(claims(), private, alg="ES256"), keyset(), algorithms=("ES256",))


def test_jwk_alg_must_match_header():
    refused("kid", token(), keyset(alg="PS256"))


def _flip(signed: str) -> str:
    head, body, signature = signed.split(".")
    raw = bytearray(jwt.b64url_decode(signature))
    raw[10] ^= 1
    return f"{head}.{body}.{b64url(bytes(raw))}"


@pytest.mark.parametrize("alg", jwt.ALGORITHMS)
def test_flipped_signature_byte(alg):
    private = PRIVATE[alg]()
    signed = _flip(mint(claims(), private, alg=alg))
    refused("sig", signed, keyset(private), algorithms=(alg,))


def test_payload_swapped_under_valid_signature():
    head, _, signature = token().split(".")
    body = b64url(json.dumps(claims(sub="mallory")).encode())
    refused("sig", f"{head}.{body}.{signature}")


def test_header_tampered():
    _, body, signature = token().split(".")
    head = b64url(b'{"alg":"RS256","kid":"k1"}')
    refused("sig", f"{head}.{body}.{signature}")


def test_wrong_key_same_kid():
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    refused("sig", mint(claims(), other))


@pytest.mark.parametrize("delta", [-1, 1])
def test_rsa_signature_length_must_equal_modulus(delta):
    head, body, signature = token().split(".")
    raw = jwt.b64url_decode(signature)
    raw = raw[:-1] if delta < 0 else raw + b"\0"
    refused("sig", f"{head}.{body}.{b64url(raw)}")


def test_es256_signature_must_be_64_raw_bytes():
    private = ec_key()
    head, body, _ = mint(claims(), private, alg="ES256").split(".")
    der = private.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    refused("sig", f"{head}.{body}.{b64url(der)}", keyset(private), algorithms=("ES256",))


def test_ps256_needs_the_fixed_salt_length():
    private = rsa_key()
    head, body, _ = mint(claims(), private, alg="PS256").split(".")
    longest = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    signature = private.sign(f"{head}.{body}".encode(), longest, hashes.SHA256())
    refused("sig", f"{head}.{body}.{b64url(signature)}", algorithms=("PS256",))


def test_signature_checked_before_any_claim():
    refused("sig", _flip(token(exp=int(NOW) - 1000, iss="https://evil.example.com")))


AT = 1_900_000_000
CLAIM_CASES = {
    "iss-other": ({"iss": "https://idp.example.com/"}, "iss"),
    "iss-missing": ({"iss": None}, "iss"),
    "aud-absent": ({"aud": None}, "aud"),
    "aud-other": ({"aud": "other"}, "aud"),
    "aud-superstring": ({"aud": "agentctl-test-2"}, "aud"),
    "aud-substring": ({"aud": "agentctl"}, "aud"),
    "aud-list-without": ({"aud": ["a", "b"]}, "aud"),
    "aud-list-17": ({"aud": ["agentctl-test"] * 17}, "aud"),
    "aud-non-str": ({"aud": ["agentctl-test", 1]}, "aud"),
    "aud-empty": ({"aud": []}, "aud"),
    "aud-object": ({"aud": {"agentctl-test": 1}}, "aud"),
    "aud-list-with": ({"aud": ["other", "agentctl-test"]}, None),
    "exp-past": ({"exp": AT - 61}, "exp"),
    "exp-at-leeway": ({"exp": AT - 60}, "exp"),
    "exp-within-leeway": ({"exp": AT - 59}, None),
    "exp-too-far": ({"exp": AT + 86401}, "lifetime"),
    "exp-bool": ({"exp": True}, "exp"),
    "exp-str": ({"exp": str(AT + 300)}, "exp"),
    "exp-missing": ({"exp": None}, "exp"),
    "exp-huge-int": ({"exp": 10**400}, "exp"),
    "nbf-future": ({"nbf": AT + 61}, "nbf"),
    "nbf-str": ({"nbf": "0"}, "nbf"),
    "nbf-within-leeway": ({"nbf": AT + 60}, None),
    "iat-future": ({"iat": AT + 61}, "iat"),
    "iat-str": ({"iat": str(AT)}, "iat"),
    "iat-missing": ({"iat": None}, "iat"),
}


@pytest.mark.parametrize(("over", "code"), CLAIM_CASES.values(), ids=CLAIM_CASES.keys())
def test_claim_rules(over, code):
    body = claims(iat=AT, exp=AT + 300)
    body.update(over)
    body = {k: v for k, v in body.items() if v is not None}
    signed = mint(body, rsa_key())
    if code is None:
        assert check(signed, now=AT) == body
    else:
        refused(code, signed, now=AT)


def test_infinite_time_is_refused():
    body = b'{"iss":"https://idp.example.com","aud":"agentctl-test","iat":0,"exp":1e999}'
    refused("exp", mint({}, rsa_key(), raw_payload=body))
    refused("exp", token(), now=float("nan"))


def test_iat_may_be_missing_without_require_iat():
    body = claims()
    del body["iat"]
    assert check(mint(body, rsa_key()), require_iat=False) == body


def test_typ_rule():
    assert check(token(), typ=("JWT",))
    refused("typ", mint(claims(), rsa_key(), header={"typ": "at+jwt"}), typ=("JWT",))
    refused("typ", mint(claims(), rsa_key(), header={"typ": ["JWT"]}), typ=("JWT",))
    refused(
        "typ", mint(claims(), rsa_key(), raw_header=b'{"alg":"RS256","kid":"k1"}'), typ=("JWT",)
    )


@pytest.mark.parametrize("kid", [1, "", "k" * 257, "k\n1", "k 1", None, ["k1"]])
def test_kid_rules(kid):
    signed = mint(claims(), rsa_key(), header={"kid": kid})
    refused("kid", signed)
    refused("kid", signed, kid_required=False)


def test_kid_missing():
    signed = mint(claims(), rsa_key(), kid=None)
    refused("kid", signed)
    assert check(signed, kid_required=False)


def test_no_kid_needs_exactly_one_fitting_key():
    signed = mint(claims(), rsa_key(), kid=None)
    assert check(signed, kid_required=False)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    two = jwt.parse_jwks(jwks(jwk(rsa_key()), jwk(other, kid="k2")))
    refused("kid", signed, two, kid_required=False)
    mixed = jwt.parse_jwks(jwks(jwk(rsa_key()), jwk(ec_key(), kid="k2")))
    assert check(signed, mixed, kid_required=False)


def test_closed_key_set():
    with pytest.raises(jwt.JwtError, match=r"^keys$"):
        jwt.verify(token(), None, rules(), now=time.time())


def test_size_and_ascii():
    refused("size", "a" * 8193)
    large = token(pad="p" * 8800)
    assert 12000 < len(large) <= 16384
    refused("size", large)
    assert check(large, max_size=16384)
    refused("size", token() + "é")
    refused("size", "")
    refused("size", token().encode())
    refused("size", None)


def _variants():
    head, body, signature = token().split(".")
    # "QR" decodes like "QQ": the unused trailing bits are not zero.
    return {
        "two": f"{head}.{body}",
        "four": f"{head}.{body}.{signature}.{signature}",
        "padding": f"{head}.{body}.{signature}=",
        "plus": f"{head}.{body}.+{signature[1:]}",
        "slash": f"{head}.{body}./{signature[1:]}",
        "length": f"{head}.{body}.AAAAA",
        "trailing-bits": f"{head}.{body}.QR",
        "newline": f"{head}.{body}.{signature}\n",
        "empty-header": f".{body}.{signature}",
    }


@pytest.mark.parametrize("name", list(_variants()))
def test_segments_and_base64(name):
    refused("format", _variants()[name])


BAD_JSON = {
    "duplicate": '{{"aud":"agentctl-test",{0},"aud":"agentctl-test"}}',
    "nan": '{{{0},"x":NaN}}',
    "infinity": '{{{0},"x":-Infinity}}',
    "array": "[{{{0}}}]",
    "utf8": '{{{0},"x":"\xff"}}',
    "bom": "\xef\xbb\xbf{{{0}}}",
    "deep": '{{{0},"x":' + "[" * 100000 + "]" * 100000 + "}}",
    "truncated": "{{{0}",
}


@pytest.mark.parametrize("name", list(BAD_JSON))
def test_strict_json(name):
    inside_head = '"alg":"RS256","kid":"k1"'
    inside_body = json.dumps(claims())[1:-1].replace('"aud": "agentctl-test", ', "")
    head = BAD_JSON[name].format(inside_head).encode("latin-1")
    body = BAD_JSON[name].format(inside_body).encode("latin-1")
    large = {"max_size": 16384} if name != "deep" else {}
    if name == "deep":  # too long for any token: the reader itself must cope
        for raw in (head, body):
            with pytest.raises(ValueError):
                jwt.strict_object(raw)
        return
    refused("header", mint(claims(), rsa_key(), raw_header=head), **large)
    refused("payload", mint({}, rsa_key(), raw_payload=body), **large)


def test_deeply_nested_header_within_the_size_limit():
    head = b'{"x":' + b"[" * 5000 + b"]" * 5000 + b"}"
    signed = mint(claims(), rsa_key(), raw_header=head)
    with pytest.raises(jwt.JwtError):
        check(signed, max_size=16384)


def test_crit_is_refused():
    refused("header", mint(claims(), rsa_key(), header={"crit": []}))
    with pytest.raises(jwt.JwtError, match=r"^header$"):
        jwt.header(mint(claims(), rsa_key(), header={"crit": ["exp"]}))


def test_header_reads_without_verifying():
    assert jwt.header(_flip(token()))["kid"] == "k1"


def test_codes_are_fixed_and_carry_no_token_data():
    malformed = [_variants()[name] for name in _variants()]
    malformed += [
        _flip(token()),
        mint(claims(), rsa_key(), alg="none"),
        mint(claims(), rsa_key(), alg="HS256"),
        mint(claims(), rsa_key(), header={"kid": "secret kid"}),
        mint(claims(), rsa_key(), header={"crit": ["secret"]}),
        mint(claims(), rsa_key(), header={"alg": "secret-alg"}),
        mint({}, rsa_key(), raw_payload=b'{"secret-value":NaN}'),
        mint({}, rsa_key(), raw_payload=b'"secret-string"'),
        mint({}, rsa_key(), raw_header=b"secret-header"),
        token(iss="secret-issuer"),
        token(aud="secret-audience"),
        token(exp="secret-exp"),
        token(exp=1),
        token(nbf=10**12),
        token(iat=10**12),
        token(exp=10**12),
        "secret-token",
        "secret.secret.secret",
        "a.b.c",
        "secret" * 2000,
        "sécrét",
    ]
    assert len(malformed) >= 30
    for bad in malformed:
        with pytest.raises(jwt.JwtError) as caught:
            check(bad)
        error = caught.value
        assert str(error) in jwt.CODES and error.code == str(error)
        assert error.__cause__ is None and (error.__context__ is None or error.__suppress_context__)
        shown = "".join(traceback.format_exception_only(error))
        assert "secret" not in shown
        assert not any(part in shown for part in bad.split(".") if len(part) > 8)
    with pytest.raises(ValueError):
        jwt.JwtError("something else")


@pytest.mark.parametrize(
    "over",
    [
        {"issuer": ""},
        {"audiences": ()},
        {"audiences": "agentctl-test"},
        {"audiences": ("",)},
        {"audiences": ("a",) * 9},
        {"algorithms": ()},
        {"algorithms": ("HS256",)},
        {"algorithms": ("none",)},
        {"algorithms": "RS256"},
        {"leeway_s": 301},
        {"leeway_s": -1},
        {"leeway_s": float("nan")},
        {"max_lifetime_s": 59},
        {"max_lifetime_s": 2678401},
        {"typ": "JWT"},
        {"max_size": 20000},
        {"max_size": 1023},
        {"require_iat": 0},
        {"kid_required": None},
    ],
)
def test_rules_refuse_bad_caller_values(over):
    with pytest.raises(ValueError):
        rules(**over)


def test_parse_jwks_rules():
    good = jwk(rsa_key(), kid="good")
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    n = int.from_bytes(jwt.b64url_decode(good["n"]), "big")

    def number(value):
        return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    point = jwk(ec_key(), kid="off-curve")
    skipped = [
        jwk(rsa_key(), kid="enc", use="enc"),
        jwk(rsa_key(), kid="ops", key_ops=["sign"]),
        jwk(rsa_key(), kid="ops-str", key_ops="verify"),
        *[jwk(rsa_key(), kid=f"private-{m}", **{m: "AQAB"}) for m in ("d", "p", "q", "dp", "k")],
        jwk(weak, kid="weak"),
        jwk(rsa_key(), kid="even-n", n=number(n - 1)),
        jwk(rsa_key(), kid="e1", e=number(1)),
        jwk(rsa_key(), kid="e4", e=number(4)),
        jwk(rsa_key(), kid="e-long", e=number(2**33 + 1)),
        jwk(rsa_key(), kid="e-pad", e="AQAB="),
        jwk(ec.generate_private_key(ec.SECP384R1()), kid="p384"),
        {**point, "y": point["x"]},
        jwk(ed_key(), kid="short", x=b64url(b"1" * 31)),
        jwk(ed_key(), kid="x448", crv="X448"),
        jwk(rsa_key(), kid="hs", alg="HS256"),
        jwk(rsa_key(), kid="bad kid"),
        jwk(rsa_key(), kid=None, extra=None) | {"kid": None},
        {"kty": "oct", "kid": "oct"},
        {"kty": ["RSA"]},
        "not a key",
    ]
    for entry in skipped:
        assert jwt.usable_entries(jwks(entry)) == [], entry
    twice = [jwk(rsa_key(), kid="twice"), jwk(ec_key(), kid="twice")]
    nameless = jwk(ed_key(), kid=None, key_ops=["verify"], junk="x")
    kept = jwt.usable_entries(jwks(good, *twice, nameless, *skipped))
    assert [entry.get("kid") for entry in kept] == ["good", None]
    assert set(kept[1]) == {"kty", "crv", "x", "use"}
    assert [k.kty for k in jwt.parse_jwks(jwks(*kept))] == ["RSA", "OKP"]
    for document in (None, [], {}, {"keys": {}}, {"keys": "x"}):
        assert jwt.usable_entries(document) == []


def test_verify_is_fast_enough():
    signed, keys = token(), keyset()
    start = time.monotonic()
    for _ in range(200):
        check(signed, keys)
    assert time.monotonic() - start < 2
