"""Checking signed tokens (JWS compact form) and reading key sets.

Pure: no I/O and no clock. Signature mathematics is left to ``cryptography``.
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from orberad_login_oidc.service import ALGORITHMS, CODES

MAX_SIZE_DEFAULT = 8192
MAX_SIZE_LIMIT = 16384
RSA_MIN_BITS, RSA_MAX_BITS = 2048, 8192
KID_RE = re.compile(r"[\x21-\x7e]{1,256}")
B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")

_KTY = {"RS256": "RSA", "PS256": "RSA", "ES256": "EC", "EdDSA": "OKP"}
_PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
_KEPT_MEMBERS = ("kty", "kid", "alg", "use", "crv", "n", "e", "x", "y")


class JwtError(Exception):
    """A refusal. The message is one of CODES and never holds anything of the token."""

    def __init__(self, code: str) -> None:
        if code not in CODES:
            raise ValueError("unknown code")
        super().__init__(code)
        self.code = code


def is_number(value: object) -> bool:
    """A finite int or float; bool is not a number here."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:  # an int too large for a float
        return False


@dataclass(frozen=True)
class Rules:
    issuer: str
    audiences: tuple[str, ...]
    algorithms: tuple[str, ...]
    leeway_s: float = 60.0
    max_lifetime_s: float = 86400.0
    require_iat: bool = True
    typ: tuple[str, ...] = ()
    max_size: int = MAX_SIZE_DEFAULT
    kid_required: bool = True

    def __post_init__(self) -> None:
        # Tuples only: with a plain string, "in" would compare substrings.
        checks = {
            "issuer": isinstance(self.issuer, str) and bool(self.issuer),
            "audiences": isinstance(self.audiences, tuple)
            and 1 <= len(self.audiences) <= 8
            and all(isinstance(a, str) and a for a in self.audiences),
            "algorithms": isinstance(self.algorithms, tuple)
            and bool(self.algorithms)
            and all(a in ALGORITHMS for a in self.algorithms),
            "leeway_s": is_number(self.leeway_s) and 0 <= self.leeway_s <= 300,
            "max_lifetime_s": is_number(self.max_lifetime_s)
            and 60 <= self.max_lifetime_s <= 2678400,
            "require_iat": isinstance(self.require_iat, bool),
            "typ": isinstance(self.typ, tuple) and all(isinstance(t, str) for t in self.typ),
            "max_size": type(self.max_size) is int and 1024 <= self.max_size <= MAX_SIZE_LIMIT,
            "kid_required": isinstance(self.kid_required, bool),
        }
        for name, good in checks.items():
            if not good:
                raise ValueError(f"bad rule: {name}")


@dataclass(frozen=True)
class Key:
    kid: str | None
    kty: str
    alg: str | None
    public: Any = field(repr=False, compare=False)

    def fits(self, alg: str) -> bool:
        if self.alg not in (None, alg) or self.kty != _KTY.get(alg):
            return False
        if self.kty == "RSA":
            return isinstance(self.public, rsa.RSAPublicKey)
        if self.kty == "EC":
            return (
                isinstance(self.public, ec.EllipticCurvePublicKey)
                and self.public.curve.name == "secp256r1"
            )
        return isinstance(self.public, ed25519.Ed25519PublicKey)


def b64url_decode(segment: str) -> bytes:
    """Decode unpadded base64url, accepting only the one canonical spelling."""
    if isinstance(segment, str) and B64URL_RE.fullmatch(segment) and len(segment) % 4 != 1:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") == segment:
            return decoded
    raise JwtError("format")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _no_constant(_name: str) -> Any:
    raise ValueError("not a JSON number")


def strict_object(raw: bytes) -> dict[str, Any]:
    """A UTF-8 JSON object without repeated keys, NaN or Infinity; else ValueError."""
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constant,
        )
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if not isinstance(value, dict):
        raise ValueError("not an object")
    return value


def _json_part(segment: bytes, code: str) -> dict[str, Any]:
    try:
        return strict_object(segment)
    except ValueError:
        raise JwtError(code) from None


def _split(token: object, max_size: int) -> tuple[str, list[bytes], dict[str, Any]]:
    """Size, format and header checks: the signed input, the decoded segments, the header."""
    if not isinstance(token, str) or not token or len(token) > max_size or not token.isascii():
        raise JwtError("size")
    parts = token.split(".")
    if len(parts) != 3:
        raise JwtError("format")
    decoded = [b64url_decode(part) for part in parts]
    head = _json_part(decoded[0], "header")
    if "crit" in head:
        raise JwtError("header")
    return f"{parts[0]}.{parts[1]}", decoded, head


def header(token: object, max_size: int = MAX_SIZE_DEFAULT) -> dict[str, Any]:
    """The header of a well formed token. Nothing is verified yet."""
    return _split(token, max_size)[2]


def _check_signature(key: Key, alg: str, signature: bytes, signed: bytes) -> None:
    public = key.public
    try:
        if key.kty == "RSA":
            if len(signature) != (public.key_size + 7) // 8:
                raise JwtError("sig")
            scheme = (
                padding.PKCS1v15()
                if alg == "RS256"
                else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            )
            public.verify(signature, signed, scheme, hashes.SHA256())
        elif key.kty == "EC":
            if len(signature) != 64:
                raise JwtError("sig")
            r, s = (int.from_bytes(half, "big") for half in (signature[:32], signature[32:]))
            public.verify(encode_dss_signature(r, s), signed, ec.ECDSA(hashes.SHA256()))
        else:
            public.verify(signature, signed)
    except (InvalidSignature, ValueError):
        raise JwtError("sig") from None


def _check_claims(claims: dict[str, Any], rules: Rules, now: float) -> None:
    if not isinstance(claims.get("iss"), str) or claims["iss"] != rules.issuer:
        raise JwtError("iss")
    aud = claims.get("aud")
    values = [aud] if isinstance(aud, str) else aud
    if not (
        isinstance(values, list)
        and 1 <= len(values) <= 16
        and all(isinstance(v, str) for v in values)
        and any(v in rules.audiences for v in values)
    ):
        raise JwtError("aud")
    exp = claims.get("exp")
    if not is_number(now) or not is_number(exp) or exp <= now - rules.leeway_s:
        raise JwtError("exp")
    if exp > now + rules.max_lifetime_s:
        raise JwtError("lifetime")
    latest = now + rules.leeway_s
    if "nbf" in claims and not (is_number(claims["nbf"]) and claims["nbf"] <= latest):
        raise JwtError("nbf")
    if "iat" not in claims:
        if rules.require_iat:
            raise JwtError("iat")
    elif not (is_number(claims["iat"]) and claims["iat"] <= latest):
        raise JwtError("iat")


def verify(
    token: object, keys: Sequence[Key] | None, rules: Rules, *, now: float
) -> dict[str, Any]:
    """The claims of a token that passes every rule; else JwtError.

    ``keys`` is None when the key set is closed. No claim is read before the signature holds.
    """
    signed, (_, payload, signature), head = _split(token, rules.max_size)
    alg = head.get("alg")
    if not isinstance(alg, str) or alg not in rules.algorithms:
        raise JwtError("alg")
    if rules.typ and not (isinstance(head.get("typ"), str) and head["typ"] in rules.typ):
        raise JwtError("typ")
    kid = head.get("kid")
    if "kid" in head:
        if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
            raise JwtError("kid")
    elif rules.kid_required:
        raise JwtError("kid")
    if keys is None:
        raise JwtError("keys")
    fitting = [k for k in keys if (kid is None or k.kid == kid) and k.fits(alg)]
    if len(fitting) != 1:
        raise JwtError("kid")
    _check_signature(fitting[0], alg, signature, signed.encode("ascii"))
    claims = _json_part(payload, "payload")
    _check_claims(claims, rules, now)
    return claims


def _number(entry: dict[str, Any], name: str, length: int | None = None) -> bytes:
    try:
        raw = b64url_decode(entry.get(name))
    except JwtError:
        raise JwtError("key") from None
    if length is not None and len(raw) != length:
        raise JwtError("key")
    return raw


def _public_key(entry: dict[str, Any]) -> Any:
    """The public key of one JWK; JwtError("key") when it is weak or malformed."""
    kty = entry["kty"]
    try:
        if kty == "RSA":
            n = int.from_bytes(_number(entry, "n"), "big")
            e = int.from_bytes(_number(entry, "e"), "big")
            if not RSA_MIN_BITS <= n.bit_length() <= RSA_MAX_BITS or n % 2 == 0:
                raise JwtError("key")
            if e % 2 == 0 or not 3 <= e < n or e.bit_length() > 32:
                raise JwtError("key")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kty == "EC":
            if entry.get("crv") != "P-256":
                raise JwtError("key")
            x = int.from_bytes(_number(entry, "x", 32), "big")
            y = int.from_bytes(_number(entry, "y", 32), "big")
            return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        if entry.get("crv") != "Ed25519":
            raise JwtError("key")
        return ed25519.Ed25519PublicKey.from_public_bytes(_number(entry, "x", 32))
    except ValueError:  # for example a point that is not on the curve
        raise JwtError("key") from None


def _usable(entry: object) -> bool:
    if not isinstance(entry, dict) or entry.get("kty") not in ("RSA", "EC", "OKP"):
        return False
    if "use" in entry and entry["use"] != "sig":
        return False
    ops = entry.get("key_ops")
    if "key_ops" in entry and not (isinstance(ops, list) and "verify" in ops):
        return False
    if any(name in entry for name in _PRIVATE_MEMBERS):
        return False
    if "alg" in entry and entry["alg"] not in ALGORITHMS:
        return False
    if "kid" in entry:
        kid = entry["kid"]
        if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
            return False
    try:
        _public_key(entry)
    except JwtError:
        return False
    return True


def usable_entries(doc: object) -> list[dict[str, Any]]:
    """The JWKs of a JWKS document that may verify a signature, public members only."""
    entries = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        return []
    usable = [entry for entry in entries if _usable(entry)]
    # A repeated kid says nothing about which key is meant: none of them is kept.
    seen = Counter(entry["kid"] for entry in usable if "kid" in entry)
    return [
        {k: v for k, v in entry.items() if k in _KEPT_MEMBERS and isinstance(v, str)}
        for entry in usable
        if "kid" not in entry or seen[entry["kid"]] == 1
    ]


def parse_jwks(doc: object) -> tuple[Key, ...]:
    return tuple(
        Key(entry.get("kid"), entry["kty"], entry.get("alg"), _public_key(entry))
        for entry in usable_entries(doc)
    )
