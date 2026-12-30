"""The token checking this plugin offers to others, as the service "login-oidc.jwt"."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from orberad.kernel.store import JsonStore

    from orberad_login_oidc.jwks import KeySet
    from orberad_login_oidc.jwt import Key, Rules

# jwt and jwks load cryptography, so they are imported on first use.

VERSION = "1.0"
ALGORITHMS: tuple[str, ...] = ("RS256", "PS256", "ES256", "EdDSA")
CODES: tuple[str, ...] = (
    "size",
    "format",
    "header",
    "alg",
    "kid",
    "key",
    "sig",
    "payload",
    "iss",
    "aud",
    "exp",
    "nbf",
    "iat",
    "lifetime",
    "typ",
    "keys",
)


class JwtService:
    ALGORITHMS = ALGORITHMS
    CODES = CODES

    @property
    def Rules(self) -> type:
        from orberad_login_oidc import jwt

        return jwt.Rules

    @property
    def JwtError(self) -> type:
        from orberad_login_oidc import jwt

        return jwt.JwtError

    def key_set(
        self,
        url: str,
        store: JsonStore,
        *,
        ca_file: str = "",
        clock: Callable[[], float] | None = None,
    ) -> KeySet:
        """The key set at ``url`` (https), kept in ``store``, a store of its own: the key set
        writes the whole document. Strangers can make it fetch at most twice a minute."""
        from orberad_login_oidc.jwks import KeySet

        return KeySet(url, store, ca_file=ca_file, clock=clock or time.time)

    def verify(
        self, token: object, key_set: KeySet, rules: Rules, *, now: float | None = None
    ) -> dict[str, Any]:
        from orberad_login_oidc import jwt

        kid = jwt.header(token, rules.max_size).get("kid")
        keys = key_set.keys(kid if isinstance(kid, str) else None)
        return jwt.verify(token, keys, rules, now=time.time() if now is None else now)

    def parse_jwks(self, doc: object) -> tuple[Key, ...]:
        from orberad_login_oidc import jwt

        return jwt.parse_jwks(doc)
