"""The provider's discovery document, cached, with bounds on what strangers can make us fetch."""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from orberad_login_oidc import fetch as http

CACHE_S = 3600.0
RETRY_S = 30.0
MAX_BYTES = 65536
TIMEOUT_S = 5.0

_URL = re.compile(r"[\x21-\x7e]{1,2048}")
_log = logging.getLogger("orberad.login-oidc")


class DiscoveryError(Exception):
    """``code``: fetch, issuer, endpoint, fields, busy or backoff. ``detail`` is a FetchError
    code or empty; neither ever holds text of the remote side."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Endpoints:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    iss_parameter: bool
    algorithms: tuple[str, ...] | None
    auth_methods: tuple[str, ...] | None
    pkce_methods: tuple[str, ...] | None


def url_of(issuer: str) -> str:
    return issuer.rstrip("/") + "/.well-known/openid-configuration"


def _endpoint(value: str) -> bool:
    if not _URL.fullmatch(value) or "#" in value:
        return False
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises for a port that is not one
    except ValueError:
        return False
    return parts.scheme == "https" and bool(parts.hostname) and "@" not in parts.netloc


def _names(doc: dict[str, Any], key: str) -> tuple[str, ...] | None:
    if key not in doc:
        return None
    value = doc[key]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise DiscoveryError("fields")
    return tuple(value)


class Discovery:
    def __init__(
        self,
        issuer: str,
        *,
        ca_file: str = "",
        fetch: Callable[[str], bytes] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.issuer = issuer
        self._fetch = fetch or (
            lambda u: http.get(u, limit=MAX_BYTES, timeout=TIMEOUT_S, ca_file=ca_file)
        )
        self._clock = clock
        self._lock = threading.Lock()  # one fetch at a time; nothing ever waits for it
        self._good: tuple[float, Endpoints] | None = None
        self._failed_at: float | None = None

    def _cached(self) -> Endpoints | None:
        """The answer still valid; DiscoveryError while the wait after a failure lasts."""
        now = self._clock()
        if self._good and now - self._good[0] < CACHE_S:
            return self._good[1]
        if self._failed_at is not None and now - self._failed_at < RETRY_S:
            raise DiscoveryError("backoff")
        return None

    def get(self) -> Endpoints:
        if found := self._cached():
            return found
        if not self._lock.acquire(blocking=False):
            raise DiscoveryError("busy")
        try:
            if found := self._cached():
                return found
            try:
                found = self._load()
            except DiscoveryError as error:
                self._failed_at = self._clock()
                _log.warning("discovery failed: %s %s", error.code, error.detail)
                raise
            self._good, self._failed_at = (self._clock(), found), None
            return found
        finally:
            self._lock.release()

    def _load(self) -> Endpoints:
        try:
            raw = self._fetch(url_of(self.issuer))
        except http.FetchError as error:
            raise DiscoveryError("fetch", error.code) from None
        except Exception as error:
            raise DiscoveryError("fetch", type(error).__name__) from None
        try:
            doc = http.json_object(raw)
        except http.FetchError:
            raise DiscoveryError("fields") from None
        names = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
        if not all(isinstance(doc.get(name), str) for name in names):
            raise DiscoveryError("fields")
        if doc["issuer"] != self.issuer:
            raise DiscoveryError("issuer")
        if not all(_endpoint(doc[name]) for name in names[1:]):
            raise DiscoveryError("endpoint")
        pkce = _names(doc, "code_challenge_methods_supported")
        if pkce is not None and "S256" not in pkce:
            raise DiscoveryError("fields")
        return Endpoints(
            *(doc[name] for name in names),
            iss_parameter=doc.get("authorization_response_iss_parameter_supported") is True,
            algorithms=_names(doc, "id_token_signing_alg_values_supported"),
            auth_methods=_names(doc, "token_endpoint_auth_methods_supported"),
            pkce_methods=pkce,
        )
