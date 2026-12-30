"""The key set of one issuer: fetched over https, cached in a store, closed when it goes stale."""

from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from agentctl_core.kernel.errors import StoreError

from actl_login_oidc import fetch as http
from actl_login_oidc import jwt

if TYPE_CHECKING:
    from agentctl_core.kernel.store import JsonStore

REFRESH_S = 3600.0
KID_REFETCH_S = 60.0
MAX_AGE_S = 86400.0
FUTURE_SLACK_S = 300.0
FETCH_TIMEOUT_S = 5.0
MAX_JWKS_BYTES = 262144

_log = logging.getLogger("actl.login-oidc")


def _waited(since: float | None, now: float) -> bool:
    # A time in the future means the clock was set back: do not wait for it.
    return since is None or since > now or now - since >= KID_REFETCH_S


class KeySet:
    def __init__(
        self,
        url: str,
        store: JsonStore,
        *,
        ca_file: str = "",
        fetch: Callable[[str], bytes] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or "#" in url
        ):
            raise ValueError("the key set URL must be https, with a host, no user and no fragment")
        self.url = url
        self._store = store
        self._fetch = fetch or (
            lambda u: http.get(u, limit=MAX_JWKS_BYTES, timeout=FETCH_TIMEOUT_S, ca_file=ca_file)
        )
        self._clock = clock
        self._lock = threading.Lock()  # one fetch at a time; nothing ever waits for it
        self._tried_at: float | None = None
        self._kid_wait: float | None = None
        self._parsed: tuple[Any, tuple[jwt.Key, ...]] = (None, ())

    def _document(self) -> dict[str, Any]:
        """The stored document when it is about this URL, else nothing."""
        try:
            doc = self._store.read()
        except (StoreError, OSError):
            _log.warning("the stored key set cannot be read")
            return {}
        return doc if doc.get("url") == self.url else {}

    def _cached(self, now: float) -> tuple[tuple[jwt.Key, ...], float]:
        """The trusted keys and their age; no keys and an infinite age when there are none."""
        doc = self._document()
        fetched = doc.get("fetched_at")
        if not jwt.is_number(fetched) or fetched > now + FUTURE_SLACK_S:
            return (), math.inf
        source = (doc.get("rev"), doc.get("keys"))
        cached_source, keys = self._parsed
        if source != cached_source:
            keys = jwt.parse_jwks({"keys": source[1]})
            self._parsed = (source, keys)
        return keys, now - fetched if keys else math.inf

    def keys(self, kid: str | None = None) -> tuple[jwt.Key, ...] | None:
        """The keys to verify with, or None when the set is closed."""
        if self._lock.acquire(blocking=False):
            try:
                self._maybe_fetch(kid)
            finally:
                self._lock.release()
        keys, age = self._cached(self._clock())
        return None if not keys or age >= MAX_AGE_S else keys

    def _maybe_fetch(self, kid: str | None) -> None:
        now = self._clock()
        keys, age = self._cached(now)
        unknown = kid is not None and all(k.kid != kid for k in keys)
        if not keys or age >= REFRESH_S:
            if not _waited(self._tried_at, now):
                return
        elif not unknown or not _waited(self._kid_wait, now):
            return
        self._attempt(now)
        if kid is not None and all(k.kid != kid for k in self._cached(now)[0]):
            self._kid_wait = now

    def refresh(self) -> bool:
        """One fetch, at most one a minute; True when new keys were stored."""
        if not self._lock.acquire(blocking=False):
            return False
        try:
            now = self._clock()
            return _waited(self._tried_at, now) and self._attempt(now)
        finally:
            self._lock.release()

    def _attempt(self, now: float) -> bool:
        self._tried_at = now
        entries: list[dict[str, Any]] = []
        reason = "no usable key"
        try:
            entries = jwt.usable_entries(http.json_object(self._fetch(self.url)))
        except http.FetchError as error:
            reason = error.code
        except Exception as error:  # whatever went wrong, the old keys stay
            reason = type(error).__name__

        def change(doc: dict) -> dict:
            if entries:
                return {"url": self.url, "fetched_at": now, "failed_at": None, "keys": entries}
            if doc.get("url") != self.url:  # another URL's keys must never become ours
                return {"url": self.url, "fetched_at": None, "failed_at": now, "keys": []}
            return {**doc, "failed_at": now}

        if not entries:
            _log.warning("key set fetch failed: %s", reason)
        try:
            self._store.update(change)
        except (StoreError, OSError):
            _log.warning("the key set cannot be stored")
            return False
        return bool(entries)

    def status(self) -> dict[str, Any]:
        """What is cached, without key material and without fetching."""
        now = self._clock()
        doc = self._document()
        keys, age = self._cached(now)
        fetched, failed = doc.get("fetched_at"), doc.get("failed_at")
        return {
            "url": self.url,
            "kids": sorted(k.kid for k in keys if k.kid is not None),
            "count": len(keys),
            "fetched_at": float(fetched) if keys else None,
            "failed_at": float(failed) if jwt.is_number(failed) else None,
            "age_s": int(age) if keys else None,
            "closed": not keys or age >= MAX_AGE_S,
        }
