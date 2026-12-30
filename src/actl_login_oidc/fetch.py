"""All HTTP of the plugin: verified https, no redirects, no proxies, bounded size and time."""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

if TYPE_CHECKING:
    import ssl

# ssl, urllib.request and http.client are imported inside the functions: loading the plugin
# must not load them.

USER_AGENT = "agentctl-core"
READ_CHUNK = 16384
# Requests under way at once in this process, a request that was given up on included: the
# bound on the server's threads that a provider which never answers can hold.
MAX_IN_FLIGHT = 4
_CODES = ("scheme", "tls", "redirect", "status", "size", "deadline", "network", "json", "busy")
_in_flight = threading.BoundedSemaphore(MAX_IN_FLIGHT)


class FetchError(Exception):
    def __init__(self, code: str) -> None:
        if code not in _CODES:
            raise ValueError("unknown code")
        super().__init__(code)
        self.code = code


def tls_context(ca_file: str = "") -> ssl.SSLContext:
    """Verification against the system CAs, or against ``ca_file`` alone."""
    import ssl

    context = ssl.create_default_context(cafile=ca_file or None)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _bounded_context(ca_file: str, deadline: float) -> ssl.SSLContext:
    """A context whose sockets give every read only the time that is left.

    urllib alone applies its timeout to each read, so a server that trickles the headers or
    the body could hold a request open without end.
    """
    import ssl

    class DeadlineSocket(ssl.SSLSocket):
        def recv_into(self, *args: Any, **kwargs: Any) -> int:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self.settimeout(left)
            return super().recv_into(*args, **kwargs)

    context = tls_context(ca_file)
    context.sslsocket_class = DeadlineSocket
    return context


def _read(response: Any, limit: int, deadline: float) -> bytes:
    body = bytearray()
    while True:
        if time.monotonic() >= deadline:
            raise FetchError("deadline")
        chunk = response.read(min(READ_CHUNK, limit + 1 - len(body)))
        if not chunk:
            break
        body += chunk
        if len(body) > limit:
            raise FetchError("size")
    if response.length:  # the connection ended before the announced length
        raise FetchError("network")
    return bytes(body)


def _bounded(work: Any, timeout: float) -> tuple[int, bytes]:
    """``work()`` on a daemon thread of its own, waited for ``timeout`` seconds at most.

    The caller, a thread of the server, is free when the time is up, whatever the network does
    (name lookup and connection attempts included), and a request that hangs holds up neither
    other requests nor the end of the process.
    """
    if not _in_flight.acquire(blocking=False):
        raise FetchError("busy")
    done, box = threading.Event(), []

    def run() -> None:
        try:
            box.append(work())
        except BaseException as error:  # handed to the caller below
            box.append(error)
        finally:
            _in_flight.release()
            done.set()

    try:
        threading.Thread(target=run, name="login-oidc-fetch", daemon=True).start()
    except RuntimeError:
        _in_flight.release()
        raise FetchError("busy") from None
    if not done.wait(timeout):
        raise FetchError("deadline")
    if isinstance(box[0], BaseException):
        raise box[0]
    return box[0]


def _request(
    url: str,
    *,
    data: bytes | None,
    headers: Mapping[str, str],
    accept: tuple[int, ...],
    limit: int,
    timeout: float,
    ca_file: str,
) -> tuple[int, bytes]:
    try:
        parts = urlsplit(url)
        secure = parts.scheme == "https" and bool(parts.hostname)
    except ValueError:
        secure = False
    if not secure:
        raise FetchError("scheme")
    options = {"data": data, "headers": headers, "accept": accept, "limit": limit}
    return _bounded(lambda: _exchange(url, timeout, ca_file, **options), timeout)


def _exchange(
    url: str,
    timeout: float,
    ca_file: str,
    *,
    data: bytes | None,
    headers: Mapping[str, str],
    accept: tuple[int, ...],
    limit: int,
) -> tuple[int, bytes]:
    import http.client
    import ssl
    import urllib.error
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any, **kwargs: Any) -> None:
            return None

    deadline = time.monotonic() + timeout

    def failed(error: object) -> FetchError:
        if time.monotonic() >= deadline:
            return FetchError("deadline")
        return FetchError("tls" if isinstance(error, ssl.SSLError) else "network")

    try:
        context = _bounded_context(ca_file, deadline)
    except (OSError, ValueError):  # the CA file
        raise FetchError("tls") from None
    opener = urllib.request.build_opener(
        NoRedirect,
        urllib.request.HTTPSHandler(context=context),
        urllib.request.ProxyHandler({}),
    )
    fixed = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        request = urllib.request.Request(url, data=data, headers={**headers, **fixed})  # noqa: S310 - https, checked above
        try:
            with opener.open(request, timeout=timeout) as response:
                if response.status not in accept:
                    raise FetchError("status")
                return response.status, _read(response, limit, deadline)
        except urllib.error.HTTPError as error:
            with error:
                if 300 <= error.code < 400:
                    raise FetchError("redirect") from None
                if error.code not in accept:
                    raise FetchError("status") from None
                return error.code, _read(error.fp, limit, deadline)
    # "from None" everywhere: the underlying messages can carry text of the remote side.
    except urllib.error.URLError as error:
        raise failed(error.reason) from None
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise failed(error) from None


def get(url: str, *, limit: int, timeout: float, ca_file: str = "") -> bytes:
    return _request(
        url,
        data=None,
        headers={},
        accept=(200,),
        limit=limit,
        timeout=timeout,
        ca_file=ca_file,
    )[1]


def post_form(
    url: str,
    form: Mapping[str, str],
    *,
    limit: int,
    timeout: float,
    ca_file: str = "",
    headers: Mapping[str, str] | None = None,
) -> tuple[int, bytes]:
    """200, 400 and 401 are answers; every other status is an error."""
    return _request(
        url,
        data=urlencode(form).encode("ascii"),
        headers={**(headers or {}), "Content-Type": "application/x-www-form-urlencoded"},
        accept=(200, 400, 401),
        limit=limit,
        timeout=timeout,
        ca_file=ca_file,
    )


def json_object(raw: bytes) -> dict[str, Any]:
    from actl_login_oidc import jwt  # it loads cryptography

    try:
        return jwt.strict_object(raw)
    except ValueError:
        raise FetchError("json") from None
