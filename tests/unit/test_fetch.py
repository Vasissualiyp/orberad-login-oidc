"""Real TLS on loopback with an authority made for the test."""

from __future__ import annotations

import socket
import ssl
import threading
import time
import warnings

import pytest
from tests.support.keys import Ca
from tests.support.tlsserver import TlsServer

from actl_login_oidc import fetch


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    return Ca(tmp_path_factory.mktemp("ca"))


def answer(handler, status=200, body=b"{}", headers=()):
    handler.send_response(status)
    for name, value in headers:
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def get(url, ca, **over):
    options = {"limit": 65536, "timeout": 5.0, "ca_file": str(ca.pem) if ca else ""}
    return fetch.get(url, **{**options, **over})


def post(url, ca, **over):
    options = {"limit": 65536, "timeout": 5.0, "ca_file": str(ca.pem)}
    return fetch.post_form(url, {"a": "b c"}, **{**options, **over})


def failing(code, call):
    with pytest.raises(fetch.FetchError) as caught:
        call()
    assert caught.value.code == code == str(caught.value)
    assert caught.value.__cause__ is None
    return caught.value


def test_get_with_own_ca(ca):
    with TlsServer(lambda h: answer(h, body=b'{"ok":1}'), ca) as server:
        assert get(server.url, ca) == b'{"ok":1}'


def test_unknown_ca_is_refused(ca):
    with TlsServer(answer, ca) as server:
        failing("tls", lambda: get(server.url, None))


def test_another_ca_in_the_file_is_refused(ca, tmp_path):
    with TlsServer(answer, ca) as server:
        failing("tls", lambda: get(server.url, Ca(tmp_path)))


def test_unreadable_ca_file(tmp_path):
    failing("tls", lambda: get("https://localhost:1", None, ca_file=str(tmp_path / "none.pem")))


def test_wrong_host_name_is_refused(ca):
    with TlsServer(answer, ca, names=("idp.example.com",)) as server:
        failing("tls", lambda: get(server.url, ca))


def test_http_is_refused():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.3)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
        for bad in (
            url,
            "file:///etc/hostname",
            "https:///nohost",
            "ftp://localhost/",
            "https://[",
        ):
            failing("scheme", lambda bad=bad: get(bad, None))
        failing("scheme", lambda: fetch.post_form(url, {}, limit=10, timeout=1.0))
        with pytest.raises(TimeoutError):
            listener.accept()


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_is_not_followed(ca, status):
    paths = []

    def handler(h):
        paths.append(h.path)
        if h.path == "/start":
            answer(h, status, headers=[("Location", "/target")])
        else:
            answer(h)

    with TlsServer(handler, ca) as server:
        failing("redirect", lambda: get(server.url + "/start", ca))
        failing("redirect", lambda: post(server.url + "/start", ca))
    assert paths == ["/start", "/start"]


def test_redirect_to_another_scheme(ca):
    location = [("Location", "file:///etc/hostname")]
    with TlsServer(lambda h: answer(h, 302, headers=location), ca) as server:
        failing("redirect", lambda: get(server.url, ca))


def test_size_cap(ca):
    with TlsServer(lambda h: answer(h, body=b"x" * 71680), ca) as server:
        failing("size", lambda: get(server.url, ca))
        assert len(get(server.url, ca, limit=71680)) == 71680
    with TlsServer(lambda h: answer(h, 400, body=b"x" * 71680), ca) as server:
        failing("size", lambda: post(server.url, ca))


def test_size_cap_without_length(ca):
    def handler(h):
        h.send_response(200)
        h.end_headers()
        h.wfile.write(b"x" * 71680)

    with TlsServer(handler, ca) as server:
        failing("size", lambda: get(server.url, ca))


def test_truncated_body(ca):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Length", "100")
        h.end_headers()
        h.wfile.write(b"{}")

    with TlsServer(handler, ca) as server:
        failing("network", lambda: get(server.url, ca))


def trickle(h, start: bytes):
    h.wfile.write(start)
    for _ in range(12):
        time.sleep(0.5)
        try:
            h.wfile.write(b"x")
            h.wfile.flush()
        except OSError:
            return


@pytest.mark.parametrize(
    "start",
    [
        b"HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\n",  # a slow body
        b"HTTP/1.0 200 OK\r\nX-Slow: ",  # slow headers
        b"HTTP/1.0 400 Bad Request\r\nContent-Length: 100\r\n\r\n",
    ],
    ids=["body", "headers", "error-body"],
)
def test_total_deadline(ca, start):
    with TlsServer(lambda h: trickle(h, start), ca) as server:
        began = time.monotonic()
        failing("deadline", lambda: post(server.url, ca, timeout=1.0))
        assert time.monotonic() - began < 2.5


def test_silent_server(ca):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        url = f"https://localhost:{listener.getsockname()[1]}/"
        began = time.monotonic()
        failing("deadline", lambda: get(url, ca, timeout=1.0))
        assert time.monotonic() - began < 2.5


def silent():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    return listener, f"https://localhost:{listener.getsockname()[1]}/"


def test_requests_under_way_are_capped(ca):
    """A provider that never answers holds at most MAX_IN_FLIGHT threads; the next is refused."""
    listener, url = silent()
    with listener:
        callers = [
            threading.Thread(target=lambda: failing("deadline", lambda: get(url, ca, timeout=2.0)))
            for _ in range(fetch.MAX_IN_FLIGHT)
        ]
        for caller in callers:
            caller.start()
        time.sleep(0.5)
        began = time.monotonic()
        failing("busy", lambda: get(url, ca, timeout=2.0))
        assert time.monotonic() - began < 0.5
        for caller in callers:
            caller.join(10)
    with TlsServer(lambda h: answer(h, body=b"{}"), ca) as server:
        deadline = time.monotonic() + 5
        while True:  # the slots come back when the threads end
            try:
                assert get(server.url, ca) == b"{}"
                break
            except fetch.FetchError as error:
                assert error.code == "busy" and time.monotonic() < deadline
                time.sleep(0.1)


def test_the_caller_is_free_while_the_connection_hangs(ca, monkeypatch):
    """Name lookup and connecting are not under the socket deadline; the caller is anyway."""
    import socket as module

    release = threading.Event()

    def hanging(*args, **kwargs):
        release.wait(10)
        raise OSError("gave up")

    monkeypatch.setattr(module, "create_connection", hanging)
    began = time.monotonic()
    failing("deadline", lambda: get("https://idp.example.com/", ca, timeout=0.5))
    assert time.monotonic() - began < 1.5
    release.set()


def test_a_hanging_request_holds_up_no_exit(ca, plugin_env):
    code = (
        "import socket, time\n"
        "from concurrent.futures import ThreadPoolExecutor\n"
        "from actl_login_oidc import fetch\n"
        "socket.create_connection = lambda *a, **k: time.sleep(60)\n"
        "with ThreadPoolExecutor(1) as pool:  # like the server's handler threads\n"
        "    asked = pool.submit(fetch.get, 'https://idp.example.com/', limit=9, timeout=0.5)\n"
        "    try: asked.result()\n"
        "    except fetch.FetchError as error: print(error.code)\n"
    )
    import os
    import subprocess
    import sys

    began = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-P", "-c", code],
        env={**os.environ, **plugin_env},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert done.stdout.strip() == "deadline"
    assert time.monotonic() - began < 20


def test_nobody_listening(ca):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"https://localhost:{sock.getsockname()[1]}/"
        failing("network", lambda: get(url, ca))


def test_status(ca):
    def handler(h):
        answer(h, int(h.path[1:]), body=b"no")

    with TlsServer(handler, ca) as server:
        for status in (201, 204, 400, 401, 404, 500):
            failing("status", lambda s=status: get(f"{server.url}/{s}", ca))
        for status in (200, 400, 401):
            got, body = post(f"{server.url}/{status}", ca)
            assert (got, body) == (status, b"no")
        for status in (201, 403, 404, 500):
            failing("status", lambda s=status: post(f"{server.url}/{s}", ca))


def test_post_sends_form_and_headers(ca):
    seen = {}

    def handler(h):
        seen["body"] = h.body
        seen["headers"] = dict(h.headers)
        answer(h)

    with TlsServer(handler, ca) as server:
        post(server.url, ca, headers={"Authorization": "Basic abc", "User-Agent": "other"})
    assert seen["body"] == b"a=b+c"
    assert seen["headers"]["Authorization"] == "Basic abc"
    assert seen["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert seen["headers"]["User-Agent"] == "agentctl-core"


def test_environment_proxy_is_ignored(ca, monkeypatch):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))  # bound but not listening: a proxy there refuses
        proxy = f"http://127.0.0.1:{sock.getsockname()[1]}"
        for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(name, proxy)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        with TlsServer(answer, ca) as server:
            assert get(server.url, ca) == b"{}"


def test_user_agent(ca):
    seen = []

    def handler(h):
        seen.append((h.headers["User-Agent"], h.headers["Accept"]))
        answer(h)

    with TlsServer(handler, ca) as server:
        get(server.url, ca)
    assert seen == [("agentctl-core", "application/json")]


def test_json_object_strict():
    assert fetch.json_object(b'{"a":1}') == {"a": 1}
    for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b"[1]", b"nope", b'{"a":"\xff"}', b""):
        failing("json", lambda raw=raw: fetch.json_object(raw))


def test_context_is_strict():
    context = fetch.tls_context()
    assert context.check_hostname
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2


def _old_tls(context):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1


def test_tls_1_1_refused(ca):
    with TlsServer(answer, ca, tune=_old_tls) as server:
        control = ssl.create_default_context(cafile=str(ca.pem))
        _old_tls(control)
        try:
            with (
                socket.create_connection(("127.0.0.1", server.server_address[1]), 5) as raw,
                control.wrap_socket(raw, server_hostname="localhost") as secured,
            ):
                assert secured.version() == "TLSv1.1"
        except ssl.SSLError:
            pytest.skip("this OpenSSL cannot offer TLS 1.1")
        failing("tls", lambda: get(server.url, ca))
