"""A small https server on loopback whose answers a test writes."""

from __future__ import annotations

import ssl
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from tests.support.keys import Ca

LOCAL_NAMES = ("localhost", "127.0.0.1")


class TlsServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False  # a trickling answer must not hold up the end of a test

    def __init__(
        self,
        handler: Callable[[BaseHTTPRequestHandler], None],
        ca: Ca,
        *,
        names: tuple[str, ...] = LOCAL_NAMES,
        tune: Callable[[ssl.SSLContext], None] | None = None,
        port: int = 0,
    ) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                # Read first: closing with unread bytes resets the connection under the answer.
                self.body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                handler(self)

            do_POST = do_GET

            def log_message(self, *args: Any) -> None:
                pass

        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(*ca.issue(*names))
        if tune:
            tune(self._context)
        super().__init__(("127.0.0.1", port), Handler)
        self.url = f"https://localhost:{self.server_address[1]}"

    def finish_request(self, request: Any, client_address: Any) -> None:
        # The handshake runs in the connection's own thread, not in the accepting one.
        with self._context.wrap_socket(request, server_side=True) as secured:
            super().finish_request(secured, client_address)

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # refused handshakes and clients that left are what some tests are about

    def __enter__(self) -> TlsServer:
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.shutdown()
        self.server_close()
