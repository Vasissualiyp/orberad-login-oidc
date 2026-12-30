"""A stand-in OpenID Connect provider over real https on loopback, with switches to misbehave.

As a program: python tests/fakeidp.py --port 9443 --dir DIR [--form] [--redirect-uri URL]
"""

from __future__ import annotations

import base64
import hashlib
import html
import http.client
import json
import os
import secrets
import ssl
import sys
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urlsplit

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives.asymmetric import rsa
from tests.support import keys
from tests.support.tlsserver import TlsServer


@dataclass
class Lies:
    discovery_issuer: str | None = None
    http_endpoint: bool = False
    redirect_discovery: bool = False
    redirect_jwks: bool = False
    huge_discovery: bool = False
    drop_discovery: tuple[str, ...] = ()
    slow_token_s: float = 0.0
    hang_s: float = 0.0  # every answer waits this long
    down: bool = False
    alg: str = "RS256"
    other_key: bool = False
    claims: dict[str, Any] = field(default_factory=dict)
    drop: tuple[str, ...] = ()
    error: str = ""
    iss_param: str = "right"
    announce_iss: bool = False
    token_type: str = "Bearer"
    no_id_token: bool = False
    no_kid: bool = False
    extra_key: bool = False  # a second usable key, kid "spare"
    duplicate_kid: bool = False
    accept_reused_code: bool = False
    wrong_at_hash: bool = False
    no_pkce_s256: bool = False


class FakeIdp:
    client_id = "agentctl-test"
    client_secret = "fake-secret-for-tests-0123456789abcdef"

    def __init__(
        self,
        directory: Path,
        *,
        port: int = 0,
        form: bool = False,
        token_auth: str = "client_secret_basic",
    ) -> None:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        ca = keys.Ca(directory)
        self.ca_file = ca.pem
        self.secret_file = directory / "client_secret"
        fd = os.open(self.secret_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(self.client_secret + "\n")
        self.secret_file.chmod(0o600)
        self.user: dict[str, Any] = {
            "sub": "alice",
            "email": "alice@example.com",
            "email_verified": True,
            "preferred_username": "alice",
        }
        self.redirect_uris: list[str] = []
        self.lies = Lies()
        self.requests: list[tuple[str, str]] = []
        self.token_requests: list[dict[str, Any]] = []
        self.form = form
        self.token_auth = token_auth
        self._codes: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, dict[str, str]] = {}
        self._number = 1
        self._keys: dict[str, Any] = {}
        self._server = TlsServer(self._handle, ca, port=port)
        self.issuer = self._server.url

    # -- keys and tokens ---------------------------------------------------------------------------

    def _key(self, family: str) -> Any:
        if family not in self._keys:
            make = {
                "RSA": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
                "EC": keys.ec_key,
                "OKP": keys.ed_key,
            }
            self._keys[family] = make[family]()
        return self._keys[family]

    def _family(self) -> str:
        return {"ES256": "EC", "EdDSA": "OKP"}.get(self.lies.alg, "RSA")

    @property
    def kid(self) -> str:
        return f"k{self._number}"

    def rotate(self) -> None:
        self._number += 1
        self._keys = {}

    def _jwks(self) -> dict:
        entries = [keys.jwk(self._key(self._family()), kid=self.kid)]
        if self.lies.duplicate_kid:
            entries.append(keys.jwk(keys.ec_key(), kid=self.kid))
        if self.lies.extra_key or self.lies.duplicate_kid:
            entries.append(keys.jwk(keys.rsa_key(), kid="spare"))
        return keys.jwks(*entries)

    def _id_token(self, grant: dict[str, Any], access: str) -> str:
        now = int(time.time())
        hashed = hashlib.new("sha512" if self.lies.alg == "EdDSA" else "sha256", access.encode())
        digest = hashed.digest()
        claims = {
            "iss": self.issuer,
            "aud": self.client_id,
            "nonce": grant["nonce"],
            "iat": now,
            "exp": now + 300,
            "auth_time": grant["auth_time"],
            "at_hash": keys.b64url(digest[: len(digest) // 2]),
            **self.user,
        }
        if self.lies.wrong_at_hash:
            claims["at_hash"] = keys.b64url(b"0" * 16)
        claims.update(self.lies.claims)
        for name in self.lies.drop:
            claims.pop(name, None)
        private = self._key(self._family())
        if self.lies.other_key:
            private = keys.rsa_key(2048)
        return keys.mint(
            claims, private, alg=self.lies.alg, kid=None if self.lies.no_kid else self.kid
        )

    # -- the endpoints -----------------------------------------------------------------------------

    def _handle(self, h: Any) -> None:
        path = urlsplit(h.path).path
        self.requests.append((h.command, path))
        if self.lies.hang_s:
            time.sleep(self.lies.hang_s)
        if self.lies.down:
            h.close_connection = True
            return
        routes = {
            ("GET", "/.well-known/openid-configuration"): self._discovery,
            ("GET", "/jwks"): self._keys_endpoint,
            ("GET", "/authorize"): self._authorize,
            ("POST", "/authorize/approve"): self._approve,
            ("POST", "/token"): self._token,
        }
        found = routes.get((h.command, path))
        if found is None:
            return self._send(h, 404, b"no")
        found(h)

    def _send(
        self,
        h: BaseHTTPRequestHandler,
        status: int,
        body: bytes,
        headers: dict[str, str] | None = None,
    ) -> None:
        h.send_response(status)
        for name, value in (headers or {}).items():
            h.send_header(name, value)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    def _json(self, h: Any, data: dict, status: int = 200) -> None:
        self._send(h, status, json.dumps(data).encode(), {"Content-Type": "application/json"})

    def _discovery(self, h: Any) -> None:
        if self.lies.redirect_discovery:
            return self._send(h, 302, b"", {"Location": f"{self.issuer}/elsewhere"})
        token = f"{self.issuer}/token"
        doc = {
            "issuer": self.lies.discovery_issuer or self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": token.replace("https:", "http:")
            if self.lies.http_endpoint
            else token,
            "jwks_uri": f"{self.issuer}/jwks",
            "id_token_signing_alg_values_supported": [self.lies.alg],
            "token_endpoint_auth_methods_supported": [self.token_auth],
            "code_challenge_methods_supported": ["plain"] if self.lies.no_pkce_s256 else ["S256"],
            "authorization_response_iss_parameter_supported": self.lies.announce_iss,
        }
        if self.lies.huge_discovery:
            doc["padding"] = "x" * 71680
        for name in self.lies.drop_discovery:
            doc.pop(name)
        self._json(h, doc)

    def _keys_endpoint(self, h: Any) -> None:
        if self.lies.redirect_jwks:
            return self._send(h, 302, b"", {"Location": f"{self.issuer}/elsewhere"})
        self._json(h, self._jwks())

    def _authorize(self, h: Any) -> None:
        query = dict(parse_qsl(urlsplit(h.path).query))
        good = (
            query.get("client_id") == self.client_id
            and query.get("redirect_uri") in self.redirect_uris
            and query.get("response_type") == "code"
            and query.get("code_challenge_method") == "S256"
            and query.get("code_challenge")
            and "openid" in query.get("scope", "").split()
        )
        if not good:
            return self._send(h, 400, b"bad authorization request")
        if not self.form:
            return self._grant(h, query)
        ticket = secrets.token_urlsafe(16)
        self._pending[ticket] = query
        page = (
            "<!doctype html><meta name=viewport content='width=device-width'>"
            "<title>Test provider</title><style>:root{color-scheme:light dark}"
            "body{font:16px system-ui;display:grid;place-content:center;min-height:90vh}"
            "button{font:inherit;padding:12px 20px}</style>"
            "<form method=post action=/authorize/approve>"
            f"<input type=hidden name=ticket value='{html.escape(ticket)}'>"
            f"<button>Sign in as {html.escape(self.user['sub'])}</button></form>"
        )
        self._send(h, 200, page.encode(), {"Content-Type": "text/html; charset=utf-8"})

    def _approve(self, h: Any) -> None:
        ticket = parse_qs(h.body.decode()).get("ticket", [""])[0]
        query = self._pending.pop(ticket, None)
        if query is None:
            return self._send(h, 400, b"no such request")
        self._grant(h, query)

    def _grant(self, h: Any, query: dict[str, str]) -> None:
        back = {"state": query.get("state", "")}
        if self.lies.error:
            back["error"] = self.lies.error
        else:
            code = secrets.token_urlsafe(24)
            self._codes[code] = {**query, "auth_time": int(time.time())}
            back["code"] = code
        if self.lies.iss_param != "omit":
            wrong = "https://other.example.com"
            back["iss"] = self.issuer if self.lies.iss_param == "right" else wrong
        self._send(h, 302, b"", {"Location": f"{query['redirect_uri']}?{urlencode(back)}"})

    def _client(self, h: Any, form: dict[str, str]) -> bool:
        header = h.headers.get("Authorization", "")
        if self.token_auth == "client_secret_basic":
            try:
                pair = base64.b64decode(header.removeprefix("Basic "), validate=True).decode()
            except ValueError:
                return False
            name, _, secret = pair.partition(":")
            return (unquote(name), unquote(secret)) == (self.client_id, self.client_secret)
        if header or form.get("client_id") != self.client_id:
            return False
        wanted = self.client_secret if self.token_auth == "client_secret_post" else None
        return form.get("client_secret") == wanted

    def _token(self, h: Any) -> None:
        form = dict(parse_qsl(h.body.decode()))
        self.token_requests.append(form)
        if not self._client(h, form):
            return self._json(h, {"error": "invalid_client"}, 401)
        code = form.get("code", "")
        grant = self._codes.get(code)
        if grant is None or form.get("grant_type") != "authorization_code":
            return self._json(h, {"error": "invalid_grant"}, 400)
        if not self.lies.accept_reused_code:
            del self._codes[code]
        verifier = form.get("code_verifier", "")
        challenge = keys.b64url(hashlib.sha256(verifier.encode()).digest())
        if (
            form.get("redirect_uri") != grant["redirect_uri"]
            or challenge != grant["code_challenge"]
        ):
            return self._json(h, {"error": "invalid_grant"}, 400)
        access = secrets.token_urlsafe(24)
        answer = {
            "access_token": access,
            "token_type": self.lies.token_type,
            "expires_in": 300,
            "id_token": self._id_token(grant, access),
        }
        if self.lies.no_id_token:
            del answer["id_token"]
        if not self.lies.slow_token_s:
            return self._json(h, answer)
        body = json.dumps(answer).encode()
        h.send_response(200)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        end = time.monotonic() + self.lies.slow_token_s
        for position in range(len(body)):
            if time.monotonic() >= end:
                return h.wfile.write(body[position:])
            time.sleep(0.2)
            h.wfile.write(body[position : position + 1])
            h.wfile.flush()

    # -- running -----------------------------------------------------------------------------------

    def section(self) -> str:
        lines = [
            "[plugins.login-oidc]",
            f"issuer = {json.dumps(self.issuer)}",
            f"client_id = {json.dumps(self.client_id)}",
            f"ca_file = {json.dumps(str(self.ca_file))}",
            f"token_auth = {json.dumps(self.token_auth)}",
        ]
        if self.token_auth != "none":
            lines.append(f"client_secret_file = {json.dumps(str(self.secret_file))}")
        return "\n".join(lines) + "\n"

    def start(self) -> FakeIdp:
        self._server.__enter__()
        return self

    def stop(self) -> None:
        self._server.__exit__()

    def __enter__(self) -> FakeIdp:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


def browse(url: str, ca_file: Path) -> dict[str, str]:
    """What the browser would bring back: GET the authorization URL, read the redirect."""
    parts = urlsplit(url)
    context = ssl.create_default_context(cafile=str(ca_file))
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, context=context)
    try:
        connection.request("GET", f"{parts.path}?{parts.query}")
        answer = connection.getresponse()
        if answer.status != 302:
            raise AssertionError(f"the provider answered {answer.status}")
        return dict(parse_qsl(urlsplit(answer.getheader("Location")).query))
    finally:
        connection.close()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--form", action="store_true")
    parser.add_argument("--redirect-uri", default="http://localhost:8790/login/login-oidc/callback")
    args = parser.parse_args()
    idp = FakeIdp(args.dir, port=args.port, form=args.form)
    idp.redirect_uris.append(args.redirect_uri)
    with idp:
        print(idp.section(), flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
