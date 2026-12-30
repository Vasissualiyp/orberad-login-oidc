"""The sign-in: authorization code with PKCE, state and nonce."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode

from agentctl_core.auth import clean_name
from agentctl_core.auth.challenges import ChallengeStore
from agentctl_core.auth.types import Availability, Identity, LoginContext, Subject
from agentctl_core.kernel.clock import Clock, SystemClock
from agentctl_core.kernel.errors import Denied

from actl_login_oidc import config, discovery
from actl_login_oidc import fetch as http
from actl_login_oidc.config import OidcConfig, Settings
from actl_login_oidc.service import JwtService

if TYPE_CHECKING:
    from agentctl_core.kernel.store import JsonStore

    from actl_login_oidc.jwks import KeySet
    from actl_login_oidc.seen import Seen

CALLBACK = "/login/login-oidc/callback"
STATE_TTL_S = 600.0
MAX_STATES = 1000
TOKEN_BYTES = 65536
TOKEN_TIMEOUT_S = 5.0
LEEWAY_S = 60.0
MAX_ID_TOKEN_LIFETIME_S = 86400.0
# Refusals, for the audit log only; "jwt_" + a code of jwt.CODES besides.
CODES: tuple[str, ...] = (
    "unavailable",
    "purpose",
    "state",
    "callback",
    "idp_error",
    "iss_param",
    "code",
    "discovery",
    "busy",
    "token_endpoint",
    "token_answer",
    "azp",
    "nonce",
    "sub",
    "at_hash",
    "auth_time",
)

_VALUE_MAX = 4096
_CODE = re.compile(r"[\x21-\x7e]{1,2048}")
_SUB = re.compile(r"[\x21-\x7e]{1,255}")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _same(claim: object, wanted: str) -> bool:
    return isinstance(claim, str) and hmac.compare_digest(
        claim.encode("utf-8", "surrogatepass"), wanted.encode("utf-8")
    )


def _label(claims: Mapping[str, Any]) -> str:
    names = ["email", "preferred_username", "name"]
    if claims.get("email_verified") is False:
        names.remove("email")
    for name in names:
        value = claims.get(name)
        if isinstance(value, str) and (cleaned := clean_name(value)):
            return cleaned
    return ""


class OidcProvider:
    id = "login-oidc"
    kind = "redirect"
    needs = frozenset({"secure_context", "public_url"})
    settings = config.SCHEMA

    def __init__(
        self,
        settings: Callable[[], Settings],
        jwks_store: JsonStore,
        seen: Seen,
        *,
        clock: Clock | None = None,
        fetch_post: Callable[..., tuple[int, bytes]] | None = None,
    ) -> None:
        self._settings = settings
        self._store = jwks_store
        self._seen = seen
        self._clock = clock or SystemClock()
        self._fetch_post = fetch_post or http.post_form
        self._states = ChallengeStore(ttl=STATE_TTL_S, max_items=MAX_STATES, clock=self._clock)
        self._made = threading.Lock()  # guards only the making of the two objects below
        self._discovery: tuple[tuple[str, str], discovery.Discovery] | None = None
        self._keys: tuple[tuple[str, str], KeySet] | None = None

    @property
    def label(self) -> str:
        found = self._settings().config
        return found.label if found else config.DEFAULT_LABEL

    def configured(self) -> bool:
        """Whether the settings of this process could work at all: with False a listed identity
        counts for nothing. Whether the provider answers now is no reason."""
        settings = self._settings()
        return settings.state == "ok" and config.reachable(settings.public_url)

    def available(self, ctx: LoginContext) -> Availability:
        settings = self._settings()
        if settings.state == "off":
            return Availability(False, "Not set up on this server.")
        if settings.state != "ok" or settings.config is None:
            reason = "The settings are not valid; run actl login-oidc check on the host."
            return Availability(False, reason)
        if not ctx.secure:
            return Availability(False, "Needs HTTPS or localhost.")
        wanted = config.origin(settings.public_url)
        if not wanted:
            return Availability(False, "Needs web.public_url.")
        if ctx.public_origin != wanted:
            return Availability(False, f"Works only at {wanted}.")
        return Availability(True)

    def _config(self, ctx: LoginContext) -> OidcConfig:
        if not self.available(ctx).ok:
            raise Denied("unavailable")
        return self._settings().config  # type: ignore[return-value]

    def _getter(self, limit: int, timeout: float, ca_file: str) -> Callable[[str], bytes]:
        return lambda url: http.get(url, limit=limit, timeout=timeout, ca_file=ca_file)

    def _endpoints(self, found: OidcConfig) -> discovery.Endpoints:
        key = (found.issuer, found.ca_file)
        with self._made:
            if self._discovery is None or self._discovery[0] != key:
                fetch = self._getter(discovery.MAX_BYTES, discovery.TIMEOUT_S, found.ca_file)
                made = discovery.Discovery(found.issuer, fetch=fetch, clock=self._clock.monotonic)
                self._discovery = (key, made)
            current = self._discovery[1]
        try:
            return current.get()
        except discovery.DiscoveryError:
            raise Denied("discovery") from None

    def _key_set(self, url: str, ca_file: str) -> KeySet:
        from actl_login_oidc import jwks

        with self._made:
            if self._keys is None or self._keys[0] != (url, ca_file):
                fetch = self._getter(jwks.MAX_JWKS_BYTES, jwks.FETCH_TIMEOUT_S, ca_file)
                made = jwks.KeySet(url, self._store, fetch=fetch, clock=self._clock.now)
                self._keys = ((url, ca_file), made)
            return self._keys[1]

    def begin(self, ctx: LoginContext, body: Mapping[str, Any]) -> dict[str, Any]:
        if body.get("purpose", "login") != "login":
            raise Denied("purpose")
        found = self._config(ctx)
        endpoints = self._endpoints(found)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        redirect_uri = ctx.public_origin + CALLBACK
        state = self._states.put(
            {
                "purpose": "login",
                "origin": ctx.public_origin,
                "rp_id": ctx.rp_id,
                "nonce": nonce,
                "verifier": verifier,
                "redirect_uri": redirect_uri,
                "issuer": endpoints.issuer,
                "iss_required": endpoints.iss_parameter,
                "at": self._clock.now(),
            },
            client=ctx.client,  # one stranger drops only their own states
        )
        params = {
            "response_type": "code",
            "client_id": found.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(found.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": _b64url(hashlib.sha256(verifier.encode("ascii")).digest()),
            "code_challenge_method": "S256",
        }
        if found.max_age_s > 0:
            params["max_age"] = str(found.max_age_s)
        if found.prompt:
            params["prompt"] = found.prompt
        url = endpoints.authorization_endpoint
        return {"redirect": url + ("&" if "?" in url else "?") + urlencode(params)}

    def verify(self, ctx: LoginContext, body: Mapping[str, Any]) -> Identity:
        purpose = body.get("purpose", "login")
        # First of all, so that the state is used up whatever follows.
        record = self._states.take(
            body.get("state"), purpose=purpose, origin=ctx.public_origin, rp_id=ctx.rp_id
        )
        if record is None:
            raise Denied("state")
        if purpose != "login":
            raise Denied("purpose")
        code = self._callback_code(body, record)
        found = self._config(ctx)
        endpoints = self._endpoints(found)
        answer = self._token(found, endpoints.token_endpoint, code, record)
        claims, alg = self._claims(found, endpoints.jwks_uri, answer["id_token"], record)
        sub = self._check(found, claims, alg, answer, record)
        subject = f"{claims['iss']} {sub}"
        label = _label(claims)
        self._seen.note(subject, label, ctx.client)
        return Identity(self.id, subject, amr=("sso",), label=label)

    def _callback_code(self, body: Mapping[str, Any], record: Mapping[str, Any]) -> str:
        for name, value in body.items():
            if name != "purpose" and not (isinstance(value, str) and len(value) <= _VALUE_MAX):
                raise Denied("callback")
        if "error" in body:
            raise Denied("idp_error")
        if "iss" in body:
            if body["iss"] != record["issuer"]:
                raise Denied("iss_param")
        elif record["iss_required"]:
            raise Denied("iss_param")
        code = body.get("code")
        if not isinstance(code, str) or not _CODE.fullmatch(code):
            raise Denied("code")
        return code

    def _token(
        self, found: OidcConfig, url: str, code: str, record: Mapping[str, Any]
    ) -> dict[str, Any]:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": record["redirect_uri"],
            "code_verifier": record["verifier"],
        }
        headers = {}
        if found.token_auth == config.BASIC:
            pair = f"{quote(found.client_id, safe='')}:{quote(found.client_secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            form["client_id"] = found.client_id
            if found.token_auth == config.POST:
                form["client_secret"] = found.client_secret
        try:
            status, raw = self._fetch_post(
                url,
                form,
                limit=TOKEN_BYTES,
                timeout=TOKEN_TIMEOUT_S,
                ca_file=found.ca_file,
                headers=headers,
            )
        except http.FetchError as error:  # its text stays out of the refusal
            raise Denied("busy" if error.code == "busy" else "token_endpoint") from None
        except Exception:
            raise Denied("token_endpoint") from None
        if status != 200:
            raise Denied("token_endpoint")
        try:
            answer = http.json_object(raw)
        except http.FetchError:
            raise Denied("token_answer") from None
        kind = answer.get("token_type")
        if not isinstance(kind, str) or kind.lower() != "bearer":
            raise Denied("token_answer")
        if not isinstance(answer.get("id_token"), str):
            raise Denied("token_answer")
        return answer

    def _claims(
        self, found: OidcConfig, jwks_uri: str, token: str, record: Mapping[str, Any]
    ) -> tuple[dict[str, Any], str]:
        """The claims of a verified ID token and the algorithm that signed it."""
        offered = JwtService()
        rules = offered.Rules(
            issuer=record["issuer"],
            audiences=(found.client_id,),
            algorithms=found.algorithms,
            leeway_s=LEEWAY_S,
            max_lifetime_s=MAX_ID_TOKEN_LIFETIME_S,
            require_iat=True,
            kid_required=False,
        )
        keys = self._key_set(jwks_uri, found.ca_file)
        try:
            claims = offered.verify(token, keys, rules, now=self._clock.now())
        except offered.JwtError as error:
            raise Denied(f"jwt_{error.code}") from None  # type: ignore[attr-defined]
        from actl_login_oidc import jwt

        return claims, jwt.header(token, rules.max_size)["alg"]

    def _check(
        self,
        found: OidcConfig,
        claims: Mapping[str, Any],
        alg: str,
        answer: Mapping[str, Any],
        record: Mapping[str, Any],
    ) -> str:
        """The claim checks that follow the signature; returns "sub"."""
        many = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
        if claims.get("azp") != found.client_id if "azp" in claims else many:
            raise Denied("azp")
        if not _same(claims.get("nonce"), record["nonce"]):
            raise Denied("nonce")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not _SUB.fullmatch(sub):
            raise Denied("sub")
        if "at_hash" in claims:
            access = answer.get("access_token")
            if not isinstance(access, str) or not access.isascii():
                raise Denied("at_hash")
            digest = hashlib.new("sha512" if alg == "EdDSA" else "sha256", access.encode("ascii"))
            raw = digest.digest()
            if not _same(claims["at_hash"], _b64url(raw[: len(raw) // 2])):
                raise Denied("at_hash")
        if found.max_age_s > 0:
            self._check_age(claims.get("auth_time"), found.max_age_s)
        return sub

    def _check_age(self, auth_time: object, max_age_s: int) -> None:
        from actl_login_oidc import jwt

        now = self._clock.now()
        if (
            not jwt.is_number(auth_time)
            or auth_time > now + LEEWAY_S  # type: ignore[operator]
            or now - auth_time > max_age_s + LEEWAY_S  # type: ignore[operator]
        ):
            raise Denied("auth_time")

    def enrol(self, ctx: LoginContext, body: Mapping[str, Any]) -> Subject:
        raise Denied("purpose")  # identities are listed on the host

    def forget(self, subject: Subject) -> None:
        return None
