"""The section [plugins.login-oidc], read from the config files only.

Anything wrong makes the method unavailable, with fixed sentences that never quote a value.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from agentctl_core.auth import clean_name

from actl_login_oidc.service import ALGORITHMS as ALGORITHM_NAMES

DEFAULT_LABEL = "Single sign-on"
BASIC, POST, NONE = "client_secret_basic", "client_secret_post", "none"
TOKEN_AUTH = (BASIC, POST, NONE)
PROMPTS = ("", "login", "select_account")

_ISSUER = re.compile(r"https://[^\s?#@]+")
_CLIENT_ID = re.compile(r"[\x21-\x7e]{1,255}")
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]{1,64}")
_SECRET = re.compile(rb"[\x21-\x7e]{1,4096}")
_SECRET_MAX = 4096
_CA_MAX = 1 << 20
_AGE_MIN, _AGE_MAX = 60, 2592000
_DEFAULT_PORT = {"http": 80, "https": 443}


def _property(kind: str, default: Any, description: str, **more: Any) -> dict[str, Any]:
    return {"type": kind, "default": default, "description": description, **more}


SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["issuer", "client_id"],
    "properties": {
        "issuer": _property(
            "string",
            "",
            "The provider's issuer URL, exactly as it announces it.",
            pattern=r"^https://[^\s?#@]+$",
            maxLength=255,
        ),
        "client_id": _property(
            "string", "", "The client id at the provider.", pattern=r"^[\x21-\x7e]{1,255}$"
        ),
        "client_secret_file": _property(
            "string", "", "A file holding the client secret, readable by you alone."
        ),
        "token_auth": _property(
            "string",
            BASIC,
            "How the client proves itself.",
            enum=list(TOKEN_AUTH),
        ),
        "scopes": _property(
            "array",
            ["openid"],
            "What to ask for; must hold openid.",
            items={"type": "string", "pattern": r"^[\x21\x23-\x5b\x5d-\x7e]{1,64}$"},
            minItems=1,
            maxItems=16,
            uniqueItems=True,
        ),
        "algorithms": _property(
            "array",
            ["RS256"],
            "Signature algorithms accepted in the ID token.",
            items={"type": "string", "enum": list(ALGORITHM_NAMES)},
            minItems=1,
            maxItems=4,
            uniqueItems=True,
        ),
        "label": _property(
            "string", DEFAULT_LABEL, "The name on the button.", minLength=1, maxLength=40
        ),
        "ca_file": _property("string", "", "Trust only the certificates in this file."),
        "max_age_s": _property(
            "integer",
            0,
            "How old the sign-in at the provider may be; 0 is off, else at least 60.",
            minimum=0,
            maximum=_AGE_MAX,
        ),
        "prompt": _property("string", "", "Sent to the provider.", enum=list(PROMPTS)),
    },
}


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str = field(default="", repr=False)
    token_auth: str = BASIC
    scopes: tuple[str, ...] = ("openid",)
    algorithms: tuple[str, ...] = ("RS256",)
    label: str = DEFAULT_LABEL
    ca_file: str = ""
    max_age_s: int = 0
    prompt: str = ""


@dataclass(frozen=True)
class Settings:
    state: str  # "off" | "ok" | "invalid"
    config: OidcConfig | None = None
    problems: tuple[str, ...] = ()
    public_url: str = ""


OFF = Settings("off")


def origin(url: str) -> str:
    """ "scheme://host[:port]" with a lower-case host and no default port; "" when not a URL."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except (ValueError, TypeError, AttributeError):
        return ""
    if parts.scheme not in _DEFAULT_PORT or not parts.hostname:
        return ""
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    given = "" if port in (None, _DEFAULT_PORT[parts.scheme]) else f":{port}"
    return f"{parts.scheme}://{host}{given}"


def reachable(public_url: str) -> bool:
    """Whether a sign-in can work at this address at all: https, or a loopback name."""
    found = origin(public_url)
    loopback = urlsplit(found).hostname in ("localhost", "127.0.0.1", "::1")
    return found.startswith("https://") or loopback


def _issuer(value: object) -> bool:
    if not (isinstance(value, str) and len(value) <= 255 and _ISSUER.fullmatch(value)):
        return False
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises for a port that is not one
    except ValueError:
        return False
    return bool(parts.hostname) and value.isprintable()


def _distinct(value: object, most: int, good: Any) -> bool:
    return (
        isinstance(value, list | tuple)
        and 1 <= len(value) <= most
        and all(isinstance(v, str) and good(v) for v in value)
        and len(set(value)) == len(value)
    )


def _secret(path: str) -> tuple[str, str]:
    """(secret, problem). The file is checked through the descriptor that is read."""
    if not os.path.isabs(path):
        return "", "client_secret_file must be an absolute path."
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path, flags), "rb") as handle:
            found = os.fstat(handle.fileno())
            if not stat.S_ISREG(found.st_mode):
                return "", "client_secret_file must be a regular file, not a link."
            if found.st_uid != os.getuid() or found.st_mode & 0o077:
                return "", "client_secret_file must be readable by you alone (chmod 600)."
            raw = handle.read(_SECRET_MAX + 1)
    except (OSError, ValueError):
        return "", "client_secret_file cannot be read, or is a link."
    content = raw.removesuffix(b"\n")
    if len(raw) > _SECRET_MAX or not _SECRET.fullmatch(content):
        return "", "client_secret_file must hold one line of 1 to 4096 printable characters."
    return content.decode("ascii"), ""


def _ca_loads(path: str) -> bool:
    try:
        found = os.stat(path)
        if not (os.path.isabs(path) and stat.S_ISREG(found.st_mode) and found.st_size <= _CA_MAX):
            return False
        from actl_login_oidc import fetch

        fetch.tls_context(path)  # loads ssl, so only when a file is named
    except (OSError, ValueError):
        return False
    return True


def _value_problems(values: Mapping[str, Any]) -> list[str]:
    """The rules of the settings that stand each on their own."""
    problems: list[str] = []

    def need(good: object, sentence: str) -> None:
        if not good:
            problems.append(sentence)

    scopes, algorithms = values["scopes"], values["algorithms"]
    if not _distinct(scopes, 16, _SCOPE.fullmatch):
        problems.append("scopes must be 1 to 16 different scope names.")
    else:
        need("openid" in scopes, 'scopes must contain "openid".')
    need(
        _distinct(algorithms, 4, ALGORITHM_NAMES.__contains__),
        "algorithms must be a list from RS256, PS256, ES256 and EdDSA.",
    )
    label = values["label"]
    need(
        isinstance(label, str) and label and label == clean_name(label),
        "label must be one plain line of 1 to 40 characters.",
    )
    ca_file = values["ca_file"]
    need(
        isinstance(ca_file, str) and (not ca_file or _ca_loads(ca_file)),
        "ca_file must be empty or the absolute path of a readable PEM certificate file.",
    )
    max_age = values["max_age_s"]
    need(
        type(max_age) is int and (max_age == 0 or _AGE_MIN <= max_age <= _AGE_MAX),
        "max_age_s must be 0 or between 60 and 2592000.",
    )
    prompt = values["prompt"]
    need(prompt in PROMPTS, 'prompt must be "", "login" or "select_account".')
    return problems


def _parse(section: Mapping[str, Any], public_url: str) -> Settings:
    problems = []
    for key in section:
        if key not in SCHEMA["properties"]:
            shown = "".join(c for c in str(key) if c.isprintable())[:40]
            problems.append(f"unknown key: {shown}")
    values = {name: entry["default"] for name, entry in SCHEMA["properties"].items()}
    values.update({k: v for k, v in section.items() if k in values})

    def need(good: object, sentence: str) -> None:
        if not good:
            problems.append(sentence)

    need(_issuer(values["issuer"]), "issuer must be set to an https URL without user or query.")
    client_id = values["client_id"]
    need(
        isinstance(client_id, str) and _CLIENT_ID.fullmatch(client_id),
        "client_id must be set, to 1 to 255 printable characters.",
    )
    secret_file, secret = values["client_secret_file"], ""
    if not isinstance(secret_file, str):
        problems.append("client_secret_file must be a string.")
    elif secret_file:
        secret, problem = _secret(secret_file)
        need(not problem, problem)
    token_auth = section.get("token_auth", BASIC if secret_file else NONE)
    if token_auth not in TOKEN_AUTH:
        problems.append("token_auth must be client_secret_basic, client_secret_post or none.")
    else:
        need(
            (token_auth == NONE) == (secret_file == ""),
            "token_auth is none exactly when there is no client_secret_file.",
        )
    problems += _value_problems(values)
    if problems:
        return Settings("invalid", problems=tuple(problems), public_url=public_url)
    found = OidcConfig(
        issuer=values["issuer"],
        client_id=client_id,
        client_secret=secret,
        token_auth=token_auth,
        scopes=tuple(values["scopes"]),
        algorithms=tuple(values["algorithms"]),
        label=values["label"],
        ca_file=values["ca_file"],
        max_age_s=values["max_age_s"],
        prompt=values["prompt"],
    )
    return Settings("ok", found, public_url=public_url)


def parse(section: object, public_url: str = "") -> Settings:
    """Never raises."""
    public_url = public_url if isinstance(public_url, str) else ""
    if section is None or (isinstance(section, Mapping) and not section):
        return Settings("off", public_url=public_url)
    try:
        if not isinstance(section, Mapping):
            raise TypeError
        return _parse(section, public_url)
    except Exception:  # a boot must not fail on a setting
        return Settings("invalid", problems=("The section cannot be read.",), public_url=public_url)


def from_config(config: Any) -> Settings:
    return parse(config.get("plugins.login-oidc", {}), config.get("web.public_url", ""))
