"""`orberad login-oidc check|seen`: help with setting up. It changes nothing."""

from __future__ import annotations

import argparse
import json
import shlex
from typing import Any, TextIO

from orberad.auth.exposure import ExposureError, url_class
from orberad.auth.identities import Identities
from orberad.kernel.store import JsonStore

from orberad_login_oidc import config, discovery, seen
from orberad_login_oidc.provider import CALLBACK

EXAMPLE = (
    "add to config.toml:",
    "[plugins.login-oidc]",
    'issuer = "https://idp.example.com"',
    'client_id = "orberad"',
    'client_secret_file = "/absolute/path/to/secret"',
)

# Before `orberad web login try` an entry of this name brought the button up. It is nobody (a
# subject with a space in it is always refused), but core counts it as listed.
NOBODY = "first sign-in"


def _check(name: str, status: str, detail: str, *fix: str) -> dict[str, str]:
    return {"id": name, "status": status, "detail": detail, "fix": "\n".join(fix)}


def _config_check(settings: config.Settings) -> dict[str, str]:
    if settings.state == "off":
        return _check("config", "fail", "the plugin is not set up", *EXAMPLE)
    if settings.state != "ok":
        return _check("config", "fail", "the settings are not valid", *settings.problems)
    return _check("config", "ok", "the settings are valid")


def _url_check(public_url: str) -> dict[str, str]:
    fix = 'set under [web]: public_url = "https://agents.example.com"'
    if not config.reachable(public_url):
        return _check("public_url", "fail", "web.public_url must be https, or localhost", fix)
    address = config.origin(public_url) + CALLBACK
    return _check("public_url", "ok", f"redirect URI to register: {address}")


def _failure(error: discovery.DiscoveryError, issuer: str) -> str:
    if error.code == "fetch":
        return f"cannot fetch {discovery.url_of(issuer)}: {error.detail}"
    # What the provider announced is never printed: it is text of the remote side.
    return {
        "issuer": "the provider calls itself something else; set issuer exactly to what it"
        " announces",
        "endpoint": "an endpoint the provider announces is not a plain https URL",
        "fields": "the discovery document lacks something this needs (PKCE S256 included)",
    }.get(error.code, error.code)


def _fit(found: config.OidcConfig, ends: discovery.Endpoints) -> dict[str, str]:
    notes = []
    if ends.algorithms is not None and not set(found.algorithms) & set(ends.algorithms):
        notes.append("the provider names none of your algorithms")
    if ends.auth_methods is not None and found.token_auth not in ends.auth_methods:
        notes.append("the provider does not name your token_auth")
    if ends.pkce_methods is None:
        notes.append("the provider does not say that it checks PKCE")
    if notes:
        return _check("fit", "warn", "; ".join(notes))
    return _check("fit", "ok", "the provider offers what is configured")


class _Memory:
    """A store for one check: the command changes nothing, the server's key cache included."""

    def __init__(self) -> None:
        self.doc: dict[str, Any] = {}

    def read(self) -> dict[str, Any]:
        return dict(self.doc)

    def update(self, change: Any) -> None:
        self.doc = change(dict(self.doc)) or self.doc


def _remote_checks(settings: config.Settings) -> list[dict[str, str]]:
    found = settings.config
    skipped = ("warn", "not checked: fix config first")
    if found is None:
        return [_check(name, *skipped) for name in ("discovery", "fit", "keys")]
    try:
        ends = discovery.Discovery(found.issuer, ca_file=found.ca_file).get()
    except discovery.DiscoveryError as error:
        return [
            _check("discovery", "fail", _failure(error, found.issuer)),
            *(_check(name, "warn", "not checked: fix discovery first") for name in ("fit", "keys")),
        ]
    from orberad_login_oidc.jwks import KeySet

    keys = KeySet(ends.jwks_uri, _Memory(), ca_file=found.ca_file)  # type: ignore[arg-type]
    good = keys.refresh()
    return [
        _check("discovery", "ok", "the provider answers"),
        _fit(found, ends),
        _check("keys", "ok", f"{keys.status()['count']} usable keys")
        if good
        else _check("keys", "fail", "cannot get a usable key set from the provider"),
    ]


def _identity_check(booted: Any, settings: config.Settings) -> dict[str, str]:
    subjects = [
        e.get("subject", "")
        for e in Identities(booted.paths).list()["items"]
        if e.get("provider") == "login-oidc"
    ]
    helpers = [s for s in subjects if s.endswith(" " + NOBODY)]
    remove = [f"orberad web login remove identity login-oidc {shlex.quote(s)}" for s in helpers]
    if remove and len(helpers) == len(subjects):
        detail = (
            "only a helper entry is listed, which is nobody: press the button it shows, see who it"
            " was, list yourself, and remove the helper last"
        )
        return _check("identity", "warn", detail, "orberad login-oidc seen", *remove)
    if remove:
        detail = (
            "a helper entry is listed that is nobody, yet counts as a sign-in method; remove it"
        )
        return _check("identity", "warn", detail, *remove)
    if subjects:
        return _check("identity", "ok", "an identity is listed")
    if settings.config is None:
        return _check("identity", "warn", "nobody listed yet")
    return _check(
        "identity",
        "warn",
        "nobody listed yet: show the button for 10 minutes, press it, then see who it was",
        "orberad web login try login-oidc",
        "orberad login-oidc seen",
    )


def checks(booted: Any) -> list[dict[str, str]]:
    settings = config.from_config(booted.config)
    public_url = booted.config.get("web.public_url", "")
    public_url = public_url if isinstance(public_url, str) else ""
    found = [_config_check(settings), _url_check(public_url), *_remote_checks(settings)]
    found.append(_identity_check(booted, settings))
    try:
        public = url_class(public_url, ()) == "public"
    except ExposureError:
        public = False
    if settings.config is not None and settings.config.max_age_s == 0 and public:
        detail = (
            "a revoked device with a live session at the provider signs in again with one click;"
            " set max_age_s"
        )
        found.append(_check("max_age", "warn", detail))
    else:
        found.append(_check("max_age", "ok", "nothing to say"))
    return found


def _run_check(booted: Any, as_json: bool, out: TextIO) -> int:
    found = checks(booted)
    good = all(c["status"] != "fail" for c in found)
    if as_json:
        print(json.dumps({"ok": good, "checks": found}), file=out)
    else:
        for c in found:
            print(f"{c['status']:<4}  {c['id']:<10}  {c['detail']}", file=out)
            for line in c["fix"].splitlines():
                print(f"      {line}", file=out)
    return 0 if good else 1


def _run_seen(booted: Any, as_json: bool, out: TextIO) -> int:
    store = JsonStore(booted.paths.plugin_state_dir / "login-oidc" / "seen.json")
    rows = [
        {**row, "command": seen.add_command("login-oidc", row)} for row in seen.Seen(store).rows()
    ]
    found = config.from_config(booted.config).config
    label = found.label if found else config.DEFAULT_LABEL
    if as_json:
        print(json.dumps({"seen": rows}), file=out)
    elif not rows:
        print(f"Nobody has signed in with {label} yet.", file=out)
    else:
        print(
            f"Signed in at {label} lately, newest first. A row only says who signed in at the"
            " provider: add only your own identity.",
            file=out,
        )
        for row in rows:
            who = row["label"] or row["subject"]
            print(f"{row['at']}  {who}  from {row['client']}", file=out)
            print(f"  {row['command']}", file=out)
    return 0


class _Command:
    def configure(self, parser: argparse.ArgumentParser) -> None:
        verbs = parser.add_subparsers(dest="oidc_command", required=True, metavar="COMMAND")
        for name, text in (("check", "check the setup"), ("seen", "who signed in lately")):
            verb = verbs.add_parser(name, help=text)
            verb.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    def run(self, args: argparse.Namespace, out: TextIO) -> int:
        run = _run_check if args.oidc_command == "check" else _run_seen
        return run(args.booted, getattr(args, "json", False), out)


COMMAND = _Command()
