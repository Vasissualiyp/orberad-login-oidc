"""OpenID Connect sign-in: Sign in with your own OpenID Connect provider."""

from __future__ import annotations

from typing import Any


class Plugin:
    id = "login-oidc"
    owner = "login-oidc"
    requires: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def register(self, api: Any) -> None:
        # A machine that runs only the node has no login package: add nothing there.
        try:
            from orberad.auth import types  # noqa: F401
        except ImportError:
            return
        from orberad.kernel.contrib import CliCommand

        from orberad_login_oidc import config
        from orberad_login_oidc.provider import OidcProvider
        from orberad_login_oidc.seen import Seen
        from orberad_login_oidc.service import VERSION, JwtService

        api.services.provide("login-oidc.jwt", JwtService(), version=VERSION)
        holder: list[config.Settings] = []
        api.on_ready(lambda booted: holder.append(config.from_config(booted.config)))
        provider = OidcProvider(
            lambda: holder[0] if holder else config.OFF,
            api.store("jwks"),
            Seen(api.store("seen"), clock=api.clock),
            clock=api.clock,
        )
        api.points.contribute("core.login_providers", provider)
        api.points.contribute(
            "core.cli",
            CliCommand(
                "login-oidc",
                "check and help OpenID Connect sign-in",
                "orberad_login_oidc.cli:COMMAND",
            ),
        )


contributor = Plugin()
