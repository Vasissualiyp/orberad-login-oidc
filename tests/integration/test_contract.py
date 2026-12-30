"""The provider against core's contract for login providers."""

from __future__ import annotations

import pytest
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.store import JsonStore
from agentctl_core.testing.login_contract import LoginProviderContract
from tests.fakeidp import FakeIdp, browse

from actl_login_oidc import config, provider, seen

PUBLIC = "http://localhost:8790"


@pytest.fixture(scope="module")
def idp(tmp_path_factory):
    with FakeIdp(tmp_path_factory.mktemp("idp")) as running:
        running.redirect_uris.append(PUBLIC + provider.CALLBACK)
        yield running


class TestOidcProvider(LoginProviderContract):
    @pytest.fixture
    def ctx(self):
        return LoginContext(
            public_origin=PUBLIC,
            secure=True,
            rp_id="localhost",
            listener="default",
            trust="none",
            client="127.0.0.1",
        )

    @pytest.fixture
    def provider(self, idp, tmp_path):
        section = {
            "issuer": idp.issuer,
            "client_id": idp.client_id,
            "ca_file": str(idp.ca_file),
            "client_secret_file": str(idp.secret_file),
        }
        found = config.parse(section, PUBLIC)
        return provider.OidcProvider(
            lambda: found,
            JsonStore(tmp_path / "jwks.json"),
            seen.Seen(JsonStore(tmp_path / "seen.json")),
        )

    @pytest.fixture
    def valid_login(self, provider, ctx, idp):
        url = provider.begin(ctx, {"purpose": "login"})["redirect"]
        return {"purpose": "login", **browse(url, idp.ca_file)}


class TestOidcProviderUnconfigured(LoginProviderContract):
    @pytest.fixture
    def provider(self, tmp_path):
        return provider.OidcProvider(
            lambda: config.OFF,
            JsonStore(tmp_path / "jwks.json"),
            seen.Seen(JsonStore(tmp_path / "seen.json")),
        )

    # nothing is set up, so where the contract needs an answer it gets a refusal
    def test_begin_returns_a_dict(self, provider, ctx):
        with pytest.raises(Denied):
            provider.begin(ctx, {})

    def test_a_login_works_once(self, provider, ctx):
        with pytest.raises(Denied):
            provider.verify(ctx, {"purpose": "login", "state": "x" * 22, "code": "x"})

    def test_an_answer_for_another_purpose_is_denied(self, provider, ctx):
        with pytest.raises(Denied):
            provider.verify(ctx, {"purpose": "enrol", "state": "x" * 22, "code": "x"})
