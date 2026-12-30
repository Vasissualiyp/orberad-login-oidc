from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest
from orberad.kernel.store import JsonStore
from tests.support.keys import claims, jwk, mint, rsa_key

from orberad_login_oidc import fetch, jwt, service

URL = "https://idp.example.com/jwks"


def test_service_api(tmp_path, monkeypatch):
    offered = service.JwtService()
    assert service.VERSION == "1.0"
    assert offered.Rules is jwt.Rules and offered.JwtError is jwt.JwtError
    assert offered.ALGORITHMS == jwt.ALGORITHMS and offered.CODES == jwt.CODES
    store = JsonStore(tmp_path / "jwks.json")
    store.write(
        {"url": URL, "fetched_at": time.time(), "failed_at": None, "keys": [jwk(rsa_key())]}
    )

    def never(*args, **kwargs):
        raise AssertionError("the stored keys are enough")

    monkeypatch.setattr(fetch, "get", never)
    keys = offered.key_set(URL, store)
    with pytest.raises(TypeError):
        offered.key_set(URL, store, fetch=never)  # no way around the checked https
    rules = offered.Rules("https://idp.example.com", ("orberad-test",), ("RS256",))
    wanted = claims()
    token = mint(wanted, rsa_key())
    assert offered.verify(token, keys, rules) == wanted
    assert offered.verify(token, keys, rules, now=wanted["iat"]) == wanted
    with pytest.raises(offered.JwtError, match=r"^exp$"):
        offered.verify(token, keys, rules, now=wanted["exp"] + 61)
    with pytest.raises(offered.JwtError, match=r"^format$"):
        offered.verify("nonsense", keys, rules)
    assert [k.kid for k in offered.parse_jwks({"keys": [jwk(rsa_key())]})] == ["k1"]


def test_service_module_imports_no_crypto(plugin_env):
    code = (
        "import sys; import orberad_login_oidc.service as s; s.JwtService().CODES; "
        "print([m for m in ('cryptography', 'ssl', 'urllib.request', 'http.client') "
        "if m in sys.modules])"
    )
    done = subprocess.run(
        [sys.executable, "-P", "-c", code],
        env={**os.environ, **plugin_env},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert done.stdout.strip() == "[]"


def test_child_processes_are_guarded(plugin_env):
    """The entry of ORBERAD_CONTRIB brings the network guard into a child."""
    code = (
        "import socket; from tests.support import netguard\n"
        "for _ in (netguard.CONTRIBUTOR,):\n"
        "    try: socket.create_connection(('192.0.2.1', 443), 1)\n"
        "    except OSError: pass\n"
        "print(netguard.BLOCKED)"
    )
    done = subprocess.run(
        [sys.executable, "-P", "-c", code],
        env={**os.environ, **plugin_env},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert done.stdout.strip() == "['192.0.2.1']"
