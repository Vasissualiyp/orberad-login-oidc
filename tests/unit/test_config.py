from __future__ import annotations

import os

import pytest

from orberad_login_oidc import config

SECRET = "s3cret-value-0123456789"
MINIMAL = {"issuer": "https://idp.example.com", "client_id": "orberad"}


@pytest.fixture
def secret_file(tmp_path):
    path = tmp_path / "secret"
    path.write_text(SECRET + "\n")
    path.chmod(0o600)
    return path


def test_empty_section_is_off():
    for section in ({}, None):
        assert config.parse(section, "https://a.example.com").state == "off"


def test_minimal_valid_section():
    found = config.parse(MINIMAL, "https://a.example.com")
    assert (found.state, found.public_url, found.problems) == ("ok", "https://a.example.com", ())
    assert found.config == config.OidcConfig(
        "https://idp.example.com", "orberad", token_auth="none"
    )


def test_full_valid_section(secret_file):
    section = {
        **MINIMAL,
        "client_secret_file": str(secret_file),
        "scopes": ["openid", "email"],
        "algorithms": ["ES256", "EdDSA"],
        "label": "Home SSO",
        "max_age_s": 60,
        "prompt": "login",
    }
    found = config.parse(section).config
    assert found.client_secret == SECRET and found.token_auth == "client_secret_basic"
    assert found.scopes == ("openid", "email") and found.algorithms == ("ES256", "EdDSA")


BAD = {
    "issuer-missing": ({"issuer": ""}, "issuer"),
    "issuer-http": ({"issuer": "http://idp.example.com"}, "issuer"),
    "issuer-user": ({"issuer": "https://a@idp.example.com"}, "issuer"),
    "issuer-query": ({"issuer": "https://idp.example.com?x"}, "issuer"),
    "issuer-fragment": ({"issuer": "https://idp.example.com#x"}, "issuer"),
    "issuer-newline": ({"issuer": "https://idp.example.com\n"}, "issuer"),
    "issuer-nohost": ({"issuer": "https:///x"}, "issuer"),
    "issuer-port": ({"issuer": "https://idp.example.com:99999"}, "issuer"),
    "issuer-long": ({"issuer": "https://" + "a" * 250}, "issuer"),
    "issuer-type": ({"issuer": 5}, "issuer"),
    "client-missing": ({"client_id": ""}, "client_id"),
    "client-space": ({"client_id": "a b"}, "client_id"),
    "client-type": ({"client_id": ["a"]}, "client_id"),
    "secret-relative": ({"client_secret_file": "secret"}, "client_secret_file"),
    "secret-missing": ({"client_secret_file": "/nonexistent/x"}, "client_secret_file"),
    "secret-type": ({"client_secret_file": 1}, "client_secret_file"),
    "secret-dir": ({"client_secret_file": "/"}, "client_secret_file"),
    "auth-unknown": ({"token_auth": "private_key_jwt"}, "token_auth"),
    "auth-type": ({"token_auth": ["none"]}, "token_auth"),
    "scopes-without-openid": ({"scopes": ["email"]}, "openid"),
    "scopes-empty": ({"scopes": []}, "scopes"),
    "scopes-string": ({"scopes": "openid"}, "scopes"),
    "scopes-twice": ({"scopes": ["openid", "openid"]}, "scopes"),
    "scopes-space": ({"scopes": ["openid", "a b"]}, "scopes"),
    "scopes-many": ({"scopes": ["openid", *map(str, range(16))]}, "scopes"),
    "alg-none": ({"algorithms": ["none"]}, "algorithms"),
    "alg-hs": ({"algorithms": ["HS256"]}, "algorithms"),
    "alg-empty": ({"algorithms": []}, "algorithms"),
    "alg-string": ({"algorithms": "RS256"}, "algorithms"),
    "label-empty": ({"label": ""}, "label"),
    "label-long": ({"label": "x" * 41}, "label"),
    "label-control": ({"label": "a\nb"}, "label"),
    "label-type": ({"label": 1}, "label"),
    "ca-relative": ({"ca_file": "ca.pem"}, "ca_file"),
    "ca-missing": ({"ca_file": "/nonexistent/ca.pem"}, "ca_file"),
    "ca-type": ({"ca_file": False}, "ca_file"),
    "age-short": ({"max_age_s": 59}, "max_age_s"),
    "age-long": ({"max_age_s": 2592001}, "max_age_s"),
    "age-negative": ({"max_age_s": -1}, "max_age_s"),
    "age-bool": ({"max_age_s": True}, "max_age_s"),
    "age-float": ({"max_age_s": 60.0}, "max_age_s"),
    "prompt": ({"prompt": "consent"}, "prompt"),
    "prompt-type": ({"prompt": ["login"]}, "prompt"),
    "unknown": ({"insecure": True}, "unknown key: insecure"),
}


@pytest.mark.parametrize(("over", "named"), BAD.values(), ids=BAD.keys())
def test_each_rule_refuses(over, named):
    found = config.parse({**MINIMAL, **over})
    assert found.state == "invalid" and found.config is None
    assert any(named in problem for problem in found.problems), found.problems


def test_a_ca_file_without_certificates(tmp_path):
    path = tmp_path / "ca.pem"
    path.write_text("not a certificate")
    assert config.parse({**MINIMAL, "ca_file": str(path)}).state == "invalid"
    os.mkfifo(tmp_path / "pipe")
    assert config.parse({**MINIMAL, "ca_file": str(tmp_path / "pipe")}).state == "invalid"


def test_not_a_table_and_long_key():
    assert config.parse(["x"]).state == "invalid"
    assert config.parse("").state == "invalid"
    problem = config.parse({**MINIMAL, "k\x1b" * 100: 1}).problems[0]
    assert len(problem) <= len("unknown key: ") + 40 and problem.isprintable()


def refused(path):
    found = config.parse({**MINIMAL, "client_secret_file": str(path)})
    return found.state == "invalid" and "client_secret_file" in found.problems[0]


def test_secret_file_rules(tmp_path, secret_file, monkeypatch):
    link = tmp_path / "link"
    link.symlink_to(secret_file)
    assert refused(link)
    for mode in (0o644, 0o640, 0o604, 0o660):
        secret_file.chmod(mode)
        assert refused(secret_file)
    secret_file.chmod(0o400)
    assert not refused(secret_file)
    os.mkfifo(tmp_path / "pipe", 0o600)
    assert refused(tmp_path / "pipe")
    other = tmp_path / "other"
    other.touch(0o600)
    for content in (b"", b"\n", b"a\n\n", b"a b\n", b"a\x01\n", b"a\r\n", b"x" * 4097):
        other.write_bytes(content)
        assert refused(other), content
    for content, secret in ((b"abc", "abc"), (b"abc\n", "abc"), (b"x" * 4096, "x" * 4096)):
        other.write_bytes(content)
        found = config.parse({**MINIMAL, "client_secret_file": str(other)})
        assert found.config.client_secret == secret
    uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: uid + 1)
    assert refused(secret_file)


def test_token_auth_none_iff_no_secret(secret_file):
    with_secret = {**MINIMAL, "client_secret_file": str(secret_file)}
    assert config.parse({**with_secret, "token_auth": "none"}).state == "invalid"
    assert config.parse({**MINIMAL, "token_auth": "client_secret_post"}).state == "invalid"
    assert config.parse({**MINIMAL, "token_auth": "none"}).state == "ok"
    assert config.parse({**with_secret, "token_auth": "client_secret_post"}).state == "ok"


def test_problems_hold_no_secret(tmp_path, secret_file):
    with_secret = {**MINIMAL, "client_secret_file": str(secret_file)}
    assert SECRET not in repr(config.parse(with_secret))
    broken = config.parse({**with_secret, "label": "", "max_age_s": 1})
    assert broken.state == "invalid" and SECRET not in repr(broken)
    secret_file.write_text(f"{SECRET} with spaces\n")
    assert SECRET not in repr(config.parse(with_secret))


def test_origin():
    assert config.origin("https://Agents.Example.com:443/x") == "https://agents.example.com"
    assert config.origin("http://localhost:8790") == "http://localhost:8790"
    assert config.origin("http://localhost:80/") == "http://localhost"
    assert config.origin("https://[::1]:8443") == "https://[::1]:8443"
    for bad in ("", "agents.example.com", "ftp://x", "https://x:99999", "https://", None, 5):
        assert config.origin(bad) == ""


def test_schema_lists_every_setting():
    assert set(config.SCHEMA["properties"]) == {
        "issuer",
        "client_id",
        "client_secret_file",
        "token_auth",
        "scopes",
        "algorithms",
        "label",
        "ca_file",
        "max_age_s",
        "prompt",
    }
