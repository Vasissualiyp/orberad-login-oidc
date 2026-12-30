from __future__ import annotations

import shlex

import pytest
from agentctl_core.kernel.clock import FakeClock
from agentctl_core.kernel.store import JsonStore

from actl_login_oidc import seen


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def store(tmp_path):
    return JsonStore(tmp_path / "seen.json")


def test_newest_first_and_capped(store, clock):
    made = seen.Seen(store, clock=clock)
    for number in range(12):
        clock.advance(1)
        made.note(f"iss user{number}", "", "127.0.0.1")
    assert [r["subject"] for r in made.rows()] == [f"iss user{n}" for n in range(11, 1, -1)]


def test_quiet_minute(store, clock):
    made = seen.Seen(store, clock=clock)
    made.note("iss a", "A", "1")
    made.note("iss b", "B", "1")
    rev = store.read()["rev"]
    clock.advance(59)
    made.note("iss a", "A", "1")
    assert store.read()["rev"] == rev
    clock.advance(1)
    made.note("iss a", "A", "1")
    assert [r["subject"] for r in made.rows()] == ["iss a", "iss b"]
    clock.advance(-3600)  # a row from the future does not silence the list
    made.note("iss a", "A", "2")
    assert made.rows()[0]["client"] == "2"


def test_labels_cleaned(store, clock):
    made = seen.Seen(store, clock=clock)
    made.note("iss a", "x\x1b\n" + "y" * 100, "c\n" * 100)
    row = made.rows()[0]
    assert row["label"].isprintable() and len(row["label"]) == 40
    assert row["client"].isprintable() and len(row["client"]) <= 64


def test_never_raises_and_ignores_junk(store, clock):
    store.write({"items": [1, {"subject": "x"}, "y"]})
    made = seen.Seen(store, clock=clock)
    assert made.rows() == []
    made.note("iss a", "", "")
    assert len(made.rows()) == 1
    store.path.write_text('{"v": 99}')
    made.note("iss b", "", "")


def test_add_command_is_shell_quoted():
    row = {"subject": "https://idp.example.com o'brien; rm -rf x", "label": "a b"}
    parts = shlex.split(seen.add_command("login-oidc", row))
    assert parts[:5] == ["actl", "web", "login", "add", "identity"]
    assert parts[5:] == ["login-oidc", row["subject"], "--label", row["label"]]
    assert "--label" not in seen.add_command("login-oidc", {"subject": "s", "label": ""})
