"""Who signed in at the provider lately, so that the owner can list their own identity."""

from __future__ import annotations

import logging
import shlex
from collections.abc import Mapping
from typing import TYPE_CHECKING

from agentctl_core.auth import clean_name
from agentctl_core.kernel.clock import Clock, SystemClock, iso, parse

if TYPE_CHECKING:
    from agentctl_core.kernel.store import JsonStore

MAX_ROWS = 10
QUIET_S = 60.0
_KEYS = ("subject", "label", "at", "client")

_log = logging.getLogger("actl.login-oidc")


def _rows(doc: Mapping) -> list[dict[str, str]]:
    items = doc.get("items")
    return [
        {key: row[key] for key in _KEYS}
        for row in (items if isinstance(items, list) else [])
        if isinstance(row, dict) and all(isinstance(row.get(key), str) for key in _KEYS)
    ]


class Seen:
    def __init__(self, store: JsonStore, *, clock: Clock | None = None) -> None:
        self._store = store
        self._clock = clock or SystemClock()

    def note(self, subject: str, label: str, client: str) -> None:
        """Never raises: a sign-in must not depend on this list."""
        try:
            now = self._clock.now()
            row = {
                "subject": subject,
                "label": clean_name(label),
                "at": iso(now),
                "client": clean_name(client, 64),
            }

            def change(doc: dict) -> dict | None:
                rows = _rows(doc)
                for old in rows:
                    if old["subject"] == subject and 0 <= now - parse(old["at"]) < QUIET_S:
                        return None
                others = [old for old in rows if old["subject"] != subject]
                return {"items": [row, *others][:MAX_ROWS]}

            self._store.update(change)
        except Exception as error:
            _log.warning("cannot note a sign-in: %s", type(error).__name__)

    def rows(self) -> list[dict[str, str]]:
        """Newest first."""
        return _rows(self._store.read())


def add_command(provider: str, row: Mapping[str, str]) -> str:
    command = f"actl web login add identity {provider} {shlex.quote(row['subject'])}"
    if row.get("label"):
        command += f" --label {shlex.quote(row['label'])}"
    return command
