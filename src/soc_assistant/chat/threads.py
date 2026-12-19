"""Which Mattermost thread holds which incident (``.data/chat-threads.json``).

``socassist watch`` and ``chat serve`` share the file: writes are locked and atomic.
"""

from __future__ import annotations

import fcntl
import json
import os
from collections.abc import Collection
from pathlib import Path

# Threads keyed by this prefix and a host summarise background noise: they hold no incident.
NOISE_PREFIX = "noise:"


class Threads:
    def __init__(self, path: Path) -> None:
        self.path = path

    def _all(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        return dict(json.loads(self.path.read_text()))

    def incidents(self) -> list[str]:
        return sorted(self._all())

    def get(self, incident_id: str) -> str | None:
        return self._all().get(incident_id)

    def incident_of(self, root_id: str) -> str | None:
        return next((i for i, r in self._all().items() if r == root_id), None)

    def set(self, incident_id: str, root_id: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            threads = self._all() | {incident_id: root_id}
            self._write(threads)

    def remove(self, incident_ids: Collection[str]) -> None:
        """Forgets these incidents' threads (retention)."""
        with self.path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._write({k: v for k, v in self._all().items() if k not in incident_ids})

    def _write(self, threads: dict[str, str]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(threads, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, self.path)
