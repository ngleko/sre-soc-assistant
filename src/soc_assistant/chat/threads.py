"""Which Mattermost thread holds which incident (``.data/chat-threads.json``)."""

from __future__ import annotations

import json
from pathlib import Path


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
        threads = self._all() | {incident_id: root_id}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(threads, indent=2, sort_keys=True) + "\n")
