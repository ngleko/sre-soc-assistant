"""Ingestion: SIEM documents → normalised, de-duplicated events."""

from soc_assistant.ingest.models import Entity, EntityKind, Event, EventSource, Rule
from soc_assistant.ingest.wazuh import IngestError, Normaliser, WazuhIndexer, load_fixtures, merge

__all__ = [
    "Entity",
    "EntityKind",
    "Event",
    "EventSource",
    "IngestError",
    "Normaliser",
    "Rule",
    "WazuhIndexer",
    "load_fixtures",
    "merge",
]
