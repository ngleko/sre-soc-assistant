"""Events -> signals -> incidents (-> threat intelligence): the deterministic part, in one place."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from soc_assistant import context
from soc_assistant.config import Settings
from soc_assistant.correlation import Incident, correlate
from soc_assistant.detection import build_signals
from soc_assistant.detection.signals import Signal
from soc_assistant.ingest import Event
from soc_assistant.intel.enrich import EnrichmentReport, enrich, providers_from_settings
from soc_assistant.intel.providers import IntelProvider


class Detection(BaseModel):
    model_config = ConfigDict(frozen=True)

    events: list[Event]
    signals: list[Signal]
    incidents: list[Incident]
    intel: EnrichmentReport | None = None

    @property
    def events_by_id(self) -> dict[str, Event]:
        return {e.id: e for e in self.events}


def detect(
    events: list[Event],
    settings: Settings,
    feeds: Sequence[Path] = (),
    intel: bool = True,
    providers: Sequence[IntelProvider] | None = None,
    today: date | None = None,
) -> Detection:
    """``providers`` replaces the ones the settings name (socassist watch passes its cache).

    ``today`` judges the context entries' review dates (default: the real today; the evaluation
    passes the day its scenarios were recorded, so a replay answers the same every day).
    """
    signals = build_signals(
        events,
        settings.min_alert_level,
        honeytoken_users=settings.honeytoken_users,
        honeytoken_files=settings.honeytoken_files,
    )
    incidents = correlate(
        signals,
        entity_window=timedelta(hours=settings.entity_window_h),
        host_gap=timedelta(minutes=settings.host_gap_min),
    )
    if settings.context_file is not None:
        loaded = context.load(settings.context_file, settings.kb_integrity, settings.context_sha256)
        day = today or datetime.now(UTC).date()
        incidents = context.apply(incidents, events, loaded.context, day)
    report = None
    if intel:
        if feeds:
            settings = settings.model_copy(update={"intel_feeds": [*settings.intel_feeds, *feeds]})
        if providers is None:
            providers = providers_from_settings(settings)
        if providers:
            incidents, report = enrich(
                incidents, providers, max_external=settings.intel_max_lookups
            )
    return Detection(events=events, signals=signals, incidents=incidents, intel=report)
