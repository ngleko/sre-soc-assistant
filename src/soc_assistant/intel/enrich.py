"""Attach threat-intelligence verdicts to incidents."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict

from soc_assistant.config import Settings
from soc_assistant.correlation.engine import Incident, severity_for
from soc_assistant.ingest.models import Entity
from soc_assistant.intel.models import INTEL_KINDS, IntelHit, Verdict, is_reserved
from soc_assistant.intel.providers import (
    AbuseIPDB,
    IntelError,
    IntelProvider,
    LocalFeed,
    MalwareBazaar,
    VirusTotal,
)

log = logging.getLogger(__name__)


class EnrichmentReport(BaseModel):
    """What enrichment did, for transparency: which sources ran, what was withheld and why."""

    model_config = ConfigDict(frozen=True)

    sources: tuple[str, ...]
    external_lookups: int
    withheld_reserved: tuple[str, ...]
    skipped_over_budget: tuple[str, ...]
    errors: tuple[str, ...]


def providers_from_settings(settings: Settings) -> list[IntelProvider]:
    providers: list[IntelProvider] = [LocalFeed(path) for path in settings.intel_feeds]
    if settings.virustotal_api_key:
        providers.append(VirusTotal(settings.virustotal_api_key.get_secret_value()))
    if settings.abuseipdb_api_key:
        providers.append(AbuseIPDB(settings.abuseipdb_api_key.get_secret_value()))
    if settings.malwarebazaar_api_key:
        providers.append(MalwareBazaar(settings.malwarebazaar_api_key.get_secret_value()))
    return providers


def enrich(
    incidents: Sequence[Incident], providers: Sequence[IntelProvider], max_external: int = 20
) -> tuple[list[Incident], EnrichmentReport]:
    """Look every external IP / domain / hash up once; return updated incidents and a report.

    * Reserved and internal values are looked up in local feeds only, never sent outside.
    * At most ``max_external`` external calls per run (free API quotas are small).
    * A failing source is reported, never fatal: intelligence is context, not a dependency.
    * A *malicious* verdict raises the incident score by one (capped at 15).
    """
    cache: dict[Entity, list[IntelHit]] = {}
    withheld: set[str] = set()
    over_budget: set[str] = set()
    errors: list[str] = []
    external_calls = 0

    for entity in sorted(
        {e for i in incidents for e in i.entities if e.kind in INTEL_KINDS}, key=str
    ):
        hits: list[IntelHit] = []
        for provider in providers:
            if not provider.supports(entity):
                continue
            if provider.external:
                if is_reserved(entity):
                    withheld.add(str(entity))
                    continue
                if external_calls >= max_external:
                    over_budget.add(str(entity))
                    continue
                external_calls += 1
            try:
                hit = provider.lookup(entity)
            except IntelError as exc:
                log.warning("%s", exc)
                errors.append(str(exc))
                continue
            if hit is not None:
                hits.append(hit)
        cache[entity] = hits

    enriched = []
    for incident in incidents:
        intel = tuple(h for e in incident.entities for h in cache.get(e, []))
        score = incident.score
        if any(h.verdict is Verdict.MALICIOUS for h in intel):
            score = min(15, score + 1)
        enriched.append(
            incident.model_copy(
                update={"intel": intel, "score": score, "severity": severity_for(score)}
            )
        )
    report = EnrichmentReport(
        sources=tuple(p.name for p in providers),
        external_lookups=external_calls,
        withheld_reserved=tuple(sorted(withheld)),
        skipped_over_budget=tuple(sorted(over_budget)),
        errors=tuple(errors),
    )
    return enriched, report
