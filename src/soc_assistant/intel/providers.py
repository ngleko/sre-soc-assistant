"""Threat-intelligence sources: local feeds (offline) and, when keys exist, VirusTotal,
AbuseIPDB and MalwareBazaar.

External services only ever receive *external, non-reserved* IPs, domains and file hashes (see
``enrich``): never hostnames, accounts, log lines or internal addresses.
"""

from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import ClassVar, Protocol

import httpx

from soc_assistant.ingest.models import Entity, EntityKind
from soc_assistant.intel.models import IntelHit, Verdict

log = logging.getLogger(__name__)


class IntelError(RuntimeError):
    """A source could not answer (network, quota, auth). Enrichment carries on without it."""


class IntelProvider(Protocol):
    name: str
    external: bool  # True: the indicator leaves the host

    def supports(self, entity: Entity) -> bool: ...

    def lookup(self, entity: Entity) -> IntelHit | None: ...


class LocalFeed:
    """A CSV feed: ``indicator,kind,verdict,source,description`` (``#`` lines are comments)."""

    external = False

    def __init__(self, path: Path) -> None:
        self.name = f"feed:{path.stem}"
        self._entries: dict[Entity, IntelHit] = {}
        lines = [line for line in path.read_text().splitlines() if not line.startswith("#")]
        for row in csv.DictReader(lines):
            entity = Entity(kind=EntityKind(row["kind"].strip()), value=row["indicator"].strip())
            self._entries[entity] = IntelHit(
                indicator=entity,
                source=f"{self.name} ({row['source'].strip()})",
                verdict=Verdict(row["verdict"].strip()),
                detail=row["description"].strip(),
            )

    def __len__(self) -> int:
        return len(self._entries)

    def supports(self, entity: Entity) -> bool:
        return True

    def lookup(self, entity: Entity) -> IntelHit | None:
        return self._entries.get(entity)


class VirusTotal:
    """VirusTotal API v3 (free tier: 4 requests/minute, 500/day)."""

    name = "virustotal"
    external = True
    _PATHS: ClassVar[dict[EntityKind, str]] = {
        EntityKind.IP: "ip_addresses",
        EntityKind.DOMAIN: "domains",
        EntityKind.HASH: "files",
    }

    def __init__(self, api_key: str, http: httpx.Client | None = None) -> None:
        self._http = http or httpx.Client(
            base_url="https://www.virustotal.com/api/v3/",
            headers={"x-apikey": api_key},
            timeout=15.0,
        )

    def supports(self, entity: Entity) -> bool:
        return entity.kind in self._PATHS

    def lookup(self, entity: Entity) -> IntelHit | None:
        try:
            response = self._http.get(f"{self._PATHS[entity.kind]}/{entity.value}")
            if response.status_code == 404:
                return IntelHit(indicator=entity, source=self.name, verdict=Verdict.UNKNOWN)
            response.raise_for_status()
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise IntelError(f"VirusTotal lookup failed for {entity}: {exc}") from exc
        malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        engines = sum(int(v) for v in stats.values()) or 1
        verdict = (
            Verdict.MALICIOUS
            if malicious >= 3
            else Verdict.SUSPICIOUS
            if malicious + suspicious > 0
            else Verdict.HARMLESS
        )
        return IntelHit(
            indicator=entity,
            source=self.name,
            verdict=verdict,
            score=round(100 * malicious / engines, 1),
            detail=f"{malicious} malicious / {suspicious} suspicious of {engines} engines",
        )


class AbuseIPDB:
    """AbuseIPDB API v2 ``check`` (free tier: 1000 requests/day). IP addresses only."""

    name = "abuseipdb"
    external = True

    def __init__(self, api_key: str, http: httpx.Client | None = None) -> None:
        self._http = http or httpx.Client(
            base_url="https://api.abuseipdb.com/api/v2/",
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=15.0,
        )

    def supports(self, entity: Entity) -> bool:
        return entity.kind is EntityKind.IP

    def lookup(self, entity: Entity) -> IntelHit | None:
        try:
            response = self._http.get(
                "check", params={"ipAddress": entity.value, "maxAgeInDays": 90}
            )
            response.raise_for_status()
            data = response.json()["data"]
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise IntelError(f"AbuseIPDB lookup failed for {entity}: {exc}") from exc
        score = float(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        verdict = (
            Verdict.MALICIOUS
            if score >= 75
            else Verdict.SUSPICIOUS
            if score >= 25
            else Verdict.HARMLESS
        )
        if reports == 0:
            verdict = Verdict.UNKNOWN
        return IntelHit(
            indicator=entity,
            source=self.name,
            verdict=verdict,
            score=score,
            detail=f"confidence {score:.0f}/100 from {reports} report(s)",
        )


class MalwareBazaar:
    """abuse.ch MalwareBazaar ``get_info`` (free key). File hashes only.

    The base holds malware samples only: a known hash is malicious, an unknown one says nothing
    (most files are not in it), so it is ``unknown`` rather than harmless.
    """

    name = "malwarebazaar"
    external = True

    def __init__(self, api_key: str, http: httpx.Client | None = None) -> None:
        self._http = http or httpx.Client(
            base_url="https://mb-api.abuse.ch/api/v1/",
            headers={"Auth-Key": api_key},
            timeout=15.0,
        )

    def supports(self, entity: Entity) -> bool:
        return entity.kind is EntityKind.HASH

    def lookup(self, entity: Entity) -> IntelHit | None:
        try:
            response = self._http.post("", data={"query": "get_info", "hash": entity.value})
            response.raise_for_status()
            body = response.json()
            status = body.get("query_status")
            if status in ("hash_not_found", "no_results"):
                return IntelHit(indicator=entity, source=self.name, verdict=Verdict.UNKNOWN)
            if status != "ok":
                raise IntelError(f"MalwareBazaar answered {status!r} for {entity}")
            sample = body["data"][0]
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise IntelError(f"MalwareBazaar lookup failed for {entity}: {exc}") from exc
        family = sample.get("signature") or "unnamed family"
        tags = ", ".join(sample.get("tags") or [])
        return IntelHit(
            indicator=entity,
            source=self.name,
            verdict=Verdict.MALICIOUS,
            detail=f"known sample: {family} ({sample.get('file_type') or '?'})"
            + (f", tags {tags}" if tags else ""),
        )
