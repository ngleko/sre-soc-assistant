"""Wazuh ingestion: indexer API or recorded fixtures → normalised :class:`Event` objects.

Wazuh writes every event to ``wazuh-archives-*`` (``logall_json``) and the ones a rule matched,
again, to ``wazuh-alerts-*``. We read both, normalise them, and de-duplicate on a stable id, so
an alert and its archived copy become one event that carries the rule.

Archiving is off in a default Wazuh install, and on a busy one the archives hold millions of
events a day. So alerts are read first, archived events after them until
``SOCA_INGEST_MAX_EVENTS``, only the fields the normaliser uses are fetched, and
:attr:`WazuhIndexer.report` says what was read, cut or missing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import ssl
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from soc_assistant.config import Settings
from soc_assistant.ingest.models import Entity, EntityKind, Event, EventSource, Rule
from soc_assistant.trust import pinned_context

# Squid native access log: time elapsed client action/status bytes method url ident hier/peer type
_SQUID = re.compile(
    r"^(?P<epoch>\d+(?:\.\d+)?)\s+(?P<elapsed>\d+)\s+(?P<client>\S+)\s+"
    r"(?P<action>[A-Z_]+)/(?P<status>\d{3})\s+(?P<bytes>\d+)\s+(?P<method>\S+)\s+(?P<url>\S+)"
    r"\s+\S+\s+(?P<hier>[A-Z_]+)/(?P<peer>\S+)"
)
_SUDO_COMMAND = re.compile(r"COMMAND=(?P<command>.+)$")
_CRON_COMMAND = re.compile(r"CMD \((?P<command>.+)\)\s*$")
_IGNORED_USERS = frozenset({"root", "unknown", "-"})
# The only fields the normaliser reads: less traffic, less memory, less personal data carried.
_FIELDS = [
    "timestamp", "location", "full_log", "predecoder", "decoder.name",
    "agent.name", "agent.id",
    "data.srcip", "data.url", "data.id", "data.srcuser", "data.dstuser", "data.command",
    "syscheck.event", "syscheck.path", "syscheck.sha256_after",
    "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre",
]  # fmt: skip


@dataclass(frozen=True)
class IngestReport:
    """What one read of the indexer got: shown to the analyst, never silent."""

    alerts: int = 0
    archived: int = 0
    cap: int = 0
    truncated: bool = False
    as_admin: bool = False

    def warnings(self) -> list[str]:
        out = []
        if self.as_admin:
            out.append(
                "reading with the indexer's admin account: create a read-only one "
                "(lab/scripts/create-indexer-reader.sh, or make wazuh-reader) and set "
                "SOCA_WAZUH_INDEXER_USER"
            )
        if self.truncated:
            out.append(
                f"stopped at {self.cap:,} documents (SOCA_INGEST_MAX_EVENTS): alerts are all "
                "read first, the oldest archived events only; narrow --since/--until"
            )
        if self.alerts and not self.archived:
            out.append(
                "no archived events: behavioural rules see alerts only (turn on logall_json "
                "in Wazuh to give them the full logs)"
            )
        return out


class IngestError(RuntimeError):
    """Raised when events cannot be fetched or parsed."""


class Normaliser:
    """Turn raw Wazuh documents into :class:`Event` objects."""

    def __init__(
        self,
        internal_networks: Sequence[str],
        max_line_chars: int = 4_096,
        trusted_networks: Sequence[str] = (),
    ) -> None:
        self._max_line = max_line_chars
        self._internal = [ipaddress.ip_network(n) for n in internal_networks]
        self._trusted = [ipaddress.ip_network(n, strict=False) for n in trusted_networks]

    @staticmethod
    def _within(value: str | None, networks: Sequence[Any]) -> bool | None:
        """None when ``value`` is not an address."""
        if not value:
            return None
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        return any(ip in net for net in networks)

    def is_trusted(self, value: str | None) -> bool:
        return bool(self._within(value, self._trusted))

    def is_external(self, value: str | None) -> bool:
        inside = self._within(value, [*self._internal, *self._trusted])
        return inside is False

    def normalise(self, doc: dict[str, Any]) -> Event:
        agent = doc.get("agent") or {}
        host = agent.get("name") or "unknown"
        data: dict[str, Any] = doc.get("data") or {}
        syscheck: dict[str, Any] = doc.get("syscheck") or {}
        location = doc.get("location") or ""
        decoder = (doc.get("decoder") or {}).get("name", "")
        message = doc.get("full_log") or ""
        if len(message) > self._max_line:  # attacker-controlled: never let one line fill a prompt
            message = message[: self._max_line] + f" …[{len(message) - self._max_line} chars cut]"
        time = _parse_time(doc["timestamp"])
        fields: dict[str, Any] = {}

        if syscheck:
            source = EventSource.FIM
            message = message or f"{syscheck.get('event', 'changed')}: {syscheck.get('path')}"
            fields["path"] = syscheck.get("path")
            fields["sha256"] = syscheck.get("sha256_after")
        elif decoder.startswith("squid") or "squid" in location:
            source = EventSource.PROXY
            fields.update(_parse_squid(message))
            if "epoch" in fields:  # the real event time, not the ingestion time
                time = datetime.fromtimestamp(fields.pop("epoch"), UTC)
        elif decoder == "web-accesslog" or "nginx" in location or "apache" in location:
            source = EventSource.WEB
            fields["url"] = data.get("url")
            fields["status"] = data.get("id")
        elif location.endswith(("auth.log", "secure")) or doc.get("predecoder"):
            source = EventSource.AUTH
        else:
            source = EventSource.OTHER

        if source in (EventSource.AUTH, EventSource.WEB):
            fields.setdefault("src_ip", data.get("srcip"))
        if source is EventSource.AUTH:
            fields["user"] = _account(doc, data)
            fields["command"] = data.get("command") or _match(_CRON_COMMAND, message)
            if fields["command"] is None:
                fields["command"] = _match(_SUDO_COMMAND, message)

        event_id = _stable_id(host, location, doc["timestamp"], message, syscheck)
        if self.is_trusted(fields.get("src_ip")):
            fields["trusted_src"] = True
        clean = {k: v for k, v in fields.items() if v not in (None, "")}
        return Event(
            id=event_id,
            time=time,
            host=host,
            source=source,
            message=message,
            rule=_rule(doc.get("rule")),
            entities=self._entities(host, clean),
            **clean,
        )

    def _entities(self, host: str, fields: dict[str, Any]) -> frozenset[Entity]:
        found = {Entity(kind=EntityKind.HOST, value=host)}
        for key in ("src_ip", "dst_ip"):
            if self.is_external(fields.get(key)):
                found.add(Entity(kind=EntityKind.IP, value=fields[key]))
        if fields.get("user"):
            found.add(Entity(kind=EntityKind.USER, value=fields["user"]))
        if fields.get("domain"):
            found.add(Entity(kind=EntityKind.DOMAIN, value=fields["domain"]))
        if fields.get("path"):
            found.add(Entity(kind=EntityKind.FILE, value=f"{host}:{fields['path']}"))
        if fields.get("sha256"):
            found.add(Entity(kind=EntityKind.HASH, value=fields["sha256"]))
        return frozenset(found)


def merge(events: Iterable[Event]) -> list[Event]:
    """De-duplicate on id (keeping the copy that carries a rule) and sort by time."""
    by_id: dict[str, Event] = {}
    for event in events:
        known = by_id.get(event.id)
        if known is None or (known.rule is None and event.rule is not None):
            by_id[event.id] = event
    return sorted(by_id.values(), key=lambda e: (e.time, e.id))


def read_jsonl(paths: Iterable[Path]) -> Iterator[dict[str, Any]]:
    for path in paths:
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise IngestError(f"{path}:{number}: invalid JSON ({exc.msg})") from exc


def load_fixtures(directory: Path, settings: Settings) -> list[Event]:
    """Load recorded ``*.alerts.jsonl`` / ``*.events.jsonl`` files (see lab/README.md)."""
    paths = sorted(directory.glob("*.jsonl"))
    if not paths:
        raise IngestError(f"no *.jsonl recordings in {directory}")
    normaliser = Normaliser(
        settings.internal_networks, settings.ingest_max_line_chars, settings.trusted_sources
    )
    return merge(normaliser.normalise(doc) for doc in read_jsonl(paths) if _relevant(doc))


class WazuhIndexer:
    """Minimal read-only client for the Wazuh indexer (OpenSearch) search API."""

    PAGE = 1000

    def __init__(self, settings: Settings, http: httpx.Client | None = None) -> None:
        self._settings = settings
        if http is None:
            password = settings.wazuh_indexer_password
            if password is None:
                raise IngestError("SOCA_WAZUH_INDEXER_PASSWORD is not set")
            verify: bool | ssl.SSLContext = (
                pinned_context(settings.wazuh_ca_cert)
                if settings.wazuh_ca_cert
                else settings.wazuh_verify_tls
            )
            http = httpx.Client(
                base_url=str(settings.wazuh_indexer_url),
                auth=(settings.wazuh_indexer_user, password.get_secret_value()),
                verify=verify,
                timeout=30.0,
            )
        self._http = http
        self.report = IngestReport()
        name = settings.wazuh_tls_server_name
        # Verify the certificate against the name it was issued to, not the tunnel's localhost.
        self._extensions = {"sni_hostname": name} if name else {}

    def __enter__(self) -> WazuhIndexer:
        return self

    def __exit__(self, *_: object) -> None:
        self._http.close()

    def search(
        self, index: str, since: str, until: str = "now", limit: int | None = None
    ) -> list[dict[str, Any]]:
        """Documents of ``index`` in the time window, oldest first, at most ``limit``."""
        query: dict[str, Any] = {
            "size": self.PAGE,
            "_source": {"includes": _FIELDS},
            "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
            "query": {
                "bool": {
                    "filter": [{"range": {"timestamp": {"gte": since, "lte": until}}}],
                    "must_not": [
                        {"term": {"agent.id": "000"}},  # the manager's own logs
                        {"terms": {"rule.groups": ["sca"]}},  # compliance scans, not events
                    ],
                }
            },
        }
        docs: list[dict[str, Any]] = []
        while True:
            try:
                response = self._http.post(
                    f"/{index}/_search", json=query, extensions=self._extensions
                )
                response.raise_for_status()
            except httpx.HTTPError as exc:
                raise IngestError(f"Wazuh indexer query failed: {exc}") from exc
            hits = response.json()["hits"]["hits"]
            docs.extend(hit["_source"] for hit in hits)
            if limit is not None and len(docs) >= limit:
                return docs[:limit]
            if len(hits) < self.PAGE:
                return docs
            query["search_after"] = hits[-1]["sort"]

    def rule_alerts(self, rule_ids: Sequence[str], since: str) -> list[dict[str, Any]]:
        """Alerts of the given rules since ``since``, newest first (at most one page)."""
        query = {
            "size": 100,
            "sort": [{"timestamp": "desc"}],
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"timestamp": {"gte": since}}},
                        {"terms": {"rule.id": list(rule_ids)}},
                    ]
                }
            },
        }
        try:
            response = self._http.post(
                "/wazuh-alerts-*/_search", json=query, extensions=self._extensions
            )
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise IngestError(f"Wazuh indexer query failed: {exc}") from exc
        return [hit["_source"] for hit in response.json()["hits"]["hits"]]

    def fetch(self, since: str, until: str = "now") -> list[Event]:
        """Alerts, then archived events, within ``SOCA_INGEST_MAX_EVENTS``; see :attr:`report`."""
        cap = self._settings.ingest_max_events
        normaliser = Normaliser(
            self._settings.internal_networks,
            self._settings.ingest_max_line_chars,
            self._settings.trusted_sources,
        )
        alerts = self.search("wazuh-alerts-*", since, until, limit=cap + 1)
        truncated = len(alerts) > cap
        alerts = alerts[:cap]
        room = cap - len(alerts)
        archived = self.search("wazuh-archives-*", since, until, limit=room + 1) if room else []
        truncated = truncated or len(archived) > room
        archived = archived[:room]
        as_admin = self._settings.wazuh_indexer_user == "admin"
        self.report = IngestReport(len(alerts), len(archived), cap, truncated, as_admin)
        return merge(normaliser.normalise(doc) for doc in archived + alerts if _relevant(doc))


# --- helpers ---------------------------------------------------------------------------------


def _relevant(doc: dict[str, Any]) -> bool:
    rule = doc.get("rule") or {}
    if "sca" in rule.get("groups", []) or (doc.get("agent") or {}).get("id") == "000":
        return False
    return "timestamp" in doc


def _parse_time(raw: str) -> datetime:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    raise IngestError(f"unrecognised timestamp {raw!r}")


def _parse_squid(line: str) -> dict[str, Any]:
    match = _SQUID.match(line)
    if not match:
        return {}
    url = match["url"]
    host = url.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0].lower()
    peer = match["peer"]
    return {
        "epoch": float(match["epoch"]),
        "src_ip": match["client"],
        "dst_ip": None if peer == "-" else peer,
        "status": f"{match['action']}/{match['status']}",
        "bytes": int(match["bytes"]),
        "url": url,
        "domain": host or None,
    }


def _account(doc: dict[str, Any], data: dict[str, Any]) -> str | None:
    """The account acted upon. Usernames tried in failed logins are attacker input: ignored."""
    groups = (doc.get("rule") or {}).get("groups", [])
    if "sudo" in groups:
        candidate = data.get("srcuser")
    elif "authentication_failed" in groups or "invalid_login" in groups:
        candidate = data.get("dstuser")  # set only when the account exists
    else:
        candidate = data.get("dstuser") or _cron_user(doc.get("full_log", ""))
    if candidate in _IGNORED_USERS:
        return None
    return str(candidate) if candidate else None


def _cron_user(line: str) -> str | None:
    match = re.search(r"(?:CRON|crontab)\[\d+\]: \((?P<user>[\w.-]+)\)", line)
    return match["user"] if match else None


def _match(pattern: re.Pattern[str], text: str) -> str | None:
    found = pattern.search(text)
    return found["command"].strip() if found else None


def _rule(raw: dict[str, Any] | None) -> Rule | None:
    if not raw or "id" not in raw:
        return None
    mitre = raw.get("mitre") or {}
    return Rule(
        id=str(raw["id"]),
        level=int(raw.get("level", 0)),
        description=str(raw.get("description", "")),
        groups=tuple(raw.get("groups", [])),
        techniques=tuple(mitre.get("id", [])),
        tactics=tuple(mitre.get("tactic", [])),
    )


def _stable_id(host: str, location: str, timestamp: str, message: str, fim: dict[str, Any]) -> str:
    """Same raw event → same id, wherever it was read from (alerts or archives index)."""
    if fim:  # FIM alerts and their archived copies differ in full_log; path+event+hash do not
        message = f"{fim.get('event')}|{fim.get('path')}|{fim.get('sha256_after')}"
    digest = hashlib.sha256("\x1f".join((host, location, timestamp, message)).encode())
    return f"evt-{digest.hexdigest()[:16]}"
