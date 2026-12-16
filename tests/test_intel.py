"""Threat-intelligence enrichment: local feeds, external services, and what never leaves."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx

from soc_assistant.correlation import Incident
from soc_assistant.ingest import Entity, EntityKind
from soc_assistant.intel import (
    AbuseIPDB,
    IntelError,
    IntelHit,
    LocalFeed,
    MalwareBazaar,
    Verdict,
    VirusTotal,
    defang,
    is_reserved,
)
from soc_assistant.intel.enrich import enrich

ROOT = Path(__file__).resolve().parent.parent
LAB_FEED = ROOT / "lab" / "intel" / "lab-feed.csv"
T0 = datetime(2026, 12, 7, 3, 0, tzinfo=UTC)


def ip(value: str) -> Entity:
    return Entity(kind=EntityKind.IP, value=value)


def domain(value: str) -> Entity:
    return Entity(kind=EntityKind.DOMAIN, value=value)


def incident(*entities: Entity, score: int = 9) -> Incident:
    return Incident(
        id="INC-test",
        severity="medium",
        score=score,
        start=T0,
        end=T0,
        hosts=("srv-ssh-01",),
        techniques=(),
        tactics=(),
        entities=entities,
        signals=(),
        links=(),
        attack_version="test",
        attack_notes=(),
    )


class Recorder:
    """A fake external provider that records what it was asked."""

    name = "recorder"
    external = True

    def __init__(self, verdict: Verdict = Verdict.MALICIOUS, fail: bool = False) -> None:
        self.asked: list[Entity] = []
        self.verdict = verdict
        self.fail = fail

    def supports(self, entity: Entity) -> bool:
        return True

    def lookup(self, entity: Entity) -> IntelHit | None:
        self.asked.append(entity)
        if self.fail:
            raise IntelError("quota exceeded")
        return IntelHit(indicator=entity, source=self.name, verdict=self.verdict)


@pytest.mark.parametrize(
    ("entity", "reserved"),
    [
        (ip("203.0.113.45"), True),  # documentation (RFC 5737)
        (ip("10.1.2.3"), True),
        (ip("127.0.0.1"), True),
        (ip("2001:db8::1"), True),
        (ip("not-an-ip"), True),
        (ip("8.8.8.8"), False),
        (domain("pool.xmr-mining.example"), True),  # RFC 2606
        (domain("intranet"), True),
        (domain("evil.com"), False),
        (Entity(kind=EntityKind.HASH, value="ab" * 32), False),
    ],
)
def test_reserved_values(entity: Entity, reserved: bool) -> None:
    assert is_reserved(entity) is reserved


def test_defang() -> None:
    assert defang("evil.example") == "evil[.]example"
    assert defang("https://evil.example/x") == "hxxps://evil[.]example/x"
    assert defang("2001:db8::1") == "2001[:]db8[:][:]1"


def test_lab_feed_loads() -> None:
    feed = LocalFeed(LAB_FEED)
    assert len(feed) == 4
    hit = feed.lookup(domain("pool.xmr-mining.example"))
    assert hit is not None
    assert hit.verdict is Verdict.MALICIOUS
    assert feed.lookup(ip("192.0.2.66")) is None


def test_reserved_and_internal_indicators_never_leave() -> None:
    external = Recorder()
    feed = LocalFeed(LAB_FEED)
    inc = incident(
        ip("203.0.113.45"),
        ip("8.8.8.8"),
        domain("evil.com"),
        Entity(kind=EntityKind.USER, value="deploy"),
        Entity(kind=EntityKind.HOST, value="srv-ssh-01"),
    )
    [result], report = enrich([inc], [feed, external])
    assert external.asked == [domain("evil.com"), ip("8.8.8.8")]
    assert report.withheld_reserved == ("ip:203.0.113.45",)
    # the local feed still knows the reserved one
    assert any(h.source.startswith("feed:") for h in result.intel)


def test_malicious_verdict_raises_the_score_once() -> None:
    [result], _ = enrich([incident(ip("8.8.8.8"), domain("evil.com"), score=12)], [Recorder()])
    assert result.score == 13
    assert result.severity == "critical"


def test_budget_and_errors_are_reported_not_fatal() -> None:
    failing = Recorder(fail=True)
    [result], report = enrich(
        [incident(ip("8.8.8.8"), ip("1.1.1.1"), domain("evil.com"))], [failing], max_external=2
    )
    assert len(failing.asked) == 2
    assert len(report.skipped_over_budget) == 1
    assert len(report.errors) == 2
    assert result.intel == ()


def test_each_indicator_is_looked_up_once() -> None:
    external = Recorder()
    enrich([incident(ip("8.8.8.8")), incident(ip("8.8.8.8"))], [external])
    assert external.asked == [ip("8.8.8.8")]


@respx.mock
def test_virustotal() -> None:
    respx.get("https://www.virustotal.com/api/v3/domains/evil.com").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 62}
                    }
                }
            },
        )
    )
    respx.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8").mock(
        return_value=httpx.Response(404)
    )
    respx.get("https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1").mock(
        return_value=httpx.Response(429)
    )
    vt = VirusTotal("key")
    hit = vt.lookup(domain("evil.com"))
    assert hit is not None
    assert hit.verdict is Verdict.MALICIOUS
    assert hit.score == 10.0
    unknown = vt.lookup(ip("8.8.8.8"))
    assert unknown is not None
    assert unknown.verdict is Verdict.UNKNOWN
    with pytest.raises(IntelError, match="VirusTotal"):
        vt.lookup(ip("1.1.1.1"))
    assert respx.calls[0].request.headers["x-apikey"] == "key"


@respx.mock
@pytest.mark.parametrize(
    ("score", "reports", "verdict"),
    [
        (100, 50, Verdict.MALICIOUS),
        (40, 3, Verdict.SUSPICIOUS),
        (0, 1, Verdict.HARMLESS),
        (0, 0, Verdict.UNKNOWN),
    ],
)
def test_abuseipdb(score: int, reports: int, verdict: Verdict) -> None:
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(
        return_value=httpx.Response(
            200, json={"data": {"abuseConfidenceScore": score, "totalReports": reports}}
        )
    )
    provider = AbuseIPDB("key")
    assert not provider.supports(domain("evil.com"))
    hit = provider.lookup(ip("8.8.8.8"))
    assert hit is not None
    assert hit.verdict is verdict
    assert respx.calls[0].request.url.params["ipAddress"] == "8.8.8.8"


H = "a" * 64


@respx.mock
def test_malwarebazaar() -> None:
    route = respx.post("https://mb-api.abuse.ch/api/v1/")
    route.side_effect = [
        httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [{"signature": "XMRig", "file_type": "elf", "tags": ["miner"]}],
            },
        ),
        httpx.Response(200, json={"query_status": "hash_not_found"}),
        httpx.Response(200, json={"query_status": "unknown_auth_key"}),
    ]
    provider = MalwareBazaar("key")
    hash_entity = Entity(kind=EntityKind.HASH, value=H)
    assert provider.supports(hash_entity)
    assert not provider.supports(ip("8.8.8.8"))
    known = provider.lookup(hash_entity)
    assert known is not None
    assert known.verdict is Verdict.MALICIOUS
    assert known.detail == "known sample: XMRig (elf), tags miner"
    unknown = provider.lookup(hash_entity)
    assert unknown is not None
    assert unknown.verdict is Verdict.UNKNOWN  # absent from a malware base proves nothing
    with pytest.raises(IntelError, match="unknown_auth_key"):
        provider.lookup(hash_entity)
    sent = route.calls[0].request
    assert sent.headers["auth-key"] == "key"
    assert sent.read() == f"query=get_info&hash={H}".encode()
