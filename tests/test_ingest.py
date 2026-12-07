"""Normalisation of Wazuh documents and the indexer client."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr

from soc_assistant.config import Settings
from soc_assistant.ingest import (
    EntityKind,
    EventSource,
    IngestError,
    Normaliser,
    WazuhIndexer,
    load_fixtures,
    merge,
)

FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"
NORMALISER = Normaliser(Settings().internal_networks)


def doc(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "timestamp": "2026-12-07T03:18:02.454+0000",
        "agent": {"id": "003", "name": "srv-ssh-01", "ip": "172.30.0.11"},
        "location": "/var/log/lab/auth.log",
        "predecoder": {"program_name": "sshd"},
        "full_log": "sshd[1]: Failed password for deploy from 203.0.113.45 port 1 ssh2",
        "data": {"srcip": "203.0.113.45", "dstuser": "deploy"},
        "rule": {
            "id": "5760",
            "level": 5,
            "description": "sshd: authentication failed.",
            "groups": ["sshd", "authentication_failed"],
            "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"]},
        },
    }
    base.update(overrides)
    return base


def kinds(event: Any) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for entity in event.entities:
        found.setdefault(entity.kind.value, set()).add(entity.value)
    return found


def test_auth_alert_is_normalised() -> None:
    event = NORMALISER.normalise(doc())
    assert event.source is EventSource.AUTH
    assert event.is_alert
    assert event.rule is not None
    assert event.rule.techniques == ("T1110.001",)
    assert event.user == "deploy"
    assert kinds(event) == {"host": {"srv-ssh-01"}, "ip": {"203.0.113.45"}, "user": {"deploy"}}
    assert event.time.isoformat() == "2026-12-07T03:18:02.454000+00:00"


def test_usernames_tried_in_failed_logins_are_not_entities() -> None:
    raw = doc(
        data={"srcip": "203.0.113.45", "srcuser": "admin"},
        rule={"id": "5710", "level": 5, "description": "x", "groups": ["invalid_login"]},
    )
    assert NORMALISER.normalise(raw).user is None


def test_sudo_caller_is_the_account_and_root_is_ignored() -> None:
    raw = doc(
        full_log="sudo: deploy : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/a /srv",
        data={"srcuser": "deploy", "dstuser": "root", "command": "/usr/bin/tar czf /tmp/a /srv"},
        rule={"id": "5402", "level": 3, "description": "sudo", "groups": ["sudo"]},
    )
    event = NORMALISER.normalise(raw)
    assert event.user == "deploy"
    assert event.command == "/usr/bin/tar czf /tmp/a /srv"


def test_cron_command_and_user_are_parsed_from_unmatched_events() -> None:
    raw = doc(
        full_log="srv-web-01 CRON[42]: (www-data) CMD (/srv/app/.cache/updater --quiet)",
        data=None,
        rule=None,
    )
    event = NORMALISER.normalise(raw)
    assert not event.is_alert
    assert event.user == "www-data"
    assert event.command == "/srv/app/.cache/updater --quiet"


def test_squid_line_gives_real_time_bytes_and_destination() -> None:
    raw = doc(
        location="/var/log/lab/squid/access.log",
        decoder={"name": "squid-accesslog"},
        predecoder=None,
        full_log=(
            "1796613630.807 412377 172.30.0.11 TCP_TUNNEL/200 341066449 CONNECT "
            "files.share-drop.example:443 - HIER_DIRECT/198.51.100.140 -"
        ),
        data={"srcip": "172.30.0.11"},
        rule=None,
    )
    event = NORMALISER.normalise(raw)
    assert event.source is EventSource.PROXY
    assert event.bytes == 341_066_449
    assert event.domain == "files.share-drop.example"
    assert event.time.timestamp() == pytest.approx(1796613630.807)
    # the client is one of ours, the peer is not
    assert kinds(event)["ip"] == {"198.51.100.140"}


def test_fim_event_has_path_and_hash() -> None:
    raw = doc(
        location="syscheck",
        predecoder=None,
        full_log="",
        data=None,
        syscheck={"event": "added", "path": "/srv/app/x.php", "sha256_after": "ab" * 32},
        rule={"id": "554", "level": 5, "description": "File added", "groups": ["syscheck"]},
    )
    event = NORMALISER.normalise(raw)
    assert event.source is EventSource.FIM
    assert event.message == "added: /srv/app/x.php"
    assert kinds(event)["hash"] == {"ab" * 32}
    assert kinds(event)["file"] == {"srv-ssh-01:/srv/app/x.php"}


def test_internal_networks_are_configurable() -> None:
    normaliser = Normaliser(["203.0.113.0/24"])
    assert not normaliser.is_external("203.0.113.45")
    assert normaliser.is_external("198.51.100.1")
    assert not normaliser.is_external("not-an-ip")
    assert not normaliser.is_external(None)


def test_merge_deduplicates_and_keeps_the_copy_with_a_rule() -> None:
    alert = NORMALISER.normalise(doc())
    archived = NORMALISER.normalise(doc(rule=None))
    assert alert.id == archived.id
    merged = merge([archived, alert, archived])
    assert merged == [alert]


def test_bad_timestamp_is_an_ingest_error() -> None:
    with pytest.raises(IngestError, match="timestamp"):
        NORMALISER.normalise(doc(timestamp="yesterday"))


def test_fixtures_load_and_deduplicate() -> None:
    events = load_fixtures(FIXTURES, Settings())
    assert len(events) == len({e.id for e in events}) == 75
    assert sum(e.is_alert for e in events) == 47
    assert events == sorted(events, key=lambda e: (e.time, e.id))


def test_empty_or_broken_fixture_dirs_fail_clearly(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match=r"no \*\.jsonl"):
        load_fixtures(tmp_path, Settings())
    (tmp_path / "x.events.jsonl").write_text("{not json\n")
    with pytest.raises(IngestError, match=r"x\.events\.jsonl:1"):
        load_fixtures(tmp_path, Settings())


def test_indexer_requires_a_password() -> None:
    with pytest.raises(IngestError, match="PASSWORD"):
        WazuhIndexer(Settings(wazuh_indexer_password=None))


@respx.mock
def test_indexer_paginates_and_merges_both_indices() -> None:
    settings = Settings(wazuh_indexer_password=SecretStr("x"))
    page_size = 2
    archived = [doc(full_log=f"line {i}", rule=None) for i in range(3)]

    def archives(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        start = 0 if "search_after" not in body else body["search_after"][0]
        hits = [
            {"_source": d, "sort": [start + n + 1]}
            for n, d in enumerate(archived[start : start + page_size])
        ]
        return httpx.Response(200, json={"hits": {"hits": hits}})

    respx.post("https://localhost:9200/wazuh-archives-*/_search").mock(side_effect=archives)
    respx.post("https://localhost:9200/wazuh-alerts-*/_search").mock(
        return_value=httpx.Response(
            200, json={"hits": {"hits": [{"_source": doc(full_log="line 0"), "sort": [1]}]}}
        )
    )
    http = httpx.Client(base_url="https://localhost:9200")
    with WazuhIndexer(settings, http=http) as indexer:
        indexer.PAGE = page_size
        events = indexer.fetch("now-1h")
    assert len(events) == 3
    assert sum(e.is_alert for e in events) == 1


@respx.mock
def test_indexer_errors_are_ingest_errors() -> None:
    respx.post("https://localhost:9200/wazuh-archives-*/_search").mock(
        return_value=httpx.Response(401)
    )
    settings = Settings(wazuh_indexer_password=SecretStr("x"))
    with (
        WazuhIndexer(settings) as indexer,
        pytest.raises(IngestError, match="query failed"),
    ):
        indexer.fetch("now-1h")


def test_entity_kinds_are_strings() -> None:
    assert EntityKind.IP.value == "ip"
