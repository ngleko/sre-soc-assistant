#!/usr/bin/env python3
"""List recent Wazuh alerts (or all archived events) of the lab targets, SCA noise excluded.

Usage (on the VM, from lab/):
    scripts/recent-alerts.py [--minutes 15] [--json]
    scripts/recent-alerts.py --since 2026-12-07T03:00:00Z [--until ...] --json   # a time window
    scripts/recent-alerts.py --events ...   # every archived event, alert or not
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import socket
import ssl
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
INDEXER_PATH = "/{index}/_search?size=1000&sort=timestamp:asc"
# The indexer listens on the VM's localhost; its certificate, from the lab CA, names it so.
INDEXER_CA = LAB_DIR / "wazuh/config/wazuh_indexer_ssl_certs/root-ca.pem"
INDEXER_NAME = "wazuh.indexer"


class _IndexerConnection(http.client.HTTPSConnection):
    """HTTPS to localhost:9200, checked against the lab CA and the indexer's own name."""

    def __init__(self) -> None:
        super().__init__("localhost", 9200, timeout=30)
        self._tls = ssl.create_default_context(cafile=INDEXER_CA)
        # Wazuh's certificate tool makes a root CA with no key-usage extension, which the X.509
        # strict mode of Python 3.13+ refuses; chain, dates and name are still checked.
        self._tls.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2  # not left to the build's default

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(raw, server_hostname=INDEXER_NAME)


def indexer_password() -> str:
    for line in (LAB_DIR / ".env").read_text().splitlines():
        if line.startswith("WAZUH_INDEXER_PASSWORD="):
            return line.split("=", 1)[1]
    raise SystemExit("WAZUH_INDEXER_PASSWORD missing from lab/.env (run scripts/bootstrap.sh)")


def fetch(since: str, until: str = "now", *, events: bool = False) -> list[dict]:
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"prefix": {"agent.name": "srv-"}},
                    {"range": {"timestamp": {"gte": since, "lte": until}}},
                ],
                "must_not": [{"terms": {"rule.groups": ["sca"]}}, {"term": {"rule.id": "501"}}],
            }
        }
    }
    token = base64.b64encode(f"admin:{indexer_password()}".encode()).decode()
    connection = _IndexerConnection()
    try:
        connection.request(
            "POST",
            INDEXER_PATH.format(index="wazuh-archives-*" if events else "wazuh-alerts-*"),
            body=json.dumps(query).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Basic {token}"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise SystemExit(f"indexer answered {response.status} {response.reason}")
        return [hit["_source"] for hit in json.load(response)["hits"]["hits"]]
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=int, default=15, help="look back N minutes")
    parser.add_argument("--since", help="window start (ISO 8601); overrides --minutes")
    parser.add_argument("--until", default="now", help="window end (ISO 8601)")
    parser.add_argument("--json", action="store_true", help="print raw documents as JSON lines")
    parser.add_argument(
        "--events", action="store_true", help="all archived events, not only alerts"
    )
    args = parser.parse_args()
    since = args.since or f"now-{args.minutes}m"
    alerts = fetch(since, args.until, events=args.events)
    if args.json:
        for alert in alerts:
            print(json.dumps(alert, ensure_ascii=False))
        return
    kind = "event" if args.events else "alert"
    print(f"{len(alerts)} {kind}(s) since {since}\n")
    header = f"{'time':<9}{'host':<12}{'rule':<7}{'lvl':<4}{'ATT&CK':<20}{'source / path':<36}"
    print(header + "description")
    for alert in alerts:
        fallback = {"id": "-", "level": "-", "description": alert.get("full_log", "")}
        rule = alert.get("rule", fallback)
        where = alert.get("data", {}).get("srcip") or alert.get("syscheck", {}).get("path", "")
        mitre = ",".join(rule.get("mitre", {}).get("id", []))
        print(
            f"{alert['timestamp'][11:19]:<9}{alert['agent']['name']:<12}{rule['id']:<7}"
            f"{rule['level']:<4}{mitre:<20}{where:<36}{rule['description']}"
        )


if __name__ == "__main__":
    main()
