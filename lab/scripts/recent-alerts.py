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
import json
import ssl
import urllib.request
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
INDEXER = "https://localhost:9200/{index}/_search?size=1000&sort=timestamp:asc"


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
    request = urllib.request.Request(  # noqa: S310 - fixed https URL on localhost
        INDEXER.format(index="wazuh-archives-*" if events else "wazuh-alerts-*"),
        data=json.dumps(query).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Basic {token}"},
    )
    # The lab CA is self-signed and the indexer only listens on the VM's localhost.
    context = ssl._create_unverified_context()  # noqa: S323
    with urllib.request.urlopen(request, context=context, timeout=30) as response:  # noqa: S310
        return [hit["_source"] for hit in json.load(response)["hits"]["hits"]]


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
