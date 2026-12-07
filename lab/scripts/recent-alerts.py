#!/usr/bin/env python3
"""List recent Wazuh alerts raised on the lab targets (SCA compliance noise excluded).

Usage (on the VM, from lab/):  scripts/recent-alerts.py [--minutes 15] [--json]
"""

from __future__ import annotations

import argparse
import base64
import json
import ssl
import urllib.request
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
INDEXER = "https://localhost:9200/wazuh-alerts-*/_search?size=500&sort=timestamp:asc"


def indexer_password() -> str:
    for line in (LAB_DIR / ".env").read_text().splitlines():
        if line.startswith("WAZUH_INDEXER_PASSWORD="):
            return line.split("=", 1)[1]
    raise SystemExit("WAZUH_INDEXER_PASSWORD missing from lab/.env (run scripts/bootstrap.sh)")


def fetch(minutes: int) -> list[dict]:
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"prefix": {"agent.name": "srv-"}},
                    {"range": {"timestamp": {"gte": f"now-{minutes}m"}}},
                ],
                "must_not": [{"terms": {"rule.groups": ["sca"]}}, {"term": {"rule.id": "501"}}],
            }
        }
    }
    token = base64.b64encode(f"admin:{indexer_password()}".encode()).decode()
    request = urllib.request.Request(
        INDEXER,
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
    parser.add_argument("--minutes", type=int, default=15)
    parser.add_argument("--json", action="store_true", help="print raw alerts as JSON lines")
    args = parser.parse_args()
    alerts = fetch(args.minutes)
    if args.json:
        for alert in alerts:
            print(json.dumps(alert, ensure_ascii=False))
        return
    print(f"{len(alerts)} alert(s) in the last {args.minutes} min\n")
    header = f"{'time':<9}{'host':<12}{'rule':<7}{'lvl':<4}{'ATT&CK':<20}{'source / path':<36}"
    print(header + "description")
    for alert in alerts:
        rule = alert["rule"]
        where = alert.get("data", {}).get("srcip") or alert.get("syscheck", {}).get("path", "")
        mitre = ",".join(rule.get("mitre", {}).get("id", []))
        print(
            f"{alert['timestamp'][11:19]:<9}{alert['agent']['name']:<12}{rule['id']:<7}"
            f"{rule['level']:<4}{mitre:<20}{where:<36}{rule['description']}"
        )


if __name__ == "__main__":
    main()
