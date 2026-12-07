#!/usr/bin/env python3
"""Replay a recorded attack scenario as realistic telemetry on the lab targets.

The script does not attack anything: it appends log lines (syslog, nginx combined, squid) to the
files watched by the Wazuh agents, and makes inert file changes watched by file-integrity
monitoring. Timestamps are generated live so Wazuh's correlation windows behave as in reality.
Attacker addresses come from the documentation ranges (RFC 5737) and domains use the
reserved .example TLD (RFC 2606).

Usage (on the VM, from lab/):
    replay/replay.py --list
    replay/replay.py ssh-bruteforce-ato [--dry-run] [--speed 2]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"
RUNTIME_DIR = LAB_DIR / "runtime"
LOG_FILES = {
    "auth": "logs/auth.log",
    "nginx": "logs/nginx/access.log",
    "squid": "logs/squid/access.log",
}


def load(scenario_id: str) -> dict:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    if not path.exists():
        sys.exit(f"Unknown scenario '{scenario_id}'. Try --list.")
    return json.loads(path.read_text())


def event_time(step: dict, index: int, rng: random.Random) -> datetime:
    """Event time: now, or spread forward in time when the step has an ``interval``.

    A step repeated N times with ``interval`` I starts now and ends (N-1)*I seconds later, so a
    beacon firing every minute for 20 minutes is written in seconds but dated faithfully, and
    always *after* the steps that led to it. Put such a step last in its scenario.
    """
    now = datetime.now(UTC).timestamp()
    interval = step.get("interval", 0)
    jitter = rng.uniform(-step.get("jitter", 0), step.get("jitter", 0)) if interval else 0
    return datetime.fromtimestamp(now + index * interval + jitter, UTC).astimezone()


def render(step: dict, host: str, index: int, rng: random.Random) -> str:
    when = event_time(step, index, rng)
    users = step.get("users") or ["unknown"]
    low, high = step.get("bytes", [100, 5000])
    body = step["line"].format(
        pid=rng.randint(2000, 65000),
        port=rng.randint(32768, 60999),
        user=users[index % len(users)],
        bytes=rng.randint(low, high),
        elapsed=rng.randint(40, 900),
        epoch=f"{when.timestamp():.3f}",
        clf_time=when.strftime("%d/%b/%Y:%H:%M:%S %z"),
    )
    if step["log"] == "auth":  # classic syslog header: "Dec  7 02:10:01 host prog[pid]: msg"
        return f"{when.strftime('%b %e %H:%M:%S')} {host} {body}"
    return body


def run(scenario: dict, *, dry_run: bool, speed: float, seed: int) -> int:
    rng = random.Random(seed)  # noqa: S311 - plausible pids/ports, not security-relevant
    count = 0
    for step in scenario["steps"]:
        host = step["host"]
        for i in range(step.get("repeat", 1)):
            time.sleep(0 if dry_run else step.get("delay", 0.5) / speed)
            if "log" in step:
                target = RUNTIME_DIR / host / LOG_FILES[step["log"]]
                line = render(step, host, i, rng)
                action = "append"
            else:
                target = RUNTIME_DIR / host / step["file"]
                line = step.get("append") or step.get("write", "")
                action = "append" if "append" in step else "write"
            print(f"[{host}] {target.relative_to(LAB_DIR)} <- {line}")
            count += 1
            if dry_run:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a" if action == "append" else "w", encoding="utf-8") as fh:
                fh.write(line + "\n")
    return count


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("scenario", nargs="?")
    parser.add_argument("--list", action="store_true", help="list scenarios")
    parser.add_argument("--dry-run", action="store_true", help="print, do not write")
    parser.add_argument("--speed", type=float, default=1.0, help="time acceleration factor")
    parser.add_argument("--seed", type=int, default=42, help="seed for pids/ports")
    args = parser.parse_args()
    if args.list or not args.scenario:
        for path in sorted(SCENARIOS_DIR.glob("*.json")):
            data = json.loads(path.read_text())
            techniques = ", ".join(data["ground_truth"]["attack_techniques"])
            print(f"{data['id']:<24} {data['title']}  [{techniques}]")
        return
    scenario = load(args.scenario)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    n = run(scenario, dry_run=args.dry_run, speed=args.speed, seed=args.seed)
    print(f"\nReplayed {n} event(s) of '{scenario['id']}' starting at {started}")


if __name__ == "__main__":
    main()
