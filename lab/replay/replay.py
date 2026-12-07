#!/usr/bin/env python3
"""Replay a recorded attack scenario as realistic telemetry on the lab targets.

The script does not attack anything: it appends log lines (syslog / nginx combined) to the
files watched by the Wazuh agents, and makes inert file changes watched by file-integrity
monitoring. Timestamps are generated live so Wazuh's correlation windows behave as in reality.
Attacker addresses come from the documentation range 203.0.113.0/24 (RFC 5737).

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
LOG_FILES = {"auth": "logs/auth.log", "nginx": "logs/nginx/access.log"}


def load(scenario_id: str) -> dict:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    if not path.exists():
        sys.exit(f"Unknown scenario '{scenario_id}'. Try --list.")
    return json.loads(path.read_text())


def render(step: dict, host: str, index: int, rng: random.Random) -> str:
    now = datetime.now(UTC).astimezone()
    users = step.get("users") or ["unknown"]
    body = step["line"].format(
        pid=rng.randint(2000, 65000),
        port=rng.randint(32768, 60999),
        user=users[index % len(users)],
        clf_time=now.strftime("%d/%b/%Y:%H:%M:%S %z"),
    )
    if step["log"] == "auth":  # classic syslog header: "Dec  7 02:10:01 host prog[pid]: msg"
        return f"{now.strftime('%b %e %H:%M:%S')} {host} {body}"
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
