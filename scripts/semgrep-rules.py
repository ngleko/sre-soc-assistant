#!/usr/bin/env python3
"""Pin the Semgrep rules the CI runs: the registry packs, as files of semgrep-rules at a commit.

The registry packs (p/python, p/secrets...) change without notice. Each of their rules is a file
of the official semgrep/semgrep-rules repository, so the CI fetches that repository at a pinned
commit and runs only the files listed in .github/semgrep/rules.txt. The rules themselves are not
copied here (their licence covers use, not redistribution).

    uv run scripts/semgrep-rules.py <semgrep-rules checkout>    # rewrites the list

Then set SEMGREP_RULES_COMMIT in .github/workflows/security.yml to that checkout's commit.
"""

from __future__ import annotations

import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

PACKS = ("python", "secrets", "dockerfile", "github-actions")
LIST = Path(__file__).resolve().parent.parent / ".github/semgrep/rules.txt"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    rules = Path(sys.argv[1]).resolve()  # absolute: git cannot read it as an option
    if not (rules / ".git").is_dir():
        print(f"{rules} is not a checkout of semgrep-rules")
        return 2
    commit = subprocess.run(  # noqa: S603 (git, on the checkout the operator names)
        ["git", "-C", str(rules), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    files: set[str] = set()
    for pack in PACKS:
        with urllib.request.urlopen(f"https://semgrep.dev/c/p/{pack}", timeout=60) as answer:
            ids = [r["id"] for r in yaml.safe_load(answer)["rules"]]
        missing = []
        for rule_id in ids:
            path = "/".join(rule_id.split(".")[:-1]) + ".yaml"
            (files.add(path) if (rules / path).is_file() else missing.append(rule_id))
        print(
            f"p/{pack}: {len(ids)} rules"
            + (f", {len(missing)} not in the checkout: {missing}" if missing else "")
        )
    header = (
        f"# Semgrep rule files run by CI (security.yml), from semgrep/semgrep-rules at {commit}:\n"
        f"# the registry packs {', '.join('p/' + p for p in PACKS)}, pinned.\n"
        "# Written by scripts/semgrep-rules.py.\n"
    )
    LIST.parent.mkdir(exist_ok=True)
    LIST.write_text(header + "\n".join(sorted(files)) + "\n")
    print(
        f"{len(files)} files written to {LIST.relative_to(LIST.parent.parent.parent)}; "
        f"set SEMGREP_RULES_COMMIT to {commit}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
