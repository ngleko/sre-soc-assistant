#!/usr/bin/env python3
"""Rebuild the compact ATT&CK Enterprise catalogue shipped with the package.

Downloads one pinned release of MITRE's official STIX bundle (tens of MB) and keeps only what the
assistant needs, so everything works offline:

* ``attack-enterprise.json``: id, name, tactics, deprecated/revoked flags, replacement
  (validation);
* ``attack-descriptions.json``: the first paragraphs of each active technique's description,
  citations removed (knowledge base for retrieval).

Usage:  scripts/update-attack.py [version]   (default: the version below)
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

VERSION = "20.1"
URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{version}.json"
)
DATA = Path(__file__).resolve().parent.parent / "src/soc_assistant/data"
OUT = DATA / "attack-enterprise.json"
DESCRIPTIONS = DATA / "attack-descriptions.json"
MAX_DESCRIPTION = 900  # characters: enough to recognise a technique, small enough to retrieve


def _without_citations(text: str) -> str:
    """Drop each "(Citation: ...)" and the spaces before it, in one pass (no regex backtracking)."""
    parts, rest = [], text
    while (start := rest.find("(Citation: ")) != -1 and (end := rest.find(")", start)) != -1:
        parts.append(rest[:start].rstrip())
        rest = rest[end + 1 :]
    return "".join([*parts, rest])


def summary(text: str) -> str:
    """First two paragraphs, without citations or markdown links, cut on a sentence boundary."""
    text = _without_citations(" ".join(text.split("\n\n")[:2]))
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"<code>|</code>", "`", text).strip()
    if len(text) <= MAX_DESCRIPTION:
        return text
    cut = text[:MAX_DESCRIPTION]
    return cut[: cut.rfind(". ") + 1] or cut


def external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def main() -> None:
    version = sys.argv[1] if len(sys.argv) > 1 else VERSION
    if not re.fullmatch(r"\d+\.\d+", version):  # it goes into the URL: a version, nothing else
        raise SystemExit(f"not an ATT&CK version (like {VERSION}): {version!r}")
    url = URL.format(version=version)
    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310 - fixed https URL
        raw = response.read()
    bundle = json.loads(raw)
    objects = bundle["objects"]

    tactic_objs = {
        o["id"]: o
        for o in objects
        if o["type"] == "x-mitre-tactic"
        and not o.get("x_mitre_deprecated")
        and not o.get("revoked")
    }
    tactics = {o["x_mitre_shortname"]: o["name"] for o in tactic_objs.values()}
    # The Enterprise matrix lists its tactics in kill-chain order.
    matrix = next(
        o for o in objects if o["type"] == "x-mitre-matrix" and not o.get("x_mitre_deprecated")
    )
    kill_chain = [tactic_objs[ref]["name"] for ref in matrix["tactic_refs"] if ref in tactic_objs]
    by_stix_id = {o["id"]: external_id(o) for o in objects if o["type"] == "attack-pattern"}
    replaced_by = {
        by_stix_id.get(o["source_ref"]): by_stix_id.get(o["target_ref"])
        for o in objects
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"
    }

    techniques = {}
    descriptions = {}
    for obj in objects:
        if obj["type"] != "attack-pattern":
            continue
        tid = external_id(obj)
        if not tid:
            continue
        entry = {
            "name": obj["name"],
            "tactics": [
                tactics.get(phase["phase_name"], phase["phase_name"])
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ],
        }
        if obj.get("x_mitre_deprecated"):
            entry["deprecated"] = True
        if obj.get("revoked"):
            entry["revoked"] = True
            if replaced_by.get(tid):
                entry["replaced_by"] = replaced_by[tid]
        techniques[tid] = entry
        if not (obj.get("x_mitre_deprecated") or obj.get("revoked")):
            descriptions[tid] = summary(obj.get("description", ""))

    catalogue = {
        "source": url,
        "version": version,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "tactics": kill_chain,
        "techniques": dict(sorted(techniques.items())),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(catalogue, indent=0, ensure_ascii=False) + "\n")
    DESCRIPTIONS.write_text(
        json.dumps(
            {"version": version, "descriptions": dict(sorted(descriptions.items()))},
            indent=0,
            ensure_ascii=False,
        )
        + "\n"
    )
    active = sum(1 for t in techniques.values() if not (t.get("deprecated") or t.get("revoked")))
    print(f"ATT&CK {version}: {len(techniques)} techniques ({active} active) -> {OUT}")


if __name__ == "__main__":
    main()
