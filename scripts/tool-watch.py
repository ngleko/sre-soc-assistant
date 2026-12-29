#!/usr/bin/env python3
"""Watch the tools this project pins: newer releases and known vulnerabilities.

The versions are read where they are pinned (workflows, Dockerfile, Ansible, Terraform, lab
compose files), so this list cannot drift from what is really used. For each tool it prints
the pinned version, the latest release and its age, and the advisories OSV (osv.dev) knows for
the pinned version. Product dependencies (uv.lock) are pip-audit's and Dependabot's job.

    scripts/tool-watch.py            # Markdown table on stdout
    scripts/tool-watch.py --strict   # exit 1 if a pinned version has a known advisory

Reads GITHUB_TOKEN (or GH_TOKEN) if set, for GitHub's API rate limit. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Tools downloaded as binaries, by the workflow variable that pins them: GitHub repository, and
# Go module for OSV (these tools are written in Go).
BINARIES = {
    "HADOLINT_VERSION": ("hadolint/hadolint", None),
    "TRIVY_VERSION": ("aquasecurity/trivy", "github.com/aquasecurity/trivy"),
    "SYFT_VERSION": ("anchore/syft", "github.com/anchore/syft"),
    "COSIGN_VERSION": ("sigstore/cosign", "github.com/sigstore/cosign/v3"),
    "GITLEAKS_VERSION": ("zricethezav/gitleaks", "github.com/zricethezav/gitleaks/v8"),
}


@dataclass
class Tool:
    name: str
    where: str
    version: str
    repo: str | None = None  # GitHub owner/repo, for the latest release
    pypi: str | None = None  # PyPI name, for the latest release and OSV
    go: str | None = None  # Go module, for OSV
    action: str | None = None  # GitHub Actions name, for OSV
    latest: str = "?"
    latest_date: str = ""
    advisories: list[str] = field(default_factory=list)


def read(rel: str) -> str:
    path = ROOT / rel
    return path.read_text(encoding="utf-8") if path.exists() else ""


def collect() -> list[Tool]:
    tools: dict[tuple[str, str], Tool] = {}

    def add(tool: Tool) -> None:
        key = (tool.name, tool.version)
        if key in tools:
            if tool.where not in tools[key].where.split(", "):
                tools[key].where += f", {tool.where}"
        else:
            tools[key] = tool

    for wf in sorted((ROOT / ".github/workflows").glob("*.yml")):
        text, rel = wf.read_text(encoding="utf-8"), f".github/workflows/{wf.name}"
        uses = r"uses: ([\w.-]+/[\w.-]+)@[0-9a-f]{40} # v?([\w.]+)"
        for owner_repo, version in re.findall(uses, text):
            add(Tool(owner_repo, rel, version, repo=owner_repo, action=owner_repo))
        for var, version in re.findall(r"^\s*(\w+): \"([\w.]+)\"", text, re.M):
            if var in BINARIES:  # the *_VERSION variables, by name
                repo, go = BINARIES[var]
                add(Tool(repo.split("/")[1], rel, version, repo=repo, go=go))
        for version in re.findall(r"terraform_version: ([\d.]+)", text):
            add(
                Tool(
                    "terraform",
                    rel,
                    version,
                    repo="hashicorp/terraform",
                    go="github.com/hashicorp/terraform",
                )
            )
        for version in re.findall(r"version: \"([\d.]+)\"\s+# as in the Dockerfile", text):
            add(Tool("uv", rel, version, repo="astral-sh/uv", pypi="uv"))
        uvx = r"uvx (?:--no-build )?(?:--from )?([\w-]+)==([\w.]+)"
        for name, version in re.findall(uvx, text):
            add(Tool(name, rel, version, pypi=name))
        for name, version in re.findall(r"--with ([\w-]+)==([\w.]+)", text):
            add(Tool(name, rel, version, pypi=name))
        for version in re.findall(r"scannerVersion: \"([\d.]+)\"", text):
            add(Tool("sonar-scanner-cli", rel, version, repo="SonarSource/sonar-scanner-cli"))

    docker = read("Dockerfile")
    for version in re.findall(r"FROM ghcr.io/astral-sh/uv:([\d.]+)@", docker):
        add(Tool("uv", "Dockerfile", version, repo="astral-sh/uv", pypi="uv"))
    for tag in sorted(set(re.findall(r"FROM python:([\w.-]+)@", docker))):
        add(Tool("python (base image)", "Dockerfile", tag))

    reqs = read("deploy/ansible/requirements.yml")
    if m := re.search(r"tag (v[\d.]+) \(the manager", reqs):
        add(
            Tool(
                "wazuh-ansible",
                "deploy/ansible/requirements.yml",
                m.group(1).lstrip("v"),
                repo="wazuh/wazuh-ansible",
            )
        )
    if m := re.search(r"# tag ([\d.]+)", reqs):
        add(
            Tool(
                "ansible.windows",
                "deploy/ansible/requirements.yml",
                m.group(1),
                repo="ansible-collections/ansible.windows",
            )
        )

    defaults = read("deploy/ansible/roles/socassist/defaults/main.yml")
    for var, name, repo, go in (
        ("socassist_wazuh_version", "wazuh", "wazuh/wazuh", None),
        (
            "socassist_netbird_version",
            "netbird",
            "netbirdio/netbird",
            "github.com/netbirdio/netbird",
        ),
        ("socassist_uv_version", "uv", "astral-sh/uv", None),
    ):
        if m := re.search(rf"^{var}: \"([\d.]+)\"", defaults, re.M):
            add(
                Tool(
                    name,
                    "deploy/ansible/roles/socassist/defaults/main.yml",
                    m.group(1),
                    repo=repo,
                    go=go,
                    pypi="uv" if name == "uv" else None,
                )
            )

    if m := re.search(r"\$Version = '([\d.]+)'", read("deploy/windows/Install-WazuhAgent.ps1")):
        add(Tool("wazuh", "deploy/windows/Install-WazuhAgent.ps1", m.group(1), repo="wazuh/wazuh"))

    lock = read("deploy/terraform/proxmox/.terraform.lock.hcl")
    provider = r'provider "registry.terraform.io/([\w-]+)/([\w-]+)" \{\s+version\s+= "([\d.]+)"'
    for ns, name, version in re.findall(provider, lock):
        add(
            Tool(
                f"terraform-provider-{name}",
                "deploy/terraform/proxmox/.terraform.lock.hcl",
                version,
                repo=f"{ns}/terraform-provider-{name}",
            )
        )

    images: dict[str, tuple[str, str | None]] = {
        "wazuh/wazuh-manager": ("wazuh", "wazuh/wazuh"),
        "mattermost/mattermost-team-edition": ("mattermost", "mattermost/mattermost"),
        "axllent/mailpit": ("mailpit", "axllent/mailpit"),
        "postgres": ("postgres (lab)", None),
    }
    for compose in sorted(ROOT.glob("lab/*/docker-compose.yml")):
        for image, tag in re.findall(
            r"image: ([\w./-]+):([\w.-]+)", compose.read_text(encoding="utf-8")
        ):
            if image in images:
                label, source = images[image]
                add(Tool(label, str(compose.relative_to(ROOT)), tag.lstrip("v"), repo=source))
    return sorted(tools.values(), key=lambda t: t.name.lower())


def fetch(url: str, body: dict[str, object] | None = None) -> object:
    headers = {"Accept": "application/json", "User-Agent": "tool-watch"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    if data:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310 (https only)
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        return json.load(response)


def latest(tool: Tool) -> None:
    try:
        if tool.pypi and not tool.repo:
            info = fetch(f"https://pypi.org/pypi/{tool.pypi}/json")
            if not isinstance(info, dict):
                raise TypeError("PyPI answer")
            tool.latest = info["info"]["version"]
            files = info["releases"].get(tool.latest) or [{}]
            tool.latest_date = files[0].get("upload_time", "")[:10]
        elif tool.repo:
            release = fetch(f"https://api.github.com/repos/{tool.repo}/releases/latest")
            if not isinstance(release, dict):
                raise TypeError("GitHub answer")
            tool.latest = str(release["tag_name"]).lstrip("v")
            tool.latest_date = str(release["published_at"])[:10]
    except (urllib.error.URLError, KeyError, TypeError, TimeoutError) as exc:
        tool.latest = f"? ({type(exc).__name__})"


def advisories(tool: Tool) -> None:
    queries: list[dict[str, object]] = []
    if tool.pypi:
        queries.append(
            {"package": {"name": tool.pypi, "ecosystem": "PyPI"}, "version": tool.version}
        )
    if tool.go:
        queries.append(
            {"package": {"name": tool.go, "ecosystem": "Go"}, "version": f"v{tool.version}"}
        )
    for query in queries:
        try:
            answer = fetch("https://api.osv.dev/v1/query", query)
        except (urllib.error.URLError, TimeoutError):
            tool.advisories.append("OSV unreachable")
            continue
        for vuln in answer.get("vulns", []) if isinstance(answer, dict) else []:
            ids = [vuln["id"], *vuln.get("aliases", [])]
            tool.advisories.append(next((i for i in ids if i.startswith("CVE-")), vuln["id"]))


def action_advisories(tool: Tool) -> None:
    """GitHub's advisory database (OSV does not match Actions by version)."""
    if not tool.action:
        return
    url = (
        "https://api.github.com/advisories?ecosystem=actions"
        f"&affects={urllib.parse.quote(tool.action)}@{urllib.parse.quote(tool.version)}"
    )
    try:
        answer = fetch(url)
    except (urllib.error.URLError, TimeoutError):
        tool.advisories.append("advisories unreachable")
        return
    for advisory in answer if isinstance(answer, list) else []:
        tool.advisories.append(advisory.get("cve_id") or advisory["ghsa_id"])


def newer(candidate: str, pinned: str) -> bool:
    """True if the release is a higher version (a repository's "latest" can be an older branch)."""

    def key(v: str) -> tuple[int, ...]:
        return tuple(int(n) for n in re.findall(r"\d+", v.split("-")[0])[:4])

    try:
        return key(candidate) > key(pinned)
    except ValueError:
        return False


def age(date: str) -> str:
    if not date:
        return ""
    days = (dt.date.today() - dt.date.fromisoformat(date)).days
    return f"{days} d"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--strict", action="store_true", help="exit 1 if a pinned version has an advisory"
    )
    args = parser.parse_args()

    tools = collect()
    for tool in tools:
        latest(tool)
        advisories(tool)
        action_advisories(tool)

    print("| Tool | Pinned | Latest | Released | Known advisories for the pinned version | Where |")
    print("|---|---|---|---|---|---|")
    flagged = 0
    for t in tools:
        pinned = f"**{t.version}**" if newer(t.latest, t.version) else t.version
        found = sorted(set(a for a in t.advisories if not a.endswith("unreachable")))
        flagged += bool(found)
        alert = (
            "⚠️ " + ", ".join(found)
            if found
            else ("" if not t.advisories else "advisory database unreachable")
        )
        print(f"| {t.name} | {pinned} | {t.latest} | {age(t.latest_date)} | {alert} | {t.where} |")
    print()
    print(
        f"{len(tools)} tools; **bold** = a newer release exists (adopt it once it is 7 days old); "
        f"{flagged} with a known advisory for the pinned version."
    )
    return 1 if args.strict and flagged else 0


if __name__ == "__main__":
    sys.exit(main())
