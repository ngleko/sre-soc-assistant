# Tool inventory and version watch

Every tool the project builds, checks, ships or deploys with, the version in use, where it is
pinned and how it is pinned. The point is to answer two questions fast when an advisory comes
out: **do we use it, and in which version?** and **where do we change it?**

The product's own Python dependencies (LangGraph, FastAPI...) are not listed here: they are in
`uv.lock`, audited by pip-audit on every push and every week, and updated by Dependabot.

## How it is watched

| What | How | When |
|---|---|---|
| Newer releases and known advisories for every tool below | `scripts/tool-watch.py --strict` (the *Tool watch* job of `security.yml`): reads the versions where they are pinned, asks GitHub and PyPI for the latest release, and OSV and GitHub's advisory database for advisories against the pinned version; fails if one is found | every Monday, and by hand (`workflow_dispatch`): an advisory is news to act on, not a reason to fail unrelated pull requests |
| Python dependencies | pip-audit on `uv.lock` | every push, every Monday |
| Actions and Python dependencies | Dependabot pull requests, seven days after a release | weekly |
| CVEs in the container image (Debian packages, Python libraries) | Trivy, HIGH/CRITICAL with a fix fails | every push, every release |
| GitHub's runner image | its release notes (`actions/runner-images`, `ubuntu24` releases) and end-of-support announcements | the weekly audit |
| Lab and production servers (Ubuntu, Wazuh, NetBird) | `unattended-upgrades` for the system; Wazuh and NetBird advisories by the weekly audit | daily / weekly |

`scripts/tool-watch.py` prints a Markdown table: a version in **bold** has a newer release.
Run it locally with `GH_TOKEN=$(gh auth token) scripts/tool-watch.py`.

## Update policy

- **A security fix** for a version we use: update within 7 days (48 hours if it is exploited or
  reachable from outside), even if the fix is younger than the 7-day rule below.
- **Any other release**: adopt it once it is **7 days old** (most hijacked releases are found and
  pulled within days), after reading its notes (breaking changes, and any change in where it
  downloads from).
- **A major version**: read its breaking changes first; record what was checked in the commit.
- Change the version **and** its checksum together, from the project's own release page, never
  from a mirror; the CI refuses a mismatch.
- The runner image: stay on `ubuntu-24.04` while GitHub supports it; move to the next LTS image
  on purpose (a commit, CI green) once it is generally available and before 24.04's end of
  support. GitHub patches the image itself every week.

## The inventory

Versions as of 2026-12-28; the watch job reads the live values.

### CI: GitHub Actions (pinned by commit SHA, version in a comment)

| Action | Version | Used in |
|---|---|---|
| `actions/checkout` | 7.0.1 | every job |
| `astral-sh/setup-uv` | 10.4.2 | Python jobs |
| `hashicorp/setup-terraform` | 4.0.1 | `ci.yml` IaC |
| `actions/upload-artifact` / `download-artifact` | 7.0.2 / 8.0.2 | `release.yml` |
| `actions/attest-build-provenance` | 4.2.2 | `release.yml` |
| `SonarSource/sonarqube-auth-action` / `sonarqube-scan-action` | 1.2.0 / 9.0.0 | `ci.yml` SonarQube |

### CI: binaries (pinned by version and SHA-256, checked before they run)

| Tool | Version | Role | Pinned in |
|---|---|---|---|
| Runner image | `ubuntu-24.04` | the VM every job runs on | `runs-on` of every job |
| uv | 0.14.0 | Python environments and `uvx` | setup-uv `version` + `checksum`; Dockerfile (digest); Ansible `socassist_uv_version` |
| gitleaks | 8.21.2 | secret scanning | `security.yml` |
| hadolint | 2.17.0 | Dockerfile lint | `ci.yml` |
| Trivy | 0.77.0 | image CVE scan | `ci.yml`, `release.yml` |
| Syft | 1.58.0 | SBOMs | `release.yml` |
| cosign | 3.1.7 | signatures | `release.yml` |
| Terraform | 1.17.3 | `fmt` / `validate` | `ci.yml` |
| SonarScanner CLI | 8.5.0.16571 | SonarQube Cloud analysis | `ci.yml` (`scannerVersion`; the scan action checks its GPG signature) |

### CI: Python tools (`uvx tool==version`, their dependencies frozen with `UV_EXCLUDE_NEWER`)

| Tool | Version | Role |
|---|---|---|
| Ruff | 0.17.8 (scan, as in `uv.lock`) / from `uv.lock` (lint) | lint, Bandit rules |
| Semgrep | 1.190.0; rules: the registry packs as files of `semgrep/semgrep-rules` at a commit (`.github/semgrep/rules.txt`, `scripts/semgrep-rules.py`) | SAST |
| zizmor | 1.33.1 | workflow audit |
| Checkov | 3.4.15 | IaC and configuration scan |
| pip-audit | 2.10.1 | dependency CVEs |
| ansible-core / ansible-lint | 2.22.1 / 26.11.1 | syntax and lint of the playbooks |
| mypy, pytest | from `uv.lock` | types, tests |

`UV_EXCLUDE_NEWER` makes uv ignore anything published after a date, so a tool's own
dependencies cannot change between two runs. Move the date forward when a tool's version moves.

### Product image

| Component | Version | Pinned in |
|---|---|---|
| Base image | `python:3.12-slim-bookworm` | `Dockerfile`, by digest |
| uv (build stage only) | 0.14.0 | `Dockerfile`, by digest |
| Python dependencies | `uv.lock` | hashes in the lock file |

### Deployment

| Tool | Version | Pinned in |
|---|---|---|
| Wazuh (manager, indexer, dashboard, agents) | 4.14.11 | `deploy/ansible/requirements.yml` (role by commit), `socassist_wazuh_version` |
| Wazuh agent for Windows | 4.14.11 | `deploy/windows/Install-WazuhAgent.ps1` (MSI SHA-256 and signer) |
| `ansible.windows` collection | 3.9.2 | `deploy/ansible/requirements.yml`, by commit |
| NetBird client | 0.85.2 | `socassist_netbird_version`, with SHA-256 |
| Terraform providers `bpg/proxmox`, `hashicorp/local`, `hashicorp/random` | 0.127.0, 2.9.1, 3.8.1 | `deploy/terraform/proxmox/.terraform.lock.hcl` (hashes) |
| Ubuntu (VM template) | 24.04 LTS cloud image | Terraform, checked against Canonical's signed checksums |
| Windows 11 (test VM) | Microsoft's ISO | Terraform variables |

### Lab only (not shipped)

| Tool | Version | Pinned in |
|---|---|---|
| Wazuh images | 4.14.11 | `lab/wazuh/docker-compose.yml` (tag) |
| Mattermost Team Edition | 12.2.1 | `lab/mattermost/docker-compose.yml` (tag) |
| PostgreSQL | 17.12-alpine | `lab/mattermost/docker-compose.yml` (tag) |
| Mailpit | 1.35.1 | `lab/mattermost/docker-compose.yml` (tag) |

Lab images are pinned by tag, not digest: a lab is rebuilt often and is never given real data.
A deployment that reuses them should pin digests.

### Model serving (on the operator's model server)

| Tool | Version | Notes |
|---|---|---|
| Ollama | the server's | not installed by this project; listens on localhost only, reached through SSH or a VPN |
| Model | `qwen3.5:35b` by default | every model change passes the red team before it becomes the default |
