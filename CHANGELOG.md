# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Lab (phase 1): hardened Wazuh 4.14.11 single node with an idempotent bootstrap
  (generated credentials, localhost-only ports), two monitored targets with real-time
  file-integrity monitoring, attack-telemetry replay with two scenarios and ground truth,
  `recent-alerts.py`, `make lab-sync` and `make tunnel-wazuh`.
- User & operator guide (installation, configuration reference, testing, CI, troubleshooting).
- Live test suite against the real model (`make test-live`), skipped when Ollama is unreachable.
- Project foundation: `uv` packaging, Ruff, strict mypy, pytest, pre-commit.
- GitHub Actions: CI (lint, types, tests on Python 3.12/3.13) and security scans
  (gitleaks, pip-audit, Bandit rules); Dependabot.
- Typed settings read from `SOCA_*` environment variables or `.env`.
- Ollama client: JSON-Schema-constrained output, Pydantic validation with error-feedback retry,
  explicit context window with truncation detection, token and timing accounting, embeddings.
- `socassist doctor [--probe]` end-to-end backend check; `scripts/tunnel.sh` SSH tunnel helper.
- Documentation: architecture, roadmap, five ADRs, audit of the hackathon prototype,
  and a tech-stack guide explaining every tool.
