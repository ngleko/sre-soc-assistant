# ADR 0002 — Wazuh as the SIEM and telemetry backbone

* **Status:** Accepted — 2026-12-07
* **Context:** The prototype read hand-written JSON "fixtures". We want real telemetry from a lab
  where real attacks are run. Two candidate stacks were considered.

| | **Wazuh** (single-node, Docker) | **Grafana Loki + Grafana** (+ Promtail/Alloy) |
|---|---|---|
| What it is | Open-source SIEM / XDR | Log aggregation & dashboards |
| Security semantics | ~4,000 rules + decoders, **MITRE ATT&CK mapping**, FIM, rootcheck, vulnerability & config assessment | None — every detection must be written in LogQL |
| Endpoint agent | Yes (log collection, file integrity, inventory) | Log shipper only |
| Response channel | **Active Response** (block IP, disable account…) | None |
| API for the assistant | Manager REST API + OpenSearch-compatible indexer API | LogQL HTTP API |
| Footprint | Heavier: indexer (JVM) + manager + dashboard ≈ 3–4 GB with a 1 GB heap | Light: < 1 GB |
| Realism for a SOC | What a real SOC assistant sits on top of | What an SRE team uses for observability |

## Decision

**Wazuh.** The assistant is a *SOC* copilot: it should consume **alerts** that already carry a
rule id, a level and ATT&CK techniques, and it needs a controlled way to act. Wazuh provides both
(alerts + Active Response), so our own code can focus on what SIEMs do poorly: cross-alert
correlation into incidents, explanation, planning, and human-in-the-loop remediation.

## Consequences

* ✅ Realistic data path: agents in the lab targets → manager → indexer → our ingestion.
* ✅ Detection coverage measurable against ATT&CK (purple-team phase).
* ⚠️ RAM budget on a 15 GB VM shared with Ollama (~5–6 GB): indexer heap capped at 1 GB,
  only one LLM loaded at a time, no swap → monitor memory and add a swap file if needed.
* ⚠️ More moving parts (TLS certificates, three services). Everything is pinned in
  `lab/` with a compose file and a bootstrap script.
* Observability of the assistant itself (latency, tokens) may still use Grafana later — it is a
  different concern.
