# ADR 0005 — ChatOps war room (Mattermost) as the analyst interface

* **Status:** Accepted — 2026-12-07
* **Context:** The prototype planned a Streamlit dashboard (never built). Dashboards are passive:
  the analyst must go and look. Real SOC/SOAR tooling (Slack/Teams-based approvals in Tines,
  Torq, SOAR platforms) brings the decision to where the team already talks.

## Decision

A **self-hosted Mattermost** on the lab VM, with the assistant as a bot:

* one **thread per incident** ("war room"): triage card, timeline, evidence, ATT&CK techniques;
* proposed actions as **interactive buttons** — Approve / Reject / Modify / Investigate — wired to
  the LangGraph human-in-the-loop checkpoint; the approver identity comes from Mattermost and is
  checked against roles (e.g. only `soc-leads` for two-person actions);
* **conversational investigation**: analysts ask "why do you think this is account takeover?" in
  the thread; answers must cite event ids;
* **regulatory clocks** for incidents that may need notification (NIS2 early warning 24 h /
  notification 72 h; GDPR 72 h for personal-data breaches) and a generated **post-incident
  report**.

Wazuh's own dashboard stays available for raw exploration.

## Consequences

* ✅ Open source and on-premises — consistent with the local-LLM choice (no data to a SaaS).
* ✅ Makes human-in-the-loop tangible and demoable; multi-analyst by nature.
* ⚠️ ~1 GB more RAM (Mattermost + PostgreSQL) on the VM.
* ⚠️ Button callbacks must reach the assistant: both run on the VM's Docker network; nothing is
  exposed publicly.
* ⚠️ Chat messages are untrusted input too: analyst questions go through the same guard layer, and
  only authenticated users with the right role can trigger decisions.
