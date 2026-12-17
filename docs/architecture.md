# Architecture

> Target architecture. Components are delivered phase by phase — see the [roadmap](roadmap.md)
> for what exists today.

## Big picture

```mermaid
flowchart LR
    subgraph LAB["🧪 Attack lab (VM, Docker)"]
        ATK["Telemetry replay<br/>(scenario files)"] -->|log lines · file changes| TGT["Targets<br/>sshd · web app · auditd<br/>+ Wazuh agents"]
    end

    subgraph SIEM["🛡️ Wazuh"]
        MGR["Manager<br/>rules · ATT&CK mapping"] --> IDX[("Indexer")]
        AR["Active Response"]
    end

    TGT -->|events| MGR
    IDX -->|alerts · events| ING

    subgraph CORE["🧠 sre-soc-assistant"]
        ING["Ingest &amp; normalise<br/>alerts + archived events"] --> DET["Detect<br/>Wazuh alerts + behavioural rules"]
        DET --> COR["Correlate<br/>entity × time window → incident"]
        COR --> ENR["Enrich<br/>ATT&amp;CK check · threat intel"]
        ENR --> GIN["Input guardrails<br/>injection · PII vault · spotlighting"]
        GIN --> TRI["Grounded triage<br/>chat model of choice + RAG"]
        TRI --> GRD["Output guardrails<br/>grounding · action catalogue"]
        GRD --> POL{"Policy engine"}
        POL -->|auto| EXE["Executor<br/>dry-run → lab"]
        POL -->|approval / two-person| HITL["Human checkpoint<br/>LangGraph interrupt"]
        HITL -->|approved| EXE
        EXE --> AUD[("Hash-chained<br/>audit log")]
        HITL --> AUD
    end

    KB[("Trusted knowledge<br/>runbooks · ATT&CK · past incidents")] --> TRI
    HITL <-->|buttons · questions| CHAT["💬 Mattermost war room"]
    EXE -->|block IP · disable account| AR
    AR --> TGT
    LLM["Chat model: Ollama (qwen3) or any<br/>OpenAI-compatible server · bge-m3 on Ollama"] -.-> TRI
```

## Trust boundaries

| Channel | Trust | Examples | Handling |
|---|---|---|---|
| Telemetry | **Untrusted** — attacker-influenced | log messages, HTTP paths, user agents, file names, hostnames | Guarded, quarantined (never deleted), passed to the LLM only inside data markers |
| Chat | **Untrusted** — authenticated but free text | analyst questions | Guarded; only role-checked users can make decisions |
| Knowledge base | **Trusted, verified** | runbooks, ATT&CK | Reviewed files in the repository; provenance (file and lines, or dataset version) on each chunk |
| Model output | **Untrusted until validated** | triage, plan | Schema validation, grounding check, action catalogue, policy engine |

## Incident lifecycle

The agent graph follows the team's incident-handling flowchart
(detect → qualify → immediate response? → crisis? → analyse → preserve evidence → treat →
notify authorities? → resolve → report → close):

```mermaid
stateDiagram-v2
    [*] --> Qualify
    Qualify --> ImmediateResponse: known pattern, low risk
    Qualify --> Analyse
    ImmediateResponse --> CrisisCheck
    Analyse --> PreserveEvidence
    PreserveEvidence --> Plan
    Plan --> HumanReview: actions need approval
    Plan --> Execute: read-only only
    HumanReview --> Plan: modify / investigate
    HumanReview --> Execute: approve
    HumanReview --> Closed: reject (default on timeout)
    Execute --> CrisisCheck
    CrisisCheck --> CrisisCell: crisis
    CrisisCheck --> Notification
    CrisisCell --> Notification
    Notification --> Resolved
    Resolved --> Report
    Report --> Closed
    Closed --> [*]
```

## Resource budget (everything on one 32 GB host, as in our lab)

| Component | RAM (approx.) |
|---|---|
| Ollama + qwen3:30b-a3b (Q4_K_M, 8k context) | ~19–20 GB |
| Ollama + bge-m3 (kept loaded next to the chat model) | ~1.5 GB |
| Wazuh indexer (1 GB heap) + manager + dashboard | 3–4 GB |
| Mattermost + PostgreSQL | ~1 GB |
| Lab targets + assistant | ~1 GB |
| **Headroom** | ~4 GB (+ 4 GB swap as a safety net) |

None of these ports is published on the Internet: a remote host is reached over a private network or an SSH tunnel (our own setup: [ADR 0007](adr/0007-qwen3-moe-on-dedicated-vm.md)).
