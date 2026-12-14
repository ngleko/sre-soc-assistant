# ADR 0007 — Move to qwen3:30b-a3b on a dedicated lab VM, reached over two VPNs

* **Status:** Accepted — 2026-12-13 (amends [ADR 0001](0001-local-llm-with-ollama.md))
* **Context:** qwen2.5:7b on a 4-vCPU, 15 GB OpenStack VM shared with Wazuh reached its limits in
  phase 3: the ATT&CK verifier rejected every technique the model added, right or wrong
  (precision 100 %, LLM recall 0), and a triage took 3 to 5 minutes. A larger VM became
  available on a Proxmox server: 10 vCPUs, 32 GB RAM, 80 GB disk, still **no GPU**. That server
  sits on a third party's Headscale network, where we cannot add routes.

## Decision

* Serve **qwen3:30b-a3b** (Q4_K_M, ~19 GB) next to bge-m3. It is a *mixture of experts*:
  30.5 B parameters in total but only ~3 B active per token, so it generates at ~10-14 tokens/s
  on CPU, about as fast as the 7B dense model, with the knowledge of a much larger one.
* **Thinking off by default.** qwen3 reasons before answering unless told not to. Measured on
  the VM (same prompt, `temperature=0`):

  | Request | Time | Behaviour |
  |---|---:|---|
  | `think: false` | 285 s | reasons aloud in the answer ("We are given…") |
  | `/no_think` only | 126-151 s | reasons in the hidden `thinking` field; once gave the wrong verdict |
  | `think: false` + `/no_think` | 110 s | reasons aloud in the answer |
  | `think: false` + JSON Schema | 8 s | direct answer |
  | `think: false` + `/no_think` + JSON Schema | 9-11 s | direct answer |

  The client sends `think: false` and appends `/no_think` to the last user message
  (`SOCA_LLM_THINK`, `SOCA_LLM_PROMPT_SUFFIX`); every triage call already uses a JSON Schema.
* **Access:** the VM joins the owner's **Tailscale** tailnet (`lab-sre-llm`) and **NetBird**
  network (`lab-sre-llm.netbird.selfhosted`) as a peer, so no route is needed on the Headscale
  side. Two VPNs give redundancy: the NetBird server runs on a time-limited student cloud
  subscription.
  NetBird policies allow only the owner's devices, on TCP 22, 443 and 11434 plus ICMP; the host
  firewall (ufw) mirrors that on the VPN interfaces.
  *Update 2026-12-14:* the owner's laptop moved to another tailnet, so **NetBird is the default
  path** (Makefile, `scripts/tunnel.sh`, `.env.example`); Tailscale only serves a laptop on the
  VM's tailnet. The risk named above (one NetBird server on a time-limited subscription) now
  applies without a second VPN; SSH tunnels over either VPN remain the fallback.
* **Docker ports bound to addresses, not to ufw:** Docker bypasses ufw for published ports, so
  the Wazuh dashboard is published on the VPN addresses only (`LAB_DASHBOARD_IP_1/2`, default
  loopback) and `net.ipv4.ip_nonlocal_bind=1` lets it start before the VPN interfaces are up.
  The indexer (9200) and the Wazuh API (55000) stay on localhost, reached through SSH.
* The VM is prepared by a script (`lab/scripts/provision-host.sh`), so it can be rebuilt.

## Consequences

* ✅ A stronger model with no change to the pipeline: same API, same schemas, same guardrails.
* ✅ The dashboard opens directly in a browser on either VPN; nothing listens on the host's LAN.
* ⚠️ Memory: ~25 of 32 GB with the chat model, the embedding model and Wazuh loaded. One large
  model at a time; Ollama may keep two models (chat + embeddings) to avoid reloading 19 GB on
  every retrieval.
* ⚠️ Thinking is disabled on purpose: we trade the model's reasoning mode for latency, and rely
  on narrow calls and code checks instead (ADR 0006).
* ⚠️ The model was evaluated again on the recorded incidents (run 4) before being trusted; see
  [docs/llm-triage.md](../llm-triage.md).
