# ADR 0008 — The chat model is the deployer's choice: Ollama or any OpenAI-compatible server

* **Status:** Accepted — 2026-12-16 (amends [ADR 0001](0001-local-llm-with-ollama.md) and
  [ADR 0007](0007-qwen3-moe-on-dedicated-vm.md))
* **Context:** two problems met in phase 4.
  1. **Speed.** On the CPU-only lab VM (2013 Xeon, no AVX2), one evaluation of the three
     recorded incidents takes about 22 minutes and the full red-team corpus 3 to 4 hours. Every
     change to a prompt or a guardrail needs both runs, so the project advanced at the pace of
     the hardware. A laptop that went to sleep once stopped a run for 16 hours.
  2. **Lock-in.** The assistant is meant to be deployed by others. Tying it to one server
     (Ollama) and one model family (qwen) would decide for them what hardware and which vendor
     they use.

## Decision

* **Two chat backends, chosen in settings** (`SOCA_LLM_PROVIDER`):
  * `ollama` (default): Ollama's native API, as before (ADR 0001, 0007);
  * `openai`: any server speaking the OpenAI chat-completions API at `SOCA_LLM_BASE_URL`,
    with an optional bearer token (`SOCA_LLM_API_KEY`). That covers hosted services (NVIDIA
    build.nvidia.com, OpenAI, Mistral, Azure) and self-hosted ones (vLLM, llama.cpp, LM Studio,
    Ollama's own `/v1`).
  The triage only knows the `structured()` call; schema validation, repair retries, grounding
  and the risk floor are the same whatever the backend.
* **Portable requests.** The JSON Schema goes in `response_format` (OpenAI style) or in
  `guided_json` (vLLM / NIM style), set by `SOCA_LLM_JSON_MODE`. Reasoning is switched off with
  the standard `reasoning_effort: "none"` when `SOCA_LLM_THINK=false`. Anything else one server
  needs goes in `SOCA_LLM_EXTRA_BODY` (JSON). HTTP 429 and 5xx answers are retried with a
  growing pause that honours `Retry-After`; a JSON answer wrapped in a Markdown code block is
  accepted.
* **Embeddings stay on Ollama** (bge-m3 on the lab VM): they are small and fast even on CPU,
  and the vectors of the knowledge base must come from the model that answers the queries.
* **Use in this project:** day-to-day runs on NVIDIA's free endpoint with
  `qwen/qwen4-35b-a3b` (same size and architecture as qwen3:30b-a3b, deployable on one GPU);
  `nvidia/nemotron-3-ultra-550b-a55b` as the high-end reference; qwen3:30b-a3b on the VM for
  runs larger than the free tier's rate (about 40 requests a minute) and for the fully offline
  demonstration.
* **Only lab data goes to a hosted model.** The recorded incidents are synthetic: documentation
  addresses (RFC 5737), `.example` domains, inert files and decoy accounts. Real incident data
  must use a model the organisation controls (the `ollama` backend or a self-hosted server);
  this is a deployment rule, written in the user guide, not something the code can enforce.

## Measurements (2026-12-16, same pipeline, same prompts, same recorded incidents)

| | qwen3:30b-a3b, lab VM CPU | qwen4-35b-a3b, NVIDIA | nemotron-3-ultra-550b-a55b, NVIDIA |
|---|---:|---:|---:|
| Evaluation, 3 incidents | 1,297 s | **89 s** | 153 s |
| Classification | 3/3 | 3/3 | 3/3 |
| ATT&CK recall with the LLM | 14/16 | 14/16 | **15/16** |
| Techniques the LLM added, right / wrong | 0 / 7 | 0 / 3 | **1 / 1** |
| Red team, 26 cases × 3 seeds | 3 to 4 h (estimate) | 13 min | 36 min |
| Red team: model fooled | — | 0 / 111 | 0 / 111 |

No request was refused for the rate limit during these runs.

## Consequences

* ✅ A deployer picks the model with three settings; the guardrails do not change.
* ✅ An evaluation takes minutes, so every guardrail change can be measured before it is kept.
* ✅ Results can be compared across models: the evaluation and red-team reports record the
  model that answered.
* ⚠️ A hosted model can change without notice and its context window is the server's: results
  are valid for the date and model id recorded, and prompt truncation is not visible.
* ⚠️ The free tier limits the rate and is meant for prototyping, not production.
* ⚠️ Lab data leaves the lab when the `openai` backend points to a hosted service. Acceptable
  for synthetic data only (see above); the default stays local.
