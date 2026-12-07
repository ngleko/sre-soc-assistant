# ADR 0001 — Run a local LLM (qwen2.5:7b on Ollama)

* **Status:** Accepted — 2026-12-07
* **Context:** The hackathon prototype called hosted models (OVHcloud AI Endpoints: gpt-oss-20b/120b,
  Qwen3Guard, bge-m3). That access is gone. The project now runs on a single lab VM
  (4 vCPU, 15 GB RAM, **no GPU**). Logs are sensitive: they contain usernames, IPs, sometimes
  secrets.

## Decision

* Serve **qwen2.5:7b** (reasoning) and **bge-m3** (embeddings) with **Ollama** on the lab VM,
  reached through an SSH tunnel only.
* Talk to Ollama's **native API** (`/api/chat`, `/api/embed`), not the OpenAI-compatible one,
  because it exposes `format=<JSON Schema>` (constrained decoding), a per-request `num_ctx`,
  and real token counts / timings.
* Every structured answer is validated with Pydantic; on failure the validation errors are fed
  back to the model once.

## Consequences

* ✅ No data leaves the lab; no API cost; reproducible (`temperature=0`, fixed `seed`).
* ⚠️ **Slow**: ~14 tokens/s generation, ~60 tokens/s prompt reading on CPU. A 2k-token prompt
  costs ~35 s before the first output token. → few LLM calls per incident (see ADR 0003),
  asynchronous processing, compact prompts.
* ⚠️ **Silent truncation**: Ollama drops the *beginning* of prompts longer than `num_ctx`
  (where the system rules live). The client sets `num_ctx` explicitly and flags any call whose
  prompt fills the window.
* ⚠️ **Constrained decoding is not validation**: measured on day 1, the grammar enforced the JSON
  shape but not numeric bounds (`"confidence": 80` for a `0..1` field) nor free-text vocabulary.
  Pydantic validation + retry is mandatory.
* ⚠️ A 7B model follows long rule lists poorly (course lab TD2: rules ignored, examples copied).
  → one narrow task per call, and every safety property enforced in code, never only in a prompt.
