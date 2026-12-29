# Tech stack

Every tool used, or planned, in this project: what it is, its role here, how it works and how
we use it. Status: ✅ in use · ⏳ planned (with the roadmap phase).

- [1. Language & packaging](#1-language--packaging)
- [2. Application libraries](#2-application-libraries)
- [3. Code quality & tests](#3-code-quality--tests)
- [4. CI/CD & supply-chain security](#4-cicd--supply-chain-security)
- [5. AI: models & serving](#5-ai-models--serving)
- [6. AI: retrieval, agents & guardrails](#6-ai-retrieval-agents--guardrails)
- [7. Security telemetry: the lab & the SIEM](#7-security-telemetry-the-lab--the-siem)
- [8. Analyst interface](#8-analyst-interface)
- [9. Infrastructure & access](#9-infrastructure--access)
- [10. Security frameworks & standards](#10-security-frameworks--standards)
- [11. Conventions](#11-conventions)

---

## 1. Language & packaging

### Python 3.12+ ✅
- **What:** general-purpose language, the de facto standard for AI and security tooling.
- **Role:** the whole assistant is written in Python.
- **How it works:** an interpreter runs `.py` files; type hints (`def f(x: int) -> str`) are not
  enforced at runtime but are checked by mypy and used by Pydantic.
- **How we use it:** 3.12 is pinned in `.python-version` (the VM's version); CI also tests 3.13.

### uv ✅
- **What:** a very fast Python package and project manager (written in Rust) that replaces `pip`,
  `venv`, `pip-tools` and `pyenv`.
- **Role:** installs dependencies, manages the virtual environment and even the Python version.
- **How it works:** dependencies are declared in `pyproject.toml`; `uv lock` resolves them and
  writes **exact versions and hashes** to `uv.lock`, so every machine (laptop, VM, CI) installs
  exactly the same thing. The virtual environment lives in `.venv/`.
- **How we use it:** `uv sync` (install), `uv run <cmd>` (run inside the environment, no need to
  activate it), `uv add <package>` (add a dependency), `uvx <tool>` (run a tool once without
  installing it).

### pyproject.toml & Hatchling ✅
- **What:** `pyproject.toml` is the standard configuration file of a Python project; Hatchling is
  the *build backend* that turns the source into an installable package.
- **Role:** one file holds the metadata, dependencies, the `socassist` command and the settings of
  Ruff, mypy and pytest.
- **How it works:** the `src/` layout (`src/soc_assistant/`) forces tests to import the
  *installed* package, which catches packaging mistakes early. `[project.scripts]` creates the
  `socassist` executable.

### Make ✅
- **What:** the classic Unix task runner.
- **Role:** short, memorable commands that hide longer ones.
- **How we use it:** `make install`, `make check`, `make tunnel`, `make doctor`.

## 2. Application libraries

### Pydantic v2 ✅
- **What:** data validation using Python type hints (its core is written in Rust).
- **Role:** **the safety net around the LLM.** Every model answer is parsed into a Pydantic model;
  anything outside the schema (wrong type, out-of-range number, unknown value) is rejected.
- **How it works:** you declare a class (`class Verdict(BaseModel): confidence: float =
  Field(ge=0, le=1)`); `Verdict.model_validate_json(text)` returns an object or raises a
  `ValidationError` listing every problem. `Verdict.model_json_schema()` exports the JSON Schema
  we send to Ollama.
- **How we use it:** `structured()` in `llm/ollama.py` validates the answer and sends the errors
  back to the model for one retry.

### pydantic-settings ✅
- **What:** Pydantic for configuration.
- **Role:** one typed `Settings` object (`config.py`) instead of scattered `os.getenv` calls.
- **How it works:** each field is read from an environment variable with the `SOCA_` prefix or
  from `.env`, then validated (a context window below 2048 is refused at startup).
- **How we use it:** `SOCA_NUM_CTX=16384 uv run socassist doctor`.

### httpx ✅
- **What:** a modern HTTP client (sync and async).
- **Role:** talks to the REST APIs of Ollama, Wazuh and Mattermost.
- **How it works:** `httpx.Client(base_url=..., timeout=...)` keeps connections open; we set a
  long timeout because CPU inference is slow.

### Typer + Rich ✅
- **What:** Typer builds command-line interfaces from function signatures; Rich renders colours,
  tables and readable tracebacks in the terminal.
- **Role:** the `socassist` CLI and its output (the `doctor` table).
- **How it works:** a function decorated with `@app.command()` becomes a sub-command and its
  parameters become options (`--probe`).

## 3. Code quality & tests

### Ruff ✅
- **What:** an extremely fast linter **and** formatter (Rust), replacing flake8, isort, Black,
  pyupgrade and the security linter Bandit.
- **Role:** consistent style and early bug detection.
- **How it works:** rule families are enabled in `pyproject.toml` (`E`/`F` errors, `I` imports,
  `B` bug-prone patterns, **`S` security rules from Bandit**, …).
- **How we use it:** `uv run ruff check --fix .` and `uv run ruff format .` (also in pre-commit).

### mypy (strict) ✅
- **What:** a static type checker.
- **Role:** finds type errors without running the code (e.g. passing `None` where a `str` is required).
- **How it works:** reads the type hints and proves they are consistent; `strict = true` refuses
  untyped functions. The Pydantic plugin makes it understand models.
- **How we use it:** `uv run mypy src`.

### pytest + pytest-cov ✅
- **What:** the standard Python test framework, plus coverage measurement.
- **Role:** proves the code works and keeps it working.
- **How it works:** any `test_*` function in `tests/` is a test; `assert` statements check
  results; *fixtures* provide reusable setup. Coverage reports which lines were executed.
- **How we use it:** `uv run pytest` (tests marked `live` need a real model and are skipped in CI).

### respx ✅
- **What:** a mocking library for httpx.
- **Role:** tests never call a real LLM: we fake Ollama's answers, including bad ones.
- **How it works:** `respx.post(url).respond(json=...)` intercepts the HTTP call; we can then
  inspect what was sent (`route.calls.last.request`).

### pre-commit ✅
- **What:** a framework that runs checks automatically **before each commit**.
- **Role:** formatting, lint, YAML/TOML syntax, large files and **private keys** are caught before
  they ever reach Git history.
- **How it works:** hooks are listed in `.pre-commit-config.yaml`; `pre-commit install` registers
  them as a Git hook.

## 4. CI/CD & supply-chain security

### GitHub Actions ✅
- **What:** GitHub's automation service: workflows (YAML files in `.github/workflows/`) run on
  GitHub's machines when an event happens (push, pull request, schedule).
- **Role:** every push is checked automatically, so `main` always works.
- **How it works:** a workflow has *jobs* made of *steps*; steps run shell commands or reusable
  *actions* (`actions/checkout`, `astral-sh/setup-uv`). A *matrix* runs the same job on several
  Python versions.
- **Our workflows:**

  | Workflow | When | Jobs |
  |---|---|---|
  | `ci.yml` | every push and pull request | lint and types (Ruff, mypy); tests on Python 3.12 and 3.13; Terraform (`fmt`, `validate`) and Ansible (syntax, ansible-lint); the container image (hadolint, build, smoke tests, Trivy) |
  | `security.yml` | every push, pull request, and weekly | secrets (gitleaks, whole history); dependencies (pip-audit); SAST (Ruff's Bandit rules, Semgrep); workflows (zizmor); IaC and configuration (Checkov) |
  | `release.yml` | a tag `vX.Y.Z`; by hand for a dry run | build, test, scan and SBOM with read-only rights; then, after a maintainer's approval, publish and sign ([below](#the-release-chain-))|
- **Where they run:** on GitHub's runners, a fresh virtual machine per job, deleted afterwards,
  stopped after 15 to 30 minutes if it hangs (GitHub's own limit is 6 hours). The tests must
  keep at least 90 % of the code covered, and the release tests the Python version the image
  ships (3.12).
  The image is pinned (`ubuntu-24.04`): `ubuntu-latest` moves to the next Ubuntu on GitHub's
  schedule, which would change the build environment without a commit. GitHub still patches the
  pinned image every week; we move to the next one on purpose, before its end of support.
- **Hardened:** every action is pinned by its commit SHA (a tag can be moved to other code; the
  version stays in a comment, which Dependabot updates), `checkout` does not leave the job's token
  on disk, the token is read-only, and the tools the jobs download (gitleaks, hadolint, Trivy,
  Syft, cosign, uv) are pinned by version and checked against a SHA-256 before they run. The
  scanners run with `uvx tool==version`, and their own dependencies are frozen to a date
  (`UV_EXCLUDE_NEWER`): the same run gives the same tools. Every version in use, and how it is
  watched: [tool-inventory.md](tool-inventory.md).

### zizmor ✅
- **What:** a security linter for GitHub Actions workflows.
- **Role:** finds what turns a CI into an attack path: unpinned actions, credentials left on the
  runner, template injection from pull-request text, over-broad permissions.
- **How it works:** static analysis of `.github/workflows/`; any finding fails the job.

### hadolint ✅
- **What:** a Dockerfile linter (it also runs ShellCheck on `RUN` lines).
- **Role:** keeps the image's recipe to good practice: numeric non-root user, exec-form commands,
  pinned bases.

### Trivy ✅
- **What:** a vulnerability scanner for container images.
- **Role:** lists known CVEs in the image's system packages and Python libraries; a HIGH or
  CRITICAL one that has a fix fails the build. Its first run found 18 such flaws in Debian
  packages of an aged base image: a new digest of the same image fixed them all.
- **How it works:** compares installed package versions with vulnerability databases. Taken from
  its release, pinned by checksum, never through an action's tag, which its owner, or whoever
  steals their access, can move to other code.

### gitleaks ✅
- **What:** a secret scanner.
- **Role:** detects passwords, API keys and tokens committed by mistake, across the **whole Git
  history** (a secret deleted in a later commit is still leaked).
- **How it works:** regexes and entropy checks over every commit.

### Semgrep ✅
- **What:** a static analyser that matches code patterns and follows data across lines.
- **Role:** finds what the Bandit rules miss: its first run found the lab's alert script talking
  to the indexer, with the admin password, over TLS that checked no certificate.
- **How it works:** the registry's packs for Python, secrets, Dockerfiles and Actions, **pinned**:
  a pack can change without notice, so CI fetches the official `semgrep-rules` repository at a
  commit and runs only the pack's rule files, listed in `.github/semgrep/rules.txt` (rewritten by
  `scripts/semgrep-rules.py`; the rules themselves are not copied here). The CLI is pinned and
  sends no metrics.

### SonarQube Cloud ✅
- **What:** a hosted code-quality and security analysis service (Python, shell, YAML, Actions,
  Dockerfile, Ansible), free for public projects.
- **Role:** a second opinion next to the scanners above: bugs, vulnerabilities, risky patterns
  (regular expressions open to ReDoS, `curl` without HTTPS enforced...), duplication, and the
  test coverage of the code each change adds.
- **How it works:** the *SonarQube* job of `ci.yml` runs the tests for coverage, then the
  scanner. **No token is stored**: GitHub's OIDC identity is exchanged for a Sonar token valid
  30 minutes, for this project only (*secretless analysis*); pull requests from forks and
  Dependabot get no identity and are not analysed. The settings are in
  `sonar-project.properties`; the organization and the project key come with the token. Its
  quality gate is required: the job fails when a change brings a new issue or new code covered
  below 80 %. Automatic analysis (Sonar reading the repository on its own) is off:
  only CI analyses, with coverage. Coverage is measured on the package (the scripts are operator
  tools); a finding reviewed and kept is listed with its reason in `sonar-project.properties`,
  never dismissed in the web interface only.

### Checkov ✅
- **What:** a scanner for infrastructure as code and configuration files.
- **Role:** checks Ansible, Dockerfiles, workflows and Terraform against hundreds of security
  rules. It has no rule for the Proxmox provider, so the Terraform passes for lack of rules.
- **How it works:** each exception is written where it applies (`# checkov:skip=<id>: reason`),
  the few that cannot be placed there in `.checkov.yaml`, with their reason.

### pip-audit ✅
- **What:** a scanner for known vulnerabilities (CVEs) in Python dependencies.
- **Role:** warns when a library we depend on has a published vulnerability.
- **How it works:** compares the locked versions against the PyPI/OSV advisory databases. It
  reads the lock file's export, hashes included, with pip disabled: nothing is installed, so no
  package's build code runs during the audit.

### Dependabot ✅
- **What:** GitHub's bot that keeps dependencies up to date.
- **Role:** opens pull requests when a Python package or a GitHub Action has a new version.
- **How it works:** configured in `.github/dependabot.yml` (weekly). The CI runs on each pull
  request, so an update that breaks something is visible before merging.
  A new release is proposed only once it is seven days old (`cooldown`): most hijacked releases
  are found and pulled within days. A major version is read before it is merged (its breaking
  changes, and what it changes in where things are downloaded from).

### The release chain ✅
- **What:** `.github/workflows/release.yml`, which turns a tagged commit into files anyone can
  check: the container image, the Python package (wheel and sdist), SBOMs and checksums.
- **Role:** prove where a release comes from. A company installing socassist can check that the
  image it runs was built by this workflow, from this repository, at this tag, and was not
  swapped on the way.
- **How it works:** two jobs. *Build* has read-only rights: it checks that the tag, the package
  version and a CHANGELOG section agree and that the commit is on `main`, runs the tests, builds,
  scans the image (Trivy) and describes it (Syft). *Publish* waits for a maintainer to approve
  the GitHub environment `release` (only tags `v*` may use it), then pushes the image, signs it,
  attaches its SBOM, records provenance and creates the GitHub release from the CHANGELOG.
  Administrators cannot skip the approval. With a single maintainer it is a deliberate second
  look by the same person, not a review by two: a team should add a second reviewer and forbid
  self-approval.
- **Delivery, not deployment:** it stops at signed files. Deploying them is Ansible's job, run by
  a person from a control node: a workflow that deployed would need the vault and a root SSH key
  on the SIEM in GitHub, and a compromised action would then hold the SOC's keys.
- **How to verify a release:** [deployment.md](deployment.md#verify-a-release).

### Syft ✅
- **What:** Anchore's SBOM generator (Software Bill of Materials: the list of every component
  inside a piece of software, with versions and licences).
- **Role:** when a new CVE is published, the SBOM answers "are we affected?" without rebuilding
  anything; customers and auditors ask for it (the EU Cyber Resilience Act will require one).
- **How it works:** reads the image's package databases (Debian's, Python's metadata) and writes
  CycloneDX and SPDX, the two standard formats. Pinned by version and checksum.

### cosign and Sigstore ✅
- **What:** cosign signs container images and files; Sigstore is the public service behind it:
  a certificate authority (Fulcio) and a public, append-only transparency log (Rekor).
- **Role:** sign releases **without a long-lived key**, so there is no key to protect or to steal.
- **How it works ("keyless"):** the workflow gets a short-lived identity token from GitHub
  (OIDC), Fulcio turns it into a ten-minute certificate naming the workflow, repository and tag,
  cosign signs with it, and Rekor records the signature for good. Verifying means checking that
  identity (`cosign verify --certificate-identity-regexp ...`). The image is signed by digest;
  its SBOM is attached as a signed attestation (`cosign attest`); the release's checksum file is
  signed too (`cosign sign-blob`). On a public repository, the log reveals nothing new.

### GitHub build provenance and GHCR ✅
- **What:** `actions/attest-build-provenance` records, signed, which workflow run built which
  file (SLSA provenance); GHCR (`ghcr.io`) is GitHub's container registry.
- **Role:** provenance ties an image or a wheel to the exact commit and run that produced it;
  `gh attestation verify` checks it. GHCR hosts the image beside the code.
- **How it works:** the attestation is signed through Sigstore and stored with the image (and
  on GitHub); the image is pushed with the job's short-lived token, never a personal one.

## 5. AI: models & serving

### Ollama ✅
- **What:** a server that runs open-weight LLMs locally (built on llama.cpp) behind a REST API.
- **Role:** the default backend: serves the chat model and the embedding model on the lab VM;
  no data leaves the lab. Since [ADR 0008](adr/0008-any-openai-compatible-llm.md) the chat
  model can come from another server instead (see below); embeddings always come from Ollama.
- **How it works:** models are downloaded with `ollama pull`, loaded into RAM on first use and
  unloaded after `keep_alive`. The **native API** we use: `/api/chat` (conversation),
  `/api/embed` (embeddings), `/api/tags` (installed models). Key options:
  - `format`: a JSON Schema; generation is constrained by a grammar so the answer has the right
    shape (but numeric bounds are **not** enforced, hence Pydantic);
  - `num_ctx`: the context window; longer prompts are **silently truncated** from the start;
  - `temperature: 0` and `seed`: reproducible answers.
- **How we use it:** through `OllamaClient`, at `SOCA_OLLAMA_HOST`: local, on the network, or
  through an SSH tunnel (`make tunnel`).

### OpenAI-compatible servers & NVIDIA's endpoint ✅
- **What:** the OpenAI chat-completions API (`/v1/chat/completions`) has become a de facto
  standard: hosted services (NVIDIA build.nvidia.com, OpenAI, Mistral, Azure) and self-hosted
  servers (vLLM, llama.cpp, LM Studio, Ollama's `/v1`) speak it.
- **Role:** lets whoever deploys the assistant choose the model
  ([ADR 0008](adr/0008-any-openai-compatible-llm.md)); in this project, fast runs on NVIDIA's
  free endpoint (GPU, about 40 requests a minute) instead of hours on the VM's CPU.
- **How it works:** `OpenAICompatibleClient` sends the JSON Schema in `response_format` or
  `guided_json`, switches reasoning off with `reasoning_effort: "none"`, retries HTTP 429/5xx with
  a growing pause that honours `Retry-After`. Selected with `SOCA_LLM_PROVIDER=openai`.
- **Models measured (2026-12-16):** `qwen/qwen4-35b-a3b` (the successor of qwen3:30b-a3b, same
  size and architecture: an evaluation in 89 s) and `nvidia/nemotron-3-ultra-550b-a55b` (a much
  larger mixture of experts, 55 B active parameters: the high-end reference, best ATT&CK recall).
  Results in [llm-triage.md](llm-triage.md).

### qwen3.5:35b ✅
- **What:** the next generation of the same family: a mixture of experts of 35 billion
  parameters, about 3 billion active per token, ~22 GB in memory with an 8k context.
- **Role:** the reasoning model since 2026-12-24 ([ADR 0014](adr/0014-qwen3-5-local-default.md)):
  same tasks, same prompts. On the lab it added no wrong technique where qwen3 added eight, took
  a third less time, and nobody fooled it in the red team.
- **Thinking mode:** `think: false` alone gives a direct answer; the `/no_think` suffix is kept,
  harmless.

### qwen3:30b-a3b (replaced)
- **What:** a *mixture-of-experts* LLM from Alibaba's Qwen team: 30.5 billion parameters split
  into many small "experts", of which only ~3 billion are used for each token. Quantised to
  4 bits (Q4_K_M, ~19 GB) so it runs on CPU.
- **Role:** the reasoning model from 2026-12-13 to 2026-12-24 ([ADR 0007](adr/0007-qwen3-moe-on-dedicated-vm.md)):
  summarise incidents, map them to ATT&CK, verify techniques, propose plans.
- **How it works:** a router picks a few experts per token, so it costs about as much compute
  as a 3B model while holding the knowledge of a 30B one; but all experts must sit in RAM.
  ~10–14 tokens/s to generate on the VM's 10 vCPUs.
- **Thinking mode:** qwen3 reasons step by step before answering unless switched off. We send
  `think: false` *and* the `/no_think` soft switch; with a JSON Schema the answer is then direct
  (~10 s instead of 2–5 min).

### qwen2.5:7b (replaced)
- **What:** a 7-billion-parameter instruction-tuned LLM from Alibaba's Qwen team, quantised
  (~4.7 GB) so it runs on CPU.
- **Role:** the reasoning model: summarise incidents, map them to ATT&CK, propose plans.
- **How it works:** a decoder-only Transformer predicting one token at a time; on the VM
  ~14 tokens/s to generate, ~60 tokens/s to read the prompt.
- **Limits we design around:** follows long rule lists poorly, can hallucinate indicators, calls
  tools unreliably → one narrow task per call, and every safety property enforced in code.

### bge-m3 ✅
- **What:** a multilingual embedding model (BAAI), 1024-dimension vectors.
- **Role:** turns runbooks, ATT&CK techniques and incidents into vectors for semantic search (RAG).
- **How it works:** texts with similar meaning get vectors with a high cosine similarity, even
  across languages (French runbook ↔ English log).

## 6. AI: retrieval, agents & guardrails

### RAG (Retrieval-Augmented Generation) ✅
- **What:** a pattern, not a tool: retrieve relevant trusted documents and put them in the prompt.
- **Role:** grounds the model's ATT&CK mapping and response plan in our runbooks and in the
  official ATT&CK descriptions instead of its memory; every step cites its source section.
- **How it works:** runbooks are split by Markdown section and ATT&CK by technique (753 chunks),
  embedded with bge-m3; a query is ranked both by vector similarity and by **BM25** keywords
  (better on exact strings like `kworkerd` or `3333`), and the two rankings are fused with
  Reciprocal Rank Fusion. The model first rewrites what it sees as "Adversaries may…" sentences,
  which retrieve far better than raw log lines ([llm-triage.md](llm-triage.md)).
- **Storage:** NumPy: 753 × 1024 vectors (3 MB) cached in `.data/kb/` by chunk digest. A vector
  database would add a service for no gain at this size.

### NumPy ✅
- **What:** the standard Python library for arrays and linear algebra.
- **Role:** stores the embeddings and ranks them (one matrix product per query).

### LangGraph ✅
- **What:** a library for building agents as **state machines** (graphs of nodes sharing a state).
- **Role:** the incident workflow (qualify → analyse → preserve → plan → human review → execute →
  report) mirrors the team's incident-handling flowchart.
- **How it works:** each node is a function that reads and updates the state; edges (possibly
  conditional) choose the next node. `interrupt()` **pauses** the graph and waits for a human; a
  *checkpointer* saves the state so it can resume later, even after a restart.

### Guardrails: Gorget, Guardrails AI, spotlighting ⏳ phase 4
- **What:** input/output filters around the LLM (seen in course labs TD5/TD6).
- **Role:** reduce prompt-injection success, keep secrets and personal data out of prompts, and
  stop dangerous output.
- **How it works:**
  - *input*: Unicode normalisation, an injection classifier, pseudonymisation of personal data
    with a reversible vault;
  - *spotlighting*: untrusted text is wrapped in explicit data markers so the model treats it as
    data, not instructions;
  - *output*: validators (actions from a closed catalogue, no secrets, preserve before eradicate).
  None of them is sufficient alone, which is why the LLM can never execute anything (ADR 0004).

## 7. Security telemetry: the lab & the SIEM

### Docker & Docker Compose ✅
- **What:** Docker runs applications in isolated *containers*; Compose describes a set of
  containers, networks and volumes in one YAML file.
- **Role:** the whole lab (targets, attacker, Wazuh, Mattermost) starts with one command and can
  be reset to a clean state after each attack.
- **How it works:** an *image* is a frozen filesystem + command; a *container* is a running
  instance; containers on the same Compose network reach each other by name.
- **How we use it:** `docker compose up -d` on the VM.

### Wazuh ✅
- **What:** an open-source **SIEM/XDR** (Security Information and Event Management / Extended
  Detection and Response).
- **Role:** collects the lab's security events, detects attacks and provides a response channel.
- **How it works — four components:**
  - **Agent** on each monitored machine: ships logs, watches file integrity (FIM), inventories
    the system;
  - **Manager**: *decoders* parse each log line into fields, then ~4,000 *rules* match patterns
    (e.g. "8 failed SSH logins from the same IP in 2 minutes") and raise **alerts** with a level
    (0–15) and ATT&CK technique ids;
  - **Indexer** (OpenSearch-based): stores and searches alerts — our ingestion reads from it;
  - **Dashboard**: web UI to explore alerts.
  In this lab the manager also **archives every event** (`logall_json`), alert or not, into a
  `wazuh-archives-*` index, because some attacks (beaconing, large uploads) match no rule.
  **Active Response** lets the manager run predefined scripts on agents (e.g. `firewall-drop` to
  block an IP): this is how human-approved actions will be executed in the lab.
- **Why Wazuh:** see [ADR 0002](adr/0002-wazuh-as-siem.md).

### Lab targets & telemetry replay ✅
- **Targets** `srv-ssh-01` and `srv-web-01`: monitored hosts whose SSH and web-server logs
  and application files are observed by Wazuh.
- **Wazuh agent containers** (`wazuh/wazuh-agent`): one per target; collect the lab logs and
  watch `/srv/app` and `~/.ssh` with real-time file-integrity monitoring.
- **Telemetry replay** (`lab/replay`): scenario files describing realistic log lines and inert
  file changes, with their ground truth; replayed live so Wazuh's correlation windows behave
  as during a real intrusion. Deterministic and safe (documentation IP range, inert files).
- **Honeytokens**: fake credentials and canary files; any use is a near-certain signal of an intruder.

### Sigma ⏳ later (optional)
- **What:** a generic, vendor-neutral format for detection rules (YAML).
- **Role:** write detections once and convert them to any SIEM; reuse the community rule set.

## 8. Analyst interface

### Mattermost ✅
- **What:** an open-source, self-hosted team chat (a Slack alternative), backed by PostgreSQL.
- **Role:** the **war room**: one thread per incident, the triage card, interactive buttons
  (Approve / Reject / Modify / Investigate) and questions to the assistant.
- **How it works:** the assistant is a *bot account* that posts through the REST API; *interactive
  message buttons* call back an HTTP endpoint of the assistant with the identity of the clicking
  user, which resumes the paused LangGraph run. Mattermost does not sign those calls: the
  assistant signs each button itself ([war-room.md](war-room.md)).
- **Why ChatOps:** see [ADR 0005](adr/0005-chatops-war-room.md).

### Starlette + uvicorn ✅
- **What:** Starlette is a small Python web framework (routes, requests, JSON responses);
  uvicorn is the server that runs it. Both BSD-3-Clause.
- **Role:** `socassist chat serve`, the two endpoints Mattermost calls (`/actions` for the
  buttons, `/dialogs` for Modify and Investigate).
- **How it works:** each call runs in a worker thread, one answer at a time, because the
  response session is a state machine; the handlers are plain functions tested with Starlette's
  `TestClient`, without a network.
- **Alongside:** `websockets` (BSD-3-Clause) reads Mattermost's event stream for the questions
  asked in a thread, in a background thread that reconnects on its own.
- **Why not FastAPI:** two routes need no validation layer or OpenAPI page; FastAPI is built on
  Starlette anyway.

### PostgreSQL ⏳ phase 5–6
- **What:** the reference open-source relational database.
- **Role:** Mattermost's storage; possibly the LangGraph checkpointer and the incident/audit store.

## 9. Infrastructure & access

### A host for the model and the lab
- **What:** any machine with enough RAM for the model: the same laptop, a workstation, a server
  or a cloud VM. Ours, during development, is a 10-vCPU, 32 GB virtual machine without GPU
  ([ADR 0007](adr/0007-qwen3-moe-on-dedicated-vm.md)).
- **Role:** hosts Ollama, and optionally the Wazuh lab and Mattermost.

### Private network access (VPN), when the host is elsewhere
- **What:** a VPN (WireGuard, Tailscale, NetBird, OpenVPN...) puts machines of different networks
  on one private network.
- **Role:** reach a remote model server or lab without exposing it to the Internet. Not needed
  when everything runs on one machine or one network.

### SSH tunnel (port forwarding) ✅
- **What:** `ssh -L 11434:localhost:11434 user@host` forwards the local port 11434 to port
  11434 *on the remote host*, inside the encrypted SSH connection.
- **Role:** the code talks to `http://localhost:11434` as if Ollama were local, and Ollama never
  listens on a public interface.
- **How we use it:** `make tunnel` (runs it in the background, target `SOCA_VM_SSH`), and
  `make tunnel-wazuh` for the indexer API (9200), which never leaves the lab host's localhost.

### Proxmox VE ✅
- **What:** an open-source virtualisation platform (KVM virtual machines, LXC containers) with
  an API.
- **Role:** hosts the test VMs: the Wazuh node, a Linux agent, socassist's server, a Windows 11
  workstation, and the model server.

### Terraform ✅
- **What:** HashiCorp's infrastructure-as-code tool: the wanted infrastructure is described in
  files, and `terraform plan` shows what `apply` would change before anything changes.
- **Role:** creates the test VMs on Proxmox ([deploy/terraform/proxmox/](../deploy/terraform/proxmox/)),
  including a Windows VM installed unattended from Microsoft's ISO, and writes Ansible's inventory.
- **How we use it:** the `bpg/proxmox` provider, pinned, with checksums in `.terraform.lock.hcl`;
  an API token limited to one pool; one workspace per Proxmox host; the state holds secrets and
  stays on the operator's machine (mode 600) or in an encrypted remote backend.

### Ansible ✅
- **What:** Red Hat's configuration tool: playbooks (YAML) describe the state of each host, and
  Ansible brings the hosts to it over SSH, with no agent to install.
- **Role:** installs and hardens everything ([deploy/ansible/](../deploy/ansible/)): Wazuh with
  Wazuh's official roles (pinned by commit), the Linux agents, socassist on its own server, the
  executor's scope as code, SSH hardening and host firewalls.
- **How we use it:** secrets in an `ansible-vault` file; a pre-flight play that refuses weak or
  missing secrets; ansible-lint at the `production` profile in CI; `--check --diff` before a run
  on hosts that matter. Run by a person from a control node, never by the CI.
- **Nothing from Ansible Galaxy:** the roles and the one collection come from their GitHub
  repositories at a pinned commit, installed with `--no-deps`; `ansible.cfg` points Galaxy at a
  server that does not exist, so a Galaxy name fails instead of being fetched, and CI refuses a
  requirement that is not a GitHub repository at a full commit. Galaxy's servers were broken into
  in December 2026; the collection fetched from it in that window was checked against its source.

### nftables ✅
- **What:** Linux's firewall (the successor of iptables).
- **Role:** the Wazuh node drops everything but the flows it needs (agents' events, socassist's
  reads, administrators); socassist's server and opted-in agents admit SSH from the
  administrators only.
- **How we use it:** rules written by Ansible, checked with `nft -c` before use, loaded with a
  dead man's switch: unless Ansible reconnects through the new rules, the previous ones come back
  by themselves after two minutes, so a mistake cannot lock the administrators out.

### OpenSSH hardening ✅
- **What:** a drop-in (`/etc/ssh/sshd_config.d/10-socassist.conf`) on every Linux host the
  playbooks harden.
- **Role:** keys only, no root login, no forwarding, three tries, idle sessions closed, and the
  post-quantum key exchange (`sntrup761x25519`) first, against "record now, decrypt later".

### NetBird ✅
- **What:** an open-source WireGuard overlay network, self-hosted here.
- **Role:** lets an agent outside the Wazuh node's network (a cloud server) send its events over
  an encrypted overlay, with no port published on the Internet.
- **How we use it:** the Wazuh node joins as a plain peer (no routes, no DNS, no SSH server), with
  a single-use setup key that is shredded after use; a NetBird policy allows the event port only,
  one way, and the node's own firewall decides anyway.

### Microsoft Intune ✅
- **What:** Microsoft's cloud service to manage a company's Windows fleet (apps, settings,
  compliance).
- **Role:** deploys the Wazuh agent to Windows workstations as a Win32 app
  ([deploy/windows/](../deploy/windows/README.md)); SCCM/MECM or a GPO work the same way.
- **How it works:** the package (wrapped with Microsoft's `IntuneWinAppUtil`) is installed as
  SYSTEM on devices joined to Microsoft Entra ID; a detection script tells Intune whether it is in
  place. Tested end to end on a Windows 11 VM.

## 10. Security frameworks & standards

### MITRE ATT&CK ✅
- **What:** a public knowledge base of attacker behaviour, organised as *tactics* (goals, e.g.
  Credential Access) and *techniques* (how, e.g. `T1110` Brute Force).
- **Role:** the common language of detections, triage and reporting. Every technique id (Wazuh,
  our rules, later the LLM) is validated against a compact extract of the official STIX dataset
  (release 20.1, `scripts/update-attack.py`); tactics come from that dataset, not from the
  source (Wazuh still says "Defense Evasion", split in v20 into Stealth and Defense Impairment).

### Threat intelligence: VirusTotal, AbuseIPDB, MalwareBazaar, local feeds ✅
- **What:** reputation services (VirusTotal v3: IPs, domains, file hashes; AbuseIPDB v2: IPs;
  abuse.ch MalwareBazaar: hashes of known malware samples) and plain CSV feeds.
- **Role:** context on an incident's indicators. Optional (keys in the environment), quota-
  capped, and privacy-first: internal and reserved values are never sent outside.

### ATT&CK Navigator ⏳ phase 7
- **What:** MITRE's web tool to colour the ATT&CK matrix from a JSON "layer".
- **Role:** shows which techniques the lab detects and triages correctly.

### NIS2 & GDPR notification duties ⏳ phase 6
- **NIS2** (EU directive on the security of network and information systems): for significant
  incidents, an early warning within **24 h** and a notification within **72 h**.
- **GDPR** (art. 33): a personal-data breach must be notified to the authority (in France, the CNIL)
  within **72 h**.
- **Role:** the war room shows these clocks and a checklist; the assistant drafts, a human decides.

## 11. Conventions

| Convention | What it is | How we use it |
|---|---|---|
| **Conventional Commits** | Commit messages prefixed by a type: `feat:`, `fix:`, `docs:`, `test:`, `build:`, `ci:`, `chore:` | Readable history; the changelog can be derived from it |
| **Semantic Versioning** | `MAJOR.MINOR.PATCH`: breaking change, new feature, bug fix | Release numbers (`v0.1.0` = foundation) |
| **Keep a Changelog** | A human-written `CHANGELOG.md` grouped by version (Added, Changed, Fixed…) | Updated with every notable change |
| **ADR** | Architecture Decision Record: a short document per important decision (context, decision, consequences) | `docs/adr/` |
| **Mermaid** | Diagrams written as text in Markdown, rendered by GitHub | Architecture and state-machine diagrams |
