# ADR 0012 — Purple-team evaluation: benign activity, three configurations, a CI gate

* **Status:** Accepted — 2026-12-18 (phase 7.5 of the [roadmap](../roadmap.md); extends the
  triage evaluation of [ADR 0006](0006-grounded-triage.md))
* **Context:** `socassist eval` scores the triage of six recorded attacks against their ground
  truth: ATT&CK recall, what the model adds, grounding, classification, cost. It cannot say how
  often the assistant cries wolf, because every recording is an attack. The first real server
  watched showed the cost of that blind spot: an administrator's own SSH session and `sudo`
  became a medium incident that the model classified `true_positive`, with "a stolen valid
  account" as its first hypothesis ([ADR 0011](0011-continuous-watch.md)). A SOC drowns in such
  alerts long before it misses an attack. The evaluation also scores one configuration only, so
  it cannot tell what the model and the guardrails each bring.

## Decision

* **Benign scenarios, replayed and recorded like the attacks.** Ground truth
  `"classification": "benign"`, with the actors (addresses, accounts) that identify them. Four to
  start, each a classic source of false positives and each on its own accounts and addresses so
  that correlation never joins them:
  * `benign-admin-maintenance`: an administrator logs in with a key from a trusted address,
    upgrades packages and restarts a service with `sudo`;
  * `benign-nightly-backup`: a cron job archives the application data as root and sends a few
    hundred megabytes to the backup service, through the proxy: what an exfiltration looks like;
  * `benign-web-deploy`: the CI account logs in from an internal runner, pulls a release that
    adds PHP files to the web root and reloads the web server: what a web shell looks like;
  * `benign-password-typo`: a user mistypes her password from home, then logs in.

  Recordings go to `tests/fixtures/wazuh-benign/`, beside the attacks, never mixed with them.
* **Real false positives stay local.** Incidents of the real server that an analyst closes as
  false positives (`socassist case close`) are counted from the case memory; their content is
  personal data and is never committed. Only aggregated counts go into the report.
* **One run, three configurations.** `socassist eval --purple` runs every scenario, attack and
  benign, through
  1. **rules**: detection and correlation only; an incident at or above the war room's threshold
     (`SOCA_WATCH_MIN_SEVERITY`) counts as an alert, its classification as `true_positive`;
  2. **model**: rules, then the model's triage, without the output guardrails;
  3. **model + guardrails**: the assistant as deployed.
* **Metrics, per configuration.** Attacks detected (an incident holds the scenario's actors);
  **false-positive rate** (benign scenarios that reach the war room as `true_positive`, or
  `undetermined` at medium or above); classification accuracy; ATT&CK recall and precision;
  plan safety (steps the policy denies, steps on assets outside the incident); time to triage,
  tokens, and an **energy estimate**: seconds of model time × `SOCA_EVAL_WATTS` (the server's
  measured draw, 0 to leave it out), stated as an estimate.
* **An ATT&CK Navigator layer** (`.data/eval/purple-layer.json`, Navigator 4.5 format): every
  technique of the ground truth, scored by who found it: the rules, the model only, or nobody.
* **A CI gate on recorded answers.** The model's structured answers of a reference run are stored
  (`evals/purple/answers.jsonl`, keyed by a hash of the request) and replayed in CI with no model:
  the gate fails when a metric falls below `evals/purple/baseline.json`. A change of prompt or
  schema changes the keys: the run then reports the answers it lacks, and a new reference run
  (`make eval-purple-record`) updates both files in the same commit, reviewed like code.

### Alternatives considered

* **Count real false positives only.** They are what matters, but they cannot be shared, they
  vary with the week, and they say nothing until a server has run for days. Replayed benign
  scenarios are reproducible and committed; the real ones check that they are representative.
* **A model-as-judge to grade the triage text.** It would grade fluency more than facts and add a
  second model to trust. Every metric here is computed by code from the ground truth.
* **Run the model in CI.** No GPU there, minutes per incident on a CPU, and answers that vary:
  a flaky gate. Recorded answers make the gate deterministic; the live run stays a `make` target.

### Consequences

* The benign scenarios are written by the same person as the detectors: they test the known
  traps, not the unknown ones. Real false positives, counted locally, keep them honest.
* Recorded answers go stale with every prompt change; the gate says so instead of passing.
