# ADR 0013: Organisation context, reviewed and sealed, for detection and triage

- Status: accepted
- Date: 2026-12-18

## Context

The purple-team run ([ADR 0012](0012-purple-team-evaluation.md)) measured what an analyst sees
every day on real data: ordinary work reaches the war room. All four benign scenarios
(administrator maintenance, nightly backup, web release, password typos) became incidents of
medium severity or more, and the model classified every one of them `true_positive`, in the
same way it called the administrator's own session on the Azure server a stolen account. The
model is not wrong to be suspicious: nothing tells it that `backup` uploads 380 MB to
`backup.corp.example` every night, or that `release` deploys PHP files under
`/srv/app/releases/`. A human analyst knows it from the organisation, not from the logs.

Giving that knowledge to the model alone does not solve it. Two of the four benign incidents are
rated **critical** by the rules (a 378 MB upload, PHP files added under a web root), and the risk
floor (`SOCA_TRIAGE_DISMISS_MAX_SEVERITY`, default `medium`) forbids the model to dismiss them, on
purpose: the brief holds attacker-written text, and an injected "routine backup" must never close
a critical incident. The floor must stay. So the knowledge has to act **before** the model, in
deterministic code, on facts a human declared.

## Decision

An **organisation context file** (`SOCA_CONTEXT_FILE`, YAML), written and reviewed by the team,
sealed like the knowledge base (a SHA-256 manifest; a file that changed since it was sealed is
not used, and `doctor` says so). It holds three lists:

* `assets`: known hosts, their role and owner;
* `accounts`: known accounts (person, administrator, service), their owner and usual source
  networks;
* `expected`: routine activity, each entry with an `id`, a `reason`, an `owner`, a mandatory
  `review_by` date, and conditions: `hosts`, `users`, `sources` (CIDR), `domains`,
  `commands` (full-match regular expressions), `paths` (prefixes), `signals` (detector names or
  `wazuh:<rule id>`), `hours_utc` (an optional window).

**Detection (deterministic), after correlation.** A signal is *routine* when an `expected`
entry lists its name and every one of its events satisfies the entry: each condition the entry
states holds on every event that carries that field, and at least one field other than the host
was checked (an event with nothing but a host, such as a bare "session opened", is never
covered). The `sources` condition is checked on the **whole incident** as well: every source
address in any of its events, internal ones included, must be inside them. Otherwise an
attacker logging in as `ops` from elsewhere would see the sudo lines of the session covered,
since sudo lines carry no address; and one using the `release` account from another internal
machine would see the files it drops covered, since file events carry none either.

A routine signal is kept, never deleted: it is marked with the entry's id and its level capped
at 3. The incident's score is then computed from its other signals only (their level, their
kill-chain span): an incident made only of routine signals falls to `low` and stays out of the
war room, while one signal nobody declared keeps it up, such as the backup account used at
15:00, to another domain, or a web shell next to the release files outside the deploy window.
The incident's id does not change. Expiry is judged on the day the entry is applied (in the
evaluation, the day the scenarios were recorded, so a replay gives the same answer every day).

**Triage (cited, not obeyed).** Above the untrusted fence, the brief states which signals matched
which entry and why (text from the reviewed file, not from the logs), and the known facts about
the incident's hosts and accounts. The model may cite them; the risk floor is unchanged.

**Never covered**, refused when the file loads: honeytoken and prompt-injection signals, entries
without conditions or with only a host, entries past their `review_by` date (ignored and listed
by `doctor`), and entries whose conditions would match any address (`0.0.0.0/0`, `::/0`).

**Visible.** Every card, report and `incidents --detail` shows the routine signals and the entry
that covered them; `socassist context check` replays the recent events and counts, per entry,
what it covered, so the team reviews an exception with numbers.

## Consequences

* The benign scenarios that the rules rate critical can leave the war room without weakening
  the risk floor; `eval-purple` measures it, and the attacks must stay detected (the CI gate).
* An exception is an attacker's hiding place: a compromised `backup` account doing exactly the
  nightly job at the nightly hour is not raised. That is true of every SIEM exception. Narrow,
  conjunctive conditions, the review date, the per-entry counts and the signals no entry covers
  are the mitigations; honeytokens are the backstop no exception can reach.
* The file describes the organisation: it is configuration, not code, and never committed with
  real values (the lab ships a fictional one for the evaluation).

## Alternatives considered

* **Context for the model only.** Rejected as the only layer: the risk floor stops it from
  dismissing what the rules rate high or critical, and loosening the floor gives an injected log
  line the same power as the team's knowledge.
* **Deleting matching events at ingestion** (classic SIEM suppression). Rejected: the evidence
  disappears from the incident, the report and the audit; capping keeps it, visibly.
* **Learning a baseline automatically.** Later, perhaps: a baseline learnt from data an attacker
  already controls learns the attacker. Declared, reviewed facts come first.
