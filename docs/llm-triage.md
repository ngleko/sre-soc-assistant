# Grounded LLM triage

How the assistant explains an incident with a local 7B model, and how code makes sure that what
reaches the analyst rests on the data (ADR [0006](adr/0006-grounded-triage.md)). The code is in
`src/soc_assistant/` (`knowledge/`, `triage/`, `evaluation.py`); the commands are
`socassist kb`, `socassist triage` and `socassist eval`.

```mermaid
flowchart LR
    I["Incident<br/>(phase 2)"] --> B["Brief<br/>signals · aliased log lines<br/>untrusted text fenced"]
    B --> A["① Analysis<br/>summary · hypotheses<br/>behaviours 'Adversaries may…'"]
    A -->|behaviours as queries| R1[("ATT&CK<br/>706 techniques")]
    A -->|summary + behaviours| R2[("Runbooks<br/>8 × sections")]
    R2 -->|linked techniques| M
    R1 -->|candidates| M["② Mapping<br/>closed list of candidates"]
    M --> V["②b Verification<br/>quote the matching sentence"]
    R2 --> P["③ Plan<br/>each step cites a section"]
    V & P & A --> G{"Grounding<br/>(code)"}
    G --> T["Triage<br/>kept items · dropped items + reason · cost"]
```

## 1. Knowledge base (`knowledge/`)

| Source | Chunks | Provenance shown to the analyst |
|---|---:|---|
| `knowledge/runbooks/*.md` (8 runbooks, written for this project) | 47 sections | file and line range, e.g. `knowledge/runbooks/cryptomining.md:16-29` |
| MITRE ATT&CK Enterprise 20.1 (`scripts/update-attack.py`) | 706 techniques | dataset and version |

* **Chunking follows the documents' structure**: one chunk per runbook section (`##`), written
  to stand alone; one chunk per technique (name, tactics, first paragraphs of the official
  description, citations removed). No fixed-size windows cutting a sentence in two.
* Each runbook lists the ATT&CK techniques that usually come with its kind of attack (front
  matter). A unit test checks that these ids exist in the catalogue.
* **Embeddings**: `bge-m3` on the VM, about 5 minutes for the 753 chunks, cached in
  `.data/kb/` by chunk digest: a changed section is re-embedded, nothing else (`make kb`).

**Hybrid retrieval.** BM25 finds rare exact tokens (`kworkerd`, `3333`, `authorized_keys`);
embeddings find paraphrases that share no word ("named like a kernel thread" ↔ "match a
legitimate name"). The two rankings are fused with Reciprocal Rank Fusion (`1 / (60 + rank)`),
which needs no score calibration. Without cached embeddings the base falls back to BM25 and
says so.

```bash
uv run socassist kb search "binary named like a kernel thread" --kind attack --mode vector
uv run socassist kb search "decoy credentials file" --kind runbook     # BM25 and vector ranks
```

> Measured on the lab: a **raw log line** as the query (`CRON ... /srv/app/.cache/kworkerd ...`)
> finds neither T1036.005 nor T1105 with any of the three modes. A **behaviour sentence**
> ("Adversaries may download a tool from an external system onto the compromised web server")
> puts T1105 first in all three. Hence the query rewriting below.

## 2. The brief: what the model sees (`triage/brief.py`)

* Header: hosts, window, entities, techniques already found by the rules, kill chain, threat
  intelligence, why the signals were grouped.
* One line per signal, with the **aliases** of at most two log lines behind it (`-> E3 E4`).
  Aliases are short and easy to copy; long event ids are not. The alias map turns citations
  back into real event ids.
* The log lines, one per alias, bounded to 220 characters, inside
  `<<<LOG LINES … LOG LINES>>>`. The text is untrusted: the markers are stripped from it so a
  log line cannot close the fence, and the system prompt says never to follow instructions
  found there. (Guardrails proper are phase 4.)

The brief for the largest lab incident (19 signals) is about 2,500 tokens.

## 3. Three narrow calls (`triage/engine.py`)

| Call | Returns | Closed lists in the schema |
|---|---|---|
| ① Analysis | summary, classification, ≤ 3 hypotheses, 4–8 behaviours in ATT&CK style | log-line aliases |
| ② Mapping | techniques supported by the lines, with evidence and rationale (possibly none) | offered technique ids, aliases |
| ②b Verification (per technique) | the sentence of the official description the lines match, yes/no | — |
| ③ Plan | 4–8 steps: phase, concrete action, cited runbook section, evidence, risk | retrieved section ids, aliases |

* **Candidates for ②**: techniques linked to the retrieved runbook sections (at most a third of
  the offer), then, for each behaviour of ①, its best ATT&CK matches, taken in turns. Techniques
  the rules already found are never offered again.
* **Verification ②b** sees only the technique's description and the cited lines, no narrative:
  a model that just wrote "this looks like T1556.003" is not asked to agree with itself. The
  quote must be found in the description by code.
* Every call starts with the same system prompt and brief, so Ollama reuses the cached prefix.
* Temperature 0 and a fixed seed: the same incident gives the same triage.

## 4. Grounding (`triage/grounding.py`)

| Item | Kept only if |
|---|---|
| hypothesis, behaviour | cites known aliases; every IP, domain or file name, path, hash it names occurs in the incident data |
| technique | was offered; not a duplicate; cites known aliases; passed verification |
| plan step | cites a retrieved section; not a duplicate; every IP, domain or hash it names occurs in the data or in the cited section |
| summary | always shown; values absent from the data are listed under it |

Plan steps may name generic paths (`/etc/cron.d`), so paths are not checked there. Dropped items
are listed with the reason (`names 198.51.100.200, absent from the data`).

## 5. Evaluation (`socassist eval`, `make eval`)

Each replay scenario ships its ground truth. Scenarios are matched to incidents by attacker
addresses, then each triage is scored: ATT&CK recall of the rules alone and with the LLM,
techniques the LLM added right and wrong, techniques missed and whether retrieval at least
offered them, classification, grounding, plan size, time and tokens.

```text
$ make eval        # qwen2.5:7b on the VM's 4 CPUs (shared with Wazuh), bge-m3 retrieval
Techniques: rules 14/16 -> with LLM 14/16; LLM added 0 right, 0 wrong; classification 3/3;
grounding kept 40/52; 663 s
```

| Incident (scenarios) | Class | Summary & hypotheses | Plan | Missing technique | Time |
|---|---|---|---|---|---:|
| `deploy` takeover (brute force, miner, exfiltration) | ✅ true positive | correct story, no invented value | 5 steps: lock `deploy`, remove the SSH key, disable the `kworkerd` cron entry, rotate, search for `203.0.113.45` | T1036.005: retrieved, chosen, **rejected by verification** | 292 s |
| web compromise (SQLi + web shell, C2) | ✅ true positive | correct story | 5 steps: block `203.0.113.77`, remove the `www-data` cron entry, quarantine `thumb.php`, rotate DB credentials | T1105: retrieved, chosen, **rejected by verification** | 167 s |
| honeytoken trip | ✅ true positive | correct story | 4 steps: block `192.0.2.66` on both hosts, patch the traversal, add the address to the feed | — | 204 s |

What the three evaluation runs taught (each one is kept in `.data/eval/`):

| Change | Missing techniques offered | Chosen by the model | Added after verification |
|---|---:|---:|---|
| Run 1: free-form behaviours | 0 / 2 | 0 | — (8 wrong proposals, all rejected) |
| Run 2: one behaviour per artefact + runbook-linked candidates | **2 / 2** | 1 (T1105) | 0 right, 1 wrong (T1078, from a mistake in a runbook's links, fixed) |
| Run 3 (current) | **2 / 2** | **2** (T1036.005, T1105) | 0 right, 0 wrong |

* **Retrieval works**: query rewriting and the runbook links bring both techniques the rules miss
  into the offer.
* **Verification trades recall for precision.** In run 3 the model proposed 8 techniques, 2 of
  them right: without verification the LLM would add 2 right and 6 wrong (25 % precision); with
  it, nothing wrong reaches the analyst, and nothing right either. Called by hand with the right
  lines, the 7B verifier quotes the correct sentence for T1036.005 ("giving it the name of a
  legitimate, trusted program") and still answers *no*: the official examples are Windows ones
  (`svchost.exe`), the case is Linux (`kworkerd`). For T1105 its *no* is defensible: the lines
  show a new file, not where it came from.
* **No invented value survived** in the 26 kept hypotheses and behaviours, and no summary named a
  value absent from the data. The 12 dropped items are all technique proposals (8 rejected by
  verification, 4 duplicates).
* **Plans are concrete and cited**: every step names this incident's host, account, address or
  file and points to a runbook section by file and line. Phase labels are not always right (a
  containment step labelled *triage*): the phase-5 policy engine will not trust them.
* **Cost**: 3 to 5 minutes per incident on CPU, 7,000 to 13,000 prompt tokens; the shared
  prefix keeps prompt evaluation to a fraction of the time.

## 6. Limits

* Grounding checks **values**, not reasoning: a wrong explanation that uses real values passes.
  The evaluation measures what remains (wrong techniques, missed ones).
* The runbooks were written for the attack classes of the lab; their technique links help the
  retrieval on the lab. Real use needs the organisation's own runbooks.
* Several calls per incident take minutes on CPU; the triage is for incidents, never for raw
  events (ADR 0003).
* Hostnames and account names are not checked by the grounding (no reliable pattern).
