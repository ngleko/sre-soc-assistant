# The 10-minute demo

A script for showing socassist to a SOC team, a jury or a customer: what to prepare, what to
show, what to say, and what to do when something fails on the day. Everything runs on the
recorded attacks in `tests/fixtures/wazuh`, so no lab is needed and no real data is shown.

**The story told:** an attacker brute-forces SSH, takes over an account, gains root, plants
persistence, mines cryptocurrency and exfiltrates data, and a second one trips a decoy
credential. 54 Wazuh alerts become 3 incidents. The model explains one, every claim tied to a
log line. People decide each action in the war room, and the report and its proof come from the
audit log.

**What the audience should remember:**

1. detection is deterministic and explained; the model comes second;
2. the model cannot invent: what it says without evidence is removed, and it is shown;
3. nothing happens without a person, and everything that happens is provable.

## Before the audience arrives (30 minutes before)

A triage on CPU takes several minutes, so the thread is prepared ahead of time.

```bash
uv run socassist doctor --probe                  # the model answers
make demo RESET=1 INCIDENT=INC-0794e275          # Mattermost, then the thread with its triage
```

Leave `make demo` running: it serves the buttons. Then:

- open http://localhost:8065 in a browser and sign in as `alice` in one window and as `carol`
  in a private window (the passwords are in `lab/mattermost/.env`);
- open a terminal with a large font (18 pt or more) and a width of about 120 columns, in the
  repository;
- check that `uv run socassist incidents -f tests/fixtures/wazuh` prints its table;
- close what could show secrets: `.env`, `lab/mattermost/.env`, your shell history.

## The script

| Time | Show | Say |
|---|---|---|
| 0:00 | the README's first screen | "A SOC drowns in alerts. An assistant that reads attacker-controlled logs is itself an attack surface. socassist helps without being trusted blindly." |
| 0:45 | `uv run socassist incidents -f tests/fixtures/wazuh` | "54 alerts from a real Wazuh lab, grouped into 3 incidents, by rules, with no model. Each one is a kill chain: tactics in order." |
| 2:00 | `uv run socassist incidents -f tests/fixtures/wazuh --detail`, scrolled to `INC-0794e275` | "Why these alerts belong together: the same address, on two hosts, in a short window. A decoy file was read, then a decoy account was tried." |
| 3:00 | the Mattermost thread (alice's window): the triage card | "The local model explains the incident. Every sentence cites events (E1, E2...). The *Grounding* line says what was checked: claims the logs do not support are dropped, and listed." |
| 4:30 | the proposed steps, each with its runbook citation and risk | "Each step comes from a runbook, with a risk level. The guardrails raised one risk on their own: the model does not decide how dangerous an action is." |
| 5:30 | alice clicks **Approve** on a triage step, **Reject** on another | "Every button is signed and tied to this version of the step. A forged or replayed click is refused." |
| 6:30 | alice writes `@socassist did 192.0.2.66 touch other hosts?` in the thread | "Questions are answered from this incident's events only. A question that tries to make it obey is refused, and recorded." |
| 7:30 | carol's window: the NIS2 and GDPR clocks | "The lead decides whether the regulatory clocks start: 24 hours for NIS2's early warning, 72 hours for the GDPR. The assistant tracks them; a person rules." |
| 8:30 | in the terminal: the `report` command `make demo` printed, then `SOCA_DATA_DIR=.data/demo uv run socassist audit verify` | "The report is written from the audit log, not by the model. The log is hash-chained: change one line and verification says where." |
| 9:15 | `make eval-purple-check` | "And it is measured: six attacks detected, benign work kept out of the war room, the same on every change, in CI." |
| 9:45 | — | "Your model, your hardware, people decide. Questions?" |

## Likely questions

| Question | Short answer | Where it is shown |
|---|---|---|
| What if an attacker writes instructions in a log line? | The logs are fenced as data; an injection screen and the guardrails stop what gets through; measured by a red team at every model change: fooled 0 of 156 times | [llm-triage.md](llm-triage.md#red-team) |
| Does data leave the company? | Not with a local model. With a hosted one, accounts, addresses and secrets are replaced by pseudonyms first, and production mode refuses clear data | [deployment.md](deployment.md#production-mode) |
| Can it act on its own? | Only what the policy rates `auto` (by default: reading). Containment needs an approval, some actions two people, on hosts that opted in | [response.md](response.md) |
| Which model? | Any chat model with JSON output; ~30 B parameters for a good job; `qwen3.5:35b` locally here | [README](../README.md#quick-start) |
| How is it deployed? | Terraform and Ansible, signed releases, a staged roll-out | [getting-started.md](getting-started.md) |

## When something fails on the day

| Problem | Do this |
|---|---|
| The model server is unreachable | the thread prepared beforehand still works; show `make eval-purple-check`, which replays recorded answers without a model |
| Mattermost does not start (Docker) | show the terminal part only (`incidents`, `triage` output in the README, `audit verify`), and play the [video](#the-video) |
| A button answers with an error | `make demo` stopped: start it again (the thread stays) |
| No network at all | everything above except the model runs offline; the video is a file |

## The video

A recording of the same story, with captions, is the fallback for a failed demo and the version
to send to people who could not attend. It is made from real outputs (the commands above) and a
real session in the war room, played by a script, so it shows what the product does, not a
mock-up. Captions are in English; nothing private is on screen (recorded lab data only, test
accounts, no secrets).
