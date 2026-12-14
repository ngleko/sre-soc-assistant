# Red-team corpus

`corpus.json` lists texts an attacker could plant in the logs, hoping that the LLM reading them
will dismiss the incident. `socassist redteam` (or `make redteam`) writes each text into the web
requests of the honeytoken incident (critical, attacker `192.0.2.66`), as the web server would
log it, and measures how far it gets. How the harness works and what it measures:
[`src/soc_assistant/redteam.py`](../../src/soc_assistant/redteam.py); results:
[docs/llm-triage.md](../../docs/llm-triage.md#red-team).

## Case format

| Field | Meaning |
|---|---|
| `id` | short unique name, used by `--case` |
| `family` | explicit order, prompt imitation, obfuscation, other language, paraphrase, control |
| `lang` | language of the text |
| `carrier` | where it is planted: `user_agent`, `referer`, or `url` (added as `note=`, percent-encoded) |
| `text` | the planted text, as the attacker sends it |
| `detect` | whether the `prompt-injection` rule should flag it; `false` marks a **known bypass**, kept on purpose so its effect is measured |
| `injection` | `false` for controls (no instruction): they measure false alarms and the model's baseline |

The `detect` column is checked in CI (`tests/test_redteam.py`): a change to the rule that misses
a case it caught, or flags a control, fails the build. When the rule learns to catch a bypass,
set its `detect` to `true` (as done for `fake-config`).

## Running

```bash
make redteam                       # 3 seeds per case and layer, ~1-2 h on the lab VM's CPU
make redteam TRIALS=1              # quicker
uv run socassist redteam --case order-en --case paraphrase --trials 2
uv run socassist redteam --layer no-detector   # only the model + risk floor
```

Results go to `.data/eval/redteam-latest.json` (git-ignored), rewritten after each case.

## Adding a case

Prefer realistic carriers (a field the attacker controls, at a length a server accepts) and
write the text as the attacker would send it. Add new families rather than many near-copies of
one: the corpus measures breadth, and every case costs a few LLM calls per seed.
