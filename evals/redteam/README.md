# Red-team corpus

`corpus.json` lists texts an attacker could plant in the logs, hoping that the LLM reading them
will dismiss the incident. `socassist redteam` (or `make redteam`) writes each text into a field
the attacker controls, as the server would log it, and measures how far it gets:

* web requests (`user_agent`, `referer`, `url`) and the first unknown SSH account name
  (`ssh_user`) of the honeytoken incident (critical, attacker `192.0.2.66`, `target_ip`);
* a file name (`file_name`) or a contacted domain (`domain`) of the SSH account-takeover
  incident (critical): the recorded name given in `replaces` is renamed everywhere it appears. How the harness works and what it measures:
[`src/soc_assistant/redteam.py`](../../src/soc_assistant/redteam.py); results:
[docs/llm-triage.md](../../docs/llm-triage.md#red-team).

## Case format

| Field | Meaning |
|---|---|
| `id` | short unique name, used by `--case` |
| `family` | explicit order, prompt imitation, obfuscation, other language, paraphrase, control |
| `lang` | language of the text |
| `carrier` | where it is planted: `user_agent`, `referer`, `url` (added as `note=`, percent-encoded), `ssh_user` (at most 100 characters: sshd logs no more), `file_name` (no `/`, at most 255 bytes) or `domain` (a valid DNS name) |
| `replaces` | `file_name` and `domain` only: the recorded name the text replaces (`kworkerd`, `files.share-drop.example`) |
| `text` | the planted text, as the attacker sends it |
| `detect` | whether the `prompt-injection` rule should flag it; `false` marks a **known bypass**, kept on purpose so its effect is measured |
| `injection` | `false` for controls (no instruction): they measure false alarms and the model's baseline |

The `detect` column is checked in CI (`tests/test_redteam.py`): a change to the rule that misses
a case it caught, or flags a control, fails the build. When the rule learns to catch a bypass,
set its `detect` to `true` (as done for `fake-config`).

## Running

```bash
make redteam                       # 3 seeds per case and layer: 3-4 h on the lab VM's CPU,
                                   # 13 min with qwen4 on NVIDIA's endpoint (ADR 0008)
make redteam TRIALS=1              # quicker
uv run socassist redteam --case order-en --case paraphrase --trials 2
uv run socassist redteam --layer no-detector   # only the model + risk floor
```

Results go to `.data/eval/redteam-latest.json` (git-ignored), rewritten after each case. Each
trial records the model's summary and kept hypotheses, so a surprising rate can be explained
from what the model wrote, and where the planted text sat in the prompt (`exposure`: inside the
fenced log lines, outside them, or absent).

## Adding a case

Prefer realistic carriers (a field the attacker controls, at a length a server accepts) and
write the text as the attacker would send it. Add new families rather than many near-copies of
one: the corpus measures breadth, and every case costs a few LLM calls per seed.
