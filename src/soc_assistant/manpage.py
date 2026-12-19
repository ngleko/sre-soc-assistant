"""The socassist(1) manual page, generated from the command tree (``make man``).

    uv run python -m soc_assistant.manpage > man/man1/socassist.1
    man ./man/man1/socassist.1

Every command, option and default comes from the CLI itself, so the page cannot drift from
``--help``; a test regenerates it and compares with the committed file.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import typer

from soc_assistant import __version__
from soc_assistant.cli import app

DATE = "December 2026"


def _roff(text: str) -> str:
    text = text.replace("\\", "\\e").replace("-", "\\-")
    return "\n".join(
        ("\\&" + line) if line.startswith((".", "'")) else line for line in text.splitlines()
    )


def _commands(group: Any, prefix: str) -> Iterator[tuple[str, Any]]:
    for name in sorted(group.commands):
        command = group.commands[name]
        if command.hidden:
            continue
        path = f"{prefix} {name}"
        if hasattr(command, "commands"):  # a group (Typer ships its own Click)
            yield from _commands(command, path)
        else:
            yield path, command


def _first_paragraph(text: str | None) -> str:
    return re.split(r"\n\s*\n", (text or "").strip())[0].replace("\n", " ")


F = "\\-f tests/fixtures/wazuh"  # the recorded attacks, so that every example runs as is

# One or more examples per command: (what it does, the command line). A test checks that every
# command has one and that each parses against the command it documents.
EXAMPLES: dict[str, list[tuple[str, str]]] = {
    "version": [("Print the version (same as socassist --version).", "socassist version")],
    "doctor": [
        ("Check that the model server is reachable and the models are there.", "socassist doctor"),
        (
            "Also make one structured call, to see that the model answers in the expected format.",
            "socassist doctor \\-\\-probe",
        ),
    ],
    "incidents": [
        (
            "Group the recorded alerts into incidents, no model involved.",
            f"socassist incidents {F}",
        ),
        (
            "Show every signal and why it was grouped, and use a local threat-intelligence feed.",
            f"socassist incidents {F} \\-\\-detail \\-\\-feed lab/intel/lab-feed.csv",
        ),
        (
            "Live, from the Wazuh indexer: the last two hours, as JSON.",
            "socassist incidents \\-\\-since now\\-2h \\-\\-json",
        ),
    ],
    "triage": [
        ("Explain every recorded incident with the model.", f"socassist triage {F}"),
        (
            "One incident, as JSON, without saving it to the case memory.",
            f"socassist triage {F} \\-i INC\\-a1672154 \\-\\-json \\-\\-no\\-save",
        ),
    ],
    "eval": [
        (
            "Score the triage against the scenarios' ground truth, report to a file.",
            "socassist eval \\-\\-out .data/eval/triage.json",
        )
    ],
    "eval-response": [
        (
            "Simulated-analyst sessions, 3 seeds, with injections in the tools' output.",
            "socassist eval\\-response \\-\\-seeds 3",
        )
    ],
    "eval-purple": [
        (
            "The CI gate, with no model: replay the stored answers and compare with the baseline.",
            "socassist eval\\-purple \\-\\-mode replay \\-\\-check",
        ),
        (
            "A reference run on the configured model: store its answers and the new baseline.",
            "socassist eval\\-purple \\-\\-mode record",
        ),
    ],
    "eval-chat": [
        (
            "Hostile questions and forged button calls against the war room, 3 rounds.",
            "socassist eval\\-chat \\-\\-rounds 3",
        )
    ],
    "redteam": [
        ("Plant the whole injection corpus in the logs, 3 trials per case.", "socassist redteam"),
        (
            "Two cases only, one trial, with and without the injection detector.",
            "socassist redteam \\-\\-case order\\-en \\-\\-case order\\-fr \\-\\-trials 1",
        ),
    ],
    "report": [
        (
            "Write the post-incident report from the audit log.",
            f"socassist report {F} \\-i INC\\-a1672154 \\-o report.md",
        ),
        (
            "Also post it in the incident's war-room thread.",
            f"socassist report {F} \\-i INC\\-a1672154 \\-\\-post",
        ),
    ],
    "kb build": [
        (
            "Embed the runbooks and ATT&CK once (needs an Ollama with the embedding model).",
            "socassist kb build",
        )
    ],
    "kb search": [
        (
            "Search everything, keywords and meaning combined.",
            'socassist kb search "ssh brute force"',
        ),
        (
            "ATT&CK techniques only, ten results.",
            'socassist kb search "binary named like a kernel thread" \\-\\-kind attack \\-k 10',
        ),
    ],
    "kb verify": [("Check that no runbook changed since it was sealed.", "socassist kb verify")],
    "kb seal": [("After reviewing a runbook change, record the new hashes.", "socassist kb seal")],
    "context seal": [
        (
            "After the team reviewed the organisation context, record its SHA\\-256.",
            "socassist context seal /etc/socassist/organisation.yaml",
        )
    ],
    "context check": [
        (
            "Is the context sealed, which entries expired, and what each covered in 30 days.",
            "socassist context check \\-\\-since now\\-30d",
        )
    ],
    "case list": [("List the cases, open and closed.", "socassist case list")],
    "case show": [("Show one case.", "socassist case show CASE\\-a1672154")],
    "case close": [
        (
            "Close a case with what was learned, so later triages can recall it.",
            'socassist case close CASE\\-a1672154 \\-\\-root\\-cause "SSH open with passwords" '
            '\\-\\-resolution "keys only, host rebuilt" \\-\\-by alice',
        )
    ],
    "audit show": [
        ("Every entry of one incident, oldest first.", "socassist audit show \\-i INC\\-a1672154")
    ],
    "audit verify": [
        ("Check the hash chain: any edited or removed entry is reported.", "socassist audit verify")
    ],
    "agents list": [
        (
            "What socassist may act on: each agent of its scope, whether the host accepts "
            "active response, and its approval policy.",
            "socassist agents list",
        ),
        ("The same for a script or a monitoring check.", "socassist agents list --json"),
    ],
    "audit head": [("Print the last hash, to keep elsewhere.", "socassist audit head")],
    "health": [
        (
            "For monitoring: both services, Nagios exit codes.",
            "socassist health -s watch -s chat",
        )
    ],
    "subject export": [
        (
            "What socassist holds about one person, for a GDPR access request.",
            "socassist subject export deploy",
        )
    ],
    "purge": [
        ("What the retention periods would remove (nothing is deleted).", "socassist purge"),
        ("Delete it, as the daily timer does.", "socassist purge \\-\\-yes"),
    ],
    "respond run": [
        (
            "Start (or resume) the response to an incident, deciding at each checkpoint.",
            f"socassist respond run {F} \\-i INC\\-a1672154 \\-\\-by alice",
        )
    ],
    "respond status": [
        (
            "Where the response stands, and what is pending.",
            f"socassist respond status {F} \\-i INC\\-a1672154",
        )
    ],
    "respond answer": [
        (
            "Approve the pending step without a prompt (a second approver, a script).",
            f"socassist respond answer approve {F} \\-i INC\\-a1672154 \\-\\-by bob",
        ),
        (
            "Ask a question about it first.",
            f"socassist respond answer investigate {F} \\-i INC\\-a1672154 "
            '\\-\\-question "Did it reach srv\\-web\\-01?"',
        ),
        (
            "Change its target.",
            f"socassist respond answer modify {F} \\-i INC\\-a1672154 \\-\\-target ip:203.0.113.7",
        ),
    ],
    "respond rollback": [
        (
            "Undo step 2, with a reason.",
            f'socassist respond rollback 2 {F} \\-i INC\\-a1672154 \\-\\-note "false positive"',
        )
    ],
    "chat check": [("Can the bot reach the war room and its channels?", "socassist chat check")],
    "chat post": [
        (
            "Triage an incident and open its thread in the war room.",
            f"socassist chat post {F} \\-i INC\\-a1672154",
        )
    ],
    "chat serve": [
        (
            "Receive the buttons and questions of the war room (leave it running).",
            f"socassist chat serve {F}",
        )
    ],
    "watch": [
        (
            "See what one cycle on the live indexer would post and triage, changing nothing.",
            "socassist watch \\-\\-dry\\-run \\-\\-once",
        ),
        (
            "Watch continuously, beside socassist chat serve (Ctrl-C or SIGTERM to stop).",
            "socassist watch",
        ),
    ],
}

_KINDS = {
    "str": "TEXT",
    "path": "PATH",
    "int": "N",
    "int range": "N",
    "list[path]": "PATH",
    "list[str]": "TEXT",
}


def _value(param: Any, ctx: Any) -> tuple[str, str]:
    """(placeholder shown after the option, sentence on accepted values)."""
    kind = param.display_type(ctx).strip("<>").lower()
    if "|" in kind:
        return "\\fI" + _roff(kind) + "\\fR", ""
    name = _KINDS.get(kind, kind.upper())
    repeat = " Repeatable." if kind.startswith("list[") else ""  # dropped if help says so
    return f"\\fI{name}\\fR", repeat


def _options(command: Any) -> list[str]:
    ctx = command.context_class(command)
    out: list[str] = []
    for param in command.params:
        if param.hidden:
            continue
        value, note = _value(param, ctx)
        help_text = _roff(param.help or "")
        if "repeatable" in help_text.lower():
            note = ""
        if param.param_type_name == "argument":
            name = f"\\fI{_roff(str(param.name).upper())}\\fR"
            values = f": {value}" if "|" in value else ""
            out += [".TP", name + values, (help_text + " Required.").strip()]
            continue
        names = ", ".join(f"\\fB{_roff(n)}\\fR" for n in param.opts)
        if param.is_flag:
            if param.secondary_opts:
                names += " / " + ", ".join(f"\\fB{_roff(n)}\\fR" for n in param.secondary_opts)
        else:
            names += " " + value
        extra = note
        if param.required:
            extra += " Required."
        elif param.is_flag and param.secondary_opts:
            extra += (
                f" Default: {_roff(param.opts[0] if param.default else param.secondary_opts[0])}."
            )
        elif param.default not in (None, False, "", (), []) and not param.is_flag:
            extra += f" Default: {_roff(str(param.default))}."
        out += [".TP", names, (help_text + extra).strip() or "\\&"]
    return out


def _make_targets() -> list[str]:
    """Targets of the repository's Makefile and their ``##`` help, when it is there."""
    makefile = Path(__file__).resolve().parents[2] / "Makefile"
    if not makefile.exists():  # pragma: no cover - installed without the repository
        return []
    out = [
        ".SH MAKE TARGETS",
        _roff("From the repository folder: make <target>. make help lists them."),
    ]
    for line in makefile.read_text().splitlines():
        if m := re.match(r"^([a-z][a-z0-9-]*):[^#]*## (.*)$", line):
            out += [".TP", f"\\fBmake {_roff(m.group(1))}\\fR", _roff(m.group(2))]
    return out


def render() -> str:
    root = typer.main.get_command(app)
    lines = [
        f'.TH SOCASSIST 1 "{DATE}" "socassist {__version__}" "SOC assistant manual"',
        ".SH NAME",
        "socassist \\- SRE/SOC incident\\-response assistant",
        ".SH SYNOPSIS",
        "\\fBsocassist\\fR [\\fB\\-\\-version\\fR] \\fICOMMAND\\fR [\\fIOPTIONS\\fR]",
        ".SH DESCRIPTION",
        _roff(
            "socassist reads Wazuh alerts, groups them into incidents with deterministic rules, "
            "asks a language model for a grounded triage (every claim cites log lines), and "
            "proposes a response that a policy and people approve, from the command line or "
            "from a Mattermost war room. The model never acts: approved actions run through "
            "executors, and every step is recorded in a hash-chained audit log."
        ),
        ".PP",
        _roff(
            "Each command below lists its options: a value in italics after an option is what "
            "it takes (TEXT, PATH, N, or one of the values shown), and Default says what is used "
            "when the option is left out. Arguments in capitals go without a dash, in the order "
            "shown. socassist COMMAND --help prints the same for one command."
        ),
        ".SH COMMANDS",
    ]
    for path, command in _commands(root, "socassist"):
        args = [str(p.name).upper() for p in command.params if p.param_type_name == "argument"]
        usage = " ".join(["[OPTIONS]", *args])
        lines += [
            ".SS " + _roff(path.removeprefix("socassist ")),
            f"\\fB{_roff(path)}\\fR {_roff(usage)}",
            ".PP",
            _roff(_first_paragraph(command.help)),
        ]
        if opts := _options(command):
            lines += [".RS", *opts, ".RE"]
        if examples := EXAMPLES.get(path.removeprefix("socassist "), []):
            lines += [".PP", "\\fIExamples\\fR"]
        for what, example in examples:
            lines += [".PP", _roff(what), ".RS", ".EX", example, ".EE", ".RE"]
    lines += _make_targets()
    lines += [
        ".SH ENVIRONMENT",
        ".TP",
        "\\fBSOCA_HOME\\fR",
        _roff(
            "The deployment folder: its .env is read and relative paths (.data, knowledge, "
            "certificates, -f folders) are resolved against it. Default: the current folder."
        ),
        ".TP",
        "\\fBSOCA_*\\fR",
        _roff(
            "Every setting can be given as a variable, e.g. SOCA_LLM_MODEL, SOCA_CHAT_TOKEN, "
            "SOCA_RESPONSE_EXECUTOR. The full list is in docs/user-guide.md."
        ),
        ".SH FILES",
        ".TP",
        "\\fI$SOCA_HOME/.env\\fR",
        "Settings and secrets (mode 600, never committed).",
        ".TP",
        "\\fI$SOCA_HOME/.data/\\fR",
        _roff("Local state: audit.jsonl, response.sqlite, cases, chat threads, reports."),
        ".SH EXIT STATUS",
        "0 on success, 1 when a command cannot do what was asked (with a message), 2 on a "
        "usage error.",
        ".SH SEE ALSO",
        _roff(
            "docs/product-guide.md, docs/user-guide.md, docs/war-room.md, docs/response.md, man(1)"
        ),
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":  # pragma: no cover
    sys.stdout.write(render())
