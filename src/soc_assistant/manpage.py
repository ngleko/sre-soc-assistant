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


def _options(command: Any) -> list[str]:
    out: list[str] = []
    for param in command.params:
        if param.param_type_name == "argument":
            name = str(param.name or "").upper()
            out += [".TP", f"\\fI{_roff(name)}\\fR", _roff(param.help or "argument")]
            continue
        if param.param_type_name != "option" or param.hidden:
            continue
        names = ", ".join(f"\\fB{_roff(n)}\\fR" for n in [*param.opts, *param.secondary_opts])
        help_text = _roff(param.help or "")
        if param.default not in (None, False, "", ()) and not param.is_flag:
            help_text += f" (default: {_roff(str(param.default))})"
        out += [".TP", names, help_text or "\\&"]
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
        ".SH COMMANDS",
    ]
    for path, command in _commands(root, "socassist"):
        usage = " ".join(command.collect_usage_pieces(command.context_class(command)))
        lines += [
            ".SS " + _roff(path.removeprefix("socassist ")),
            f"\\fB{_roff(path)}\\fR {_roff(usage)}",
            ".PP",
            _roff(_first_paragraph(command.help)),
        ]
        if opts := _options(command):
            lines += [".RS", *opts, ".RE"]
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
        _roff("docs/product-guide.md, docs/user-guide.md, docs/war-room.md, man(1)"),
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":  # pragma: no cover
    sys.stdout.write(render())
