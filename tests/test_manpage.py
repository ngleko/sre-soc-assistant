"""The committed man page is the one the CLI generates: it cannot drift from --help."""

from pathlib import Path

from soc_assistant import __version__
from soc_assistant.manpage import render

PAGE = Path(__file__).parents[1] / "man" / "man1" / "socassist.1"


def test_the_committed_man_page_is_up_to_date() -> None:
    assert PAGE.read_text() == render(), "run: make man"


def test_the_man_page_lists_every_command_and_the_version() -> None:
    page = render()
    assert f"socassist {__version__}" in page.splitlines()[0]
    for command in ("chat serve", "respond answer", "report", "eval\\-chat", "audit verify"):
        assert f".SS {command}" in page
    assert "\\fBSOCA_HOME\\fR" in page


def _commands() -> list[tuple[str, object]]:
    import typer

    from soc_assistant.cli import app
    from soc_assistant.manpage import _commands as walk

    return list(walk(typer.main.get_command(app), "socassist"))


def test_every_command_has_an_example_that_parses() -> None:
    import shlex

    from soc_assistant.manpage import EXAMPLES

    commands = dict(_commands())
    assert sorted(EXAMPLES) == sorted(p.removeprefix("socassist ") for p in commands)
    for name, examples in EXAMPLES.items():
        command = commands[f"socassist {name}"]
        for _what, example in examples:
            words = shlex.split(example.replace("\\-", "-"))
            prefix = ["socassist", *name.split()]
            assert words[: len(prefix)] == prefix, example
            # parses as the CLI would: unknown options, missing or invalid values all fail here
            command.make_context(name, words[len(prefix) :])  # type: ignore[attr-defined]


def test_options_show_what_they_take() -> None:
    page = render()
    assert "DECISION\\fR: \\fIapprove|reject|modify|investigate\\fR" in page
    assert "\\fB\\-\\-since\\fR \\fITEXT\\fR" in page
    assert "Default: now\\-24h." in page
    assert "\\fB\\-\\-intel\\fR / \\fB\\-\\-no\\-intel\\fR" in page
    assert ".SH MAKE TARGETS" in page
    assert "\\fBmake tunnel\\fR" in page
