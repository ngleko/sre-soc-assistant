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
