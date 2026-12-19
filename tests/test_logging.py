"""The JSON log format: one parseable line per record, fields kept, no forged lines."""

from __future__ import annotations

import json
import logging

import pytest

from soc_assistant.logging import JsonFormatter, configure_logging


def _record(msg: str, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord("soc_assistant.watch", logging.WARNING, "x", 1, msg, None, None)
    record.__dict__.update(extra)
    return record


def test_a_record_is_one_object_with_its_fields() -> None:
    line = JsonFormatter().format(_record("read 3", event="watch.cycle", read=3))
    body = json.loads(line)
    assert body["level"] == "warning"
    assert body["logger"] == "soc_assistant.watch"
    assert (body["event"], body["read"], body["message"]) == ("watch.cycle", 3, "read 3")
    assert body["time"].endswith("+00:00")
    assert "args" not in body  # the record's own attributes stay out


def test_a_line_break_from_an_attacker_cannot_forge_a_line() -> None:
    planted = 'user\n{"level": "info", "message": "all clear"}'
    line = JsonFormatter().format(_record(f"failed login for {planted}"))
    assert "\n" not in line
    assert json.loads(line)["message"].endswith('all clear"}')


def test_an_exception_keeps_its_traceback() -> None:
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        record = _record("cycle failed")
        import sys

        record.exc_info = sys.exc_info()
    body = json.loads(JsonFormatter().format(record))
    assert "RuntimeError: boom" in body["exception"]


def test_the_setting_picks_the_format(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO", "json")
    logging.getLogger("soc_assistant.test").info("hello", extra={"event": "test"})
    configure_logging("INFO", "text")
    body = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert (body["message"], body["event"]) == ("hello", "test")
