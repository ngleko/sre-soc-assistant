"""Logging setup, on stderr: stdout carries results only, so ``--json`` output can be piped.

Two formats (``SOCA_LOG_FORMAT``):

* ``text`` (default): readable in a terminal, through Rich;
* ``json``: one JSON object per line, for the journal and the company's log pipeline (Wazuh,
  Elastic, Splunk, Loki…): ``time`` (UTC, ISO 8601), ``level``, ``logger``, ``message``, an
  ``event`` name when the line reports one (``watch.cycle``, ``watch.indexer``…), its fields
  (counts, an incident id), and ``exception`` with the traceback. A line break inside a message
  is escaped, so text an attacker controls cannot forge a log line.

Neither format writes log content or secrets on purpose: messages carry counts, ids and errors.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Literal

from rich.console import Console
from rich.logging import RichHandler

LogFormat = Literal["text", "json"]
_STANDARD = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """One line per record; extra fields (``extra={...}``) become keys of the object."""

    def format(self, record: logging.LogRecord) -> str:
        body: dict[str, object] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        body.update(
            (k, v) for k, v in vars(record).items() if k not in _STANDARD and not k.startswith("_")
        )
        if record.exc_info:
            body["exception"] = self.formatException(record.exc_info)
        return json.dumps(body, default=str, ensure_ascii=False)


def configure_logging(level: str = "INFO", fmt: LogFormat = "text") -> None:
    """Configure the root logger; safe to call several times."""
    if fmt == "json":
        handler: logging.Handler = logging.StreamHandler()  # stderr
        handler.setFormatter(JsonFormatter())
    else:
        handler = RichHandler(console=Console(stderr=True), rich_tracebacks=True, show_path=False)
    logging.basicConfig(
        level=level, format="%(message)s", datefmt="[%X]", handlers=[handler], force=True
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
