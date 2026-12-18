"""Recorded model answers: record them once from a real model, replay them with no model.

The purple-team gate (ADR 0012) runs in CI, where there is no model. A reference run records
every structured answer, keyed by a hash of what was asked (schema, messages, constraints); the
gate replays them. A question never recorded is an error, not a guess: a changed prompt or schema
shows up as missing answers, and the reference run is made again.

The prompt suffix (``SOCA_LLM_PROMPT_SUFFIX``, a model's soft switch such as ``/no_think``) is
left out of the key: it belongs to the deployment, not to the question.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal, TypeVar

from pydantic import BaseModel

from soc_assistant.llm.ollama import ChatMessage, LLMError, LLMUsage, StructuredResult

T = TypeVar("T", bound=BaseModel)
Mode = Literal["record", "replay"]


def answer_key(
    messages: Sequence[ChatMessage],
    schema: type[BaseModel],
    json_schema: dict[str, Any] | None = None,
    suffix: str = "",
) -> str:
    turns = [m.model_dump() for m in messages]
    if suffix and turns and turns[-1]["content"].endswith(suffix):
        turns[-1]["content"] = turns[-1]["content"][: -len(suffix)].rstrip()
    body = {"schema": schema.__name__, "messages": turns, "constraints": json_schema}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class RecordedLLM:
    """A structured-answer client backed by ``path`` (JSON lines), around a real one to record."""

    def __init__(self, path: Path, mode: Mode, inner: Any | None = None, suffix: str = "") -> None:
        if mode == "record" and inner is None:
            raise ValueError("recording needs a real model to ask")
        self.path, self.mode, self.inner, self.suffix = path, mode, inner, suffix
        self.answers: dict[str, dict[str, Any]] = {}
        if mode == "replay" and path.exists():
            for line in path.read_text().splitlines():
                if line.strip():
                    entry = json.loads(line)
                    self.answers[entry["prompt_sha256"]] = entry
        elif mode == "record":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")  # a reference run replaces the previous one
        self.missing: list[str] = []

    def structured(
        self,
        messages: list[ChatMessage],
        schema: type[T],
        *,
        max_retries: int | None = None,
        num_ctx: int | None = None,
        json_schema: dict[str, Any] | None = None,
    ) -> StructuredResult[T]:
        key = answer_key(messages, schema, json_schema, self.suffix)
        if self.mode == "replay":
            entry = self.answers.get(key)
            if entry is None:
                self.missing.append(f"{schema.__name__} {key[:12]}")
                raise LLMError(
                    f"no recorded answer for this {schema.__name__} question ({key[:12]}): the "
                    "prompt or the data changed since the reference run (make eval-purple-record)"
                )
            return StructuredResult(
                value=schema.model_validate(entry["value"]),
                attempts=entry["attempts"],
                usage=LLMUsage.model_validate(entry["usage"]),
                model=entry["model"],
            )
        inner: Any = self.inner  # present: checked in __init__ for record mode
        result: StructuredResult[T] = inner.structured(
            messages, schema, max_retries=max_retries, num_ctx=num_ctx, json_schema=json_schema
        )
        entry = {
            "prompt_sha256": key,  # a digest of the question, never a secret
            "schema": schema.__name__,
            "value": result.value.model_dump(mode="json"),
            "attempts": result.attempts,
            "usage": result.usage.model_dump(),
            "model": result.model,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return result
