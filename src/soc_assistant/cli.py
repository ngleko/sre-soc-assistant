"""Command-line entry point: ``socassist``."""

from __future__ import annotations

import time
from typing import Literal

import typer
from pydantic import BaseModel, Field
from rich.console import Console
from rich.table import Table

from soc_assistant import __version__
from soc_assistant.config import get_settings
from soc_assistant.llm import ChatMessage, LLMError, OllamaClient
from soc_assistant.logging import configure_logging

app = typer.Typer(help="SRE/SOC incident-response assistant.", no_args_is_help=True)
console = Console()


class _Probe(BaseModel):
    """Tiny schema used to check that constrained JSON output works end to end."""

    verdict: Literal["malicious", "benign"]
    confidence: float = Field(ge=0, le=1)


@app.callback()
def _main() -> None:
    configure_logging(get_settings().log_level)


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"sre-soc-assistant {__version__}")


@app.command()
def doctor(
    probe: bool = typer.Option(False, "--probe", help="Also run one structured LLM call."),
) -> None:
    """Check that the LLM backend is reachable and correctly configured."""
    settings = get_settings()
    table = Table(title="socassist doctor", show_lines=False)
    table.add_column("Check")
    table.add_column("Result")
    ok = True
    with OllamaClient(settings) as client:
        try:
            models = client.list_models()
            table.add_row("Ollama reachable", f"[green]yes[/] ({settings.ollama_host})")
        except LLMError as exc:
            table.add_row("Ollama reachable", f"[red]no[/] - {exc}")
            table.add_row("Hint", "Open the tunnel: scripts/tunnel.sh")
            console.print(table)
            raise typer.Exit(1) from exc
        for name in (settings.llm_model, settings.embed_model):
            present = name in models or f"{name}:latest" in models
            ok &= present
            table.add_row(
                f"Model {name}",
                "[green]pulled[/]"
                if present
                else f"[red]missing[/] - run `ollama pull {name}` on the VM",
            )
        table.add_row("Context window (num_ctx)", str(settings.num_ctx))
        if probe and ok:
            start = time.perf_counter()
            result = client.structured(
                [
                    ChatMessage(
                        role="user",
                        content=(
                            "Log line: 'Failed password for root from 185.220.101.47 port 51234' "
                            "repeated 300 times in 60 s. Is it malicious?"
                        ),
                    )
                ],
                _Probe,
            )
            elapsed = time.perf_counter() - start
            u = result.usage
            table.add_row("Structured probe", f"[green]{result.value.model_dump()}[/]")
            table.add_row(
                "Probe cost",
                f"{u.prompt_tokens} in / {u.completion_tokens} out "
                f"tokens, {elapsed:.1f} s, {result.attempts} attempt(s)",
            )
    console.print(table)
    if not ok:
        raise typer.Exit(1)
