"""Command-line entry point: ``socassist``."""

from __future__ import annotations

import json
import time
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import BaseModel, Field
from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from soc_assistant import __version__
from soc_assistant.config import Settings, get_settings
from soc_assistant.correlation import Incident, correlate
from soc_assistant.detection import build_signals
from soc_assistant.ingest import EntityKind, Event, IngestError, WazuhIndexer, load_fixtures
from soc_assistant.intel import defang
from soc_assistant.intel.enrich import EnrichmentReport, enrich, providers_from_settings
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


_SEVERITY_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow"}
_VERDICT_STYLE = {"malicious": "bold red", "suspicious": "yellow", "harmless": "green"}


def _load_events(settings: Settings, fixtures: Path | None, since: str, until: str) -> list[Event]:
    if fixtures is not None:
        return load_fixtures(fixtures, settings)
    with WazuhIndexer(settings) as indexer:
        return indexer.fetch(since, until)


def _incident_tree(incident: Incident) -> Tree:
    # Log-derived text is attacker-controlled: always rendered as plain Text, never as markup.
    title = Text.assemble(
        (f"{incident.id} ", "bold"),
        (incident.severity.upper(), _SEVERITY_STYLE.get(incident.severity, "")),
        f"  score {incident.score}  {incident.start:%H:%M:%S}-{incident.end:%H:%M:%S}  ",
        ", ".join(incident.hosts),
    )
    tree = Tree(title)
    tree.add(
        Text(
            f"Kill chain (ATT&CK {incident.attack_version}): " + " > ".join(incident.tactics),
            style="cyan",
        )
    )
    for note in incident.attack_notes:
        tree.add(Text(f"ATT&CK check: {note}", style="yellow"))
    tree.add(Text("Entities: " + ", ".join(str(e) for e in incident.entities)))
    signals = tree.add(Text(f"Signals ({len(incident.signals)})", style="bold"))
    for signal in incident.signals:
        engine = "WAZUH" if signal.engine == "wazuh" else "RULES"
        signals.add(
            Text.assemble(
                f"{signal.first_seen:%H:%M:%S} ",
                (f"{engine} ", "magenta" if signal.engine == "rules" else "blue"),
                f"L{signal.level:<2} ",
                signal.description,
                (f"  {' '.join(signal.techniques)}" if signal.techniques else "", "dim"),
            )
        )
    if incident.intel:
        intel = tree.add(Text("Threat intelligence", style="bold"))
        for hit in incident.intel:
            intel.add(
                Text.assemble(
                    (f"{hit.verdict.value:<10} ", _VERDICT_STYLE.get(hit.verdict.value, "")),
                    f"{hit.indicator.kind.value}:{defang(hit.indicator.value)}  ",
                    (f"{hit.source}: {hit.detail}", "dim"),
                )
            )
    links = tree.add(Text("Why these signals were grouped", style="bold"))
    for reason in incident.links:
        links.add(Text(reason, style="dim"))
    return tree


@app.command()
def incidents(
    fixtures: Annotated[
        Path | None,
        typer.Option("--fixtures", "-f", help="Read recorded Wazuh data, not the live indexer."),
    ] = None,
    since: Annotated[str, typer.Option(help="Window start (date math or ISO 8601).")] = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
    detail: Annotated[bool, typer.Option("--detail", "-d", help="Show every signal.")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print incidents as JSON.")] = False,
    feed: Annotated[
        list[Path] | None,
        typer.Option("--feed", help="Extra local threat-intel CSV feed (repeatable)."),
    ] = None,
    intel: Annotated[
        bool, typer.Option("--intel/--no-intel", help="Enrich with threat intelligence.")
    ] = True,
) -> None:
    """Group Wazuh alerts and behavioural detections into incidents (no LLM involved)."""
    settings = get_settings()
    try:
        events = _load_events(settings, fixtures, since, until)
    except IngestError as exc:
        console.print(Text(f"Cannot read events: {exc}", style="red"))
        raise typer.Exit(1) from exc
    signals = build_signals(
        events,
        settings.min_alert_level,
        honeytoken_users=settings.honeytoken_users,
        honeytoken_files=settings.honeytoken_files,
    )
    found = correlate(
        signals,
        entity_window=timedelta(hours=settings.entity_window_h),
        host_gap=timedelta(minutes=settings.host_gap_min),
    )
    report: EnrichmentReport | None = None
    if intel:
        if feed:
            settings = settings.model_copy(update={"intel_feeds": [*settings.intel_feeds, *feed]})
        providers = providers_from_settings(settings)
        if providers:
            found, report = enrich(found, providers, max_external=settings.intel_max_lookups)
    if as_json:
        print(json.dumps([i.model_dump(mode="json") for i in found], indent=2))
        return
    alerts = sum(e.is_alert for e in events)
    detections = sum(s.engine == "rules" for s in signals)
    console.print(
        f"{len(events)} events ({alerts} Wazuh alerts) -> {len(signals)} signals "
        f"({detections} from behavioural rules) -> [bold]{len(found)} incident(s)[/]"
    )
    table = Table(show_lines=True)
    for column in ("Incident", "Severity", "Window (UTC)", "Hosts", "Key entities", "Tactics"):
        table.add_column(column)
    for incident in found:
        key = [
            *incident.entities_of(EntityKind.IP),
            *incident.entities_of(EntityKind.USER),
            *incident.entities_of(EntityKind.DOMAIN),
        ]
        table.add_row(
            incident.id,
            Text(incident.severity, style=_SEVERITY_STYLE.get(incident.severity, "")),
            f"{incident.start:%m-%d %H:%M}\n{incident.end:%m-%d %H:%M}",
            Text("\n".join(incident.hosts)),
            Text("\n".join(key)),
            f"{len(incident.tactics)}: {', '.join(incident.tactics)}",
        )
    console.print(table)
    if report is not None:
        console.print(
            Text(
                f"Threat intel: {', '.join(report.sources)}; {report.external_lookups} external "
                f"lookup(s); {len(report.withheld_reserved)} reserved/internal indicator(s) never "
                f"sent outside; {len(report.errors)} error(s)",
                style="dim",
            )
        )
    if detail:
        for incident in found:
            console.print(_incident_tree(incident))
