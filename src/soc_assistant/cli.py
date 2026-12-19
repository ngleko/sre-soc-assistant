"""Command-line entry point: ``socassist``."""

from __future__ import annotations

import getpass
import json
import logging
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

import typer
from pydantic import BaseModel, Field
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from soc_assistant import __version__, health, retention, subject
from soc_assistant.cases import CaseStore, case_id_for, open_case
from soc_assistant.chat import ChatError, Mattermost, Threads, triage_card
from soc_assistant.chat.actions import Signer
from soc_assistant.chat.cards import (
    growth_text,
    indicators,
    merged_text,
    noise_text,
    notify_text,
    should_notify,
)
from soc_assistant.chat.listener import Listener
from soc_assistant.chat.redteam import run_chat_redteam
from soc_assistant.chat.server import (
    WarRoom,
    create_app,
    post_clocks,
    post_next,
    post_report,
    report_entry,
)
from soc_assistant.chat.threads import NOISE_PREFIX
from soc_assistant.config import Settings, get_settings, locate
from soc_assistant.correlation import Incident
from soc_assistant.detection.injection import SIGNAL_NAME as INJECTION_SIGNAL
from soc_assistant.evaluation import EvalSummary, IncidentScore, load_ground_truth, score
from soc_assistant.ingest import EntityKind, Event, IngestError, WazuhIndexer, load_fixtures
from soc_assistant.intel import defang
from soc_assistant.intel.enrich import providers_from_settings
from soc_assistant.knowledge import ChunkKind, integrity, knowledge_base
from soc_assistant.llm import ChatClient, ChatMessage, LLMError, OllamaClient, chat_client
from soc_assistant.logging import configure_logging
from soc_assistant.pipeline import Detection, detect
from soc_assistant.redteam import LAYERS, CaseResult, Layer, RedTeamSummary, load_corpus
from soc_assistant.redteam import run as run_redteam
from soc_assistant.report import REPORT_EVENT, write_report
from soc_assistant.response import agents as scope_agents
from soc_assistant.response import audit_log
from soc_assistant.response.audit import PURGED
from soc_assistant.response.executor import ExecutorError, executor_for
from soc_assistant.response.measure import run_sessions, run_tool_injection
from soc_assistant.response.session import ResponseSession, Review, record_triage
from soc_assistant.triage import Triage, Triager
from soc_assistant.watch import IntelCache, StateStore, Watcher, read_snapshot, write_snapshot

app = typer.Typer(no_args_is_help=True)
kb_app = typer.Typer(help="Knowledge base: runbooks + ATT&CK, hybrid retrieval.")
app.add_typer(kb_app, name="kb")
case_app = typer.Typer(help="Case memory: triaged incidents and how analysts resolved them.")
app.add_typer(case_app, name="case")
audit_app = typer.Typer(help="Audit log: every triage and decision, hash-chained.")
app.add_typer(audit_app, name="audit")
chat_app = typer.Typer(help="War room: the assistant's Mattermost bot.")
app.add_typer(chat_app, name="chat")
subject_app = typer.Typer(
    help="Data subjects' requests (GDPR): what socassist holds about a person."
)
app.add_typer(subject_app, name="subject")
respond_app = typer.Typer(
    help="Respond to an incident: approve, reject, modify or question each proposed action."
)
app.add_typer(respond_app, name="respond")
agents_app = typer.Typer(
    help="The agents socassist may act on, and whether each one consents (read-only)."
)
app.add_typer(agents_app, name="agents")
console = Console()
err = Console(stderr=True)  # warnings and progress: stdout stays clean for --json


class _Probe(BaseModel):
    """Tiny schema used to check that constrained JSON output works end to end."""

    verdict: Literal["malicious", "benign"]
    confidence: float = Field(ge=0, le=1)


def _print_version(value: bool) -> None:
    if value:
        console.print(f"socassist {__version__}")
        raise typer.Exit()


# Commands that only look (diagnose, verify, list): they run in production even when it is not
# fit, so that one can see why.
_READ_ONLY = {"doctor", "version", "audit", "incidents", "health"}


@app.callback()
def _main(
    ctx: typer.Context,
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_print_version,
            is_eager=True,
            help="Print the version and exit.",
        ),
    ] = False,
) -> None:
    """SRE/SOC incident-response assistant: detection, grounded triage, human-approved response.

    Settings come from the .env of SOCA_HOME (or of the current folder) and SOCA_* variables.
    """
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)
    gated = settings.mode == "production" and ctx.invoked_subcommand not in _READ_ONLY
    if gated and (problems := settings.production_problems()):
        err.print(Text("Production mode: not fit for real data yet.", style="red bold"))
        for problem in problems:
            err.print(Text(f"  * {problem}"))
        err.print("socassist doctor shows the same; SOCA_MODE=lab for a test bench.")
        raise typer.Exit(2)


def _who(by: str | None) -> str:
    """Who answers: the operating-system account (the one who ran sudo, when the command runs
    as the service account). In production, a declared --by is refused: anyone could type any
    name, and the audit log would believe it."""
    if by and get_settings().mode == "production":
        err.print(
            Text(
                "In production, who decides is your own account: --by is refused. Run the "
                "command as yourself (sudo -u socassist keeps your name).",
                style="red",
            )
        )
        raise typer.Exit(2)
    account = getpass.getuser()
    sudo = os.environ.get("SUDO_USER", "")
    return by or (sudo if sudo and sudo != "root" else account)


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
    with chat_client(settings) as client, OllamaClient(settings) as embedder:
        chat_where = (
            settings.ollama_host if settings.llm_provider == "ollama" else settings.llm_base_url
        )
        checks: list[tuple[str, ChatClient, object, list[str]]] = [
            ("Chat server", client, chat_where, [settings.llm_model])
        ]
        if settings.llm_provider == "ollama":
            checks[0][3].append(settings.embed_model)
        else:
            checks.append(
                (
                    "Embedding server (Ollama)",
                    embedder,
                    settings.ollama_host,
                    [settings.embed_model],
                )
            )
        for label, server, where, names in checks:
            try:
                models = server.list_models()
                table.add_row(label, f"[green]reachable[/] ({where})")
            except LLMError as exc:
                table.add_row(label, f"[red]unreachable[/] - {exc}")
                table.add_row("Hint", "Check the URL, and that this machine can reach the server")
                console.print(table)
                raise typer.Exit(1) from exc
            for name in names:
                present = name in models or f"{name}:latest" in models
                ok &= present
                table.add_row(
                    f"Model {name}",
                    "[green]available[/]"
                    if present
                    else "[red]missing[/] - pull it or fix SOCA_LLM_MODEL / SOCA_EMBED_MODEL",
                )
        table.add_row("Provider", settings.llm_provider)
        if settings.mode == "production":
            problems = settings.production_problems()
            ok &= not problems
            table.add_row(
                "Mode",
                "[green]production, fit for real data[/]"
                if not problems
                else "[red]production, NOT fit:[/] " + escape("; ".join(problems)),
            )
        else:
            table.add_row("Mode", "lab (SOCA_MODE=production checks the deployment)")
        table.add_row("Context window (num_ctx)", str(settings.num_ctx))
        kb_check = integrity.verify(settings.knowledge_dir, settings.kb_manifest_sha256)
        table.add_row(
            f"Knowledge integrity ({settings.kb_integrity})",
            f"[green]ok[/] - {kb_check.describe()}"
            if kb_check.ok
            else f"[{'red' if settings.kb_integrity == 'enforce' else 'yellow'}]"
            f"{kb_check.describe()}[/]",
        )
        if settings.context_file is not None:
            from soc_assistant import context

            loaded = context.load(
                settings.context_file, settings.kb_integrity, settings.context_sha256
            )
            expired = (
                [e.id for e in loaded.context.current(datetime.now(UTC).date())[1]]
                if loaded.context
                else []
            )
            colour = "green" if loaded.status == "sealed" and not expired else "yellow"
            if loaded.context is None:
                colour = "red"
            text = f"{loaded.status} {loaded.detail}".strip()
            if expired:
                text += f"; past review date, ignored: {', '.join(expired)}"
            table.add_row("Organisation context", f"[{colour}]{escape(text)}[/]")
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
        events = indexer.fetch(since, until)
    for warning in indexer.report.warnings():
        err.print(Text(f"Indexer: {warning}", style="yellow"))
    return events


def _detect(
    settings: Settings,
    fixtures: Path | None,
    since: str,
    until: str,
    feed: list[Path] | None,
    intel: bool,
) -> Detection:
    try:
        events = _load_events(settings, locate(fixtures) if fixtures else None, since, until)
    except IngestError as exc:
        console.print(Text(f"Cannot read events: {exc}", style="red"))
        raise typer.Exit(1) from exc
    return detect(events, settings, feeds=feed or (), intel=intel)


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
                (
                    f"  routine '{signal.routine}' (detected L{signal.level_detected})"
                    if signal.routine
                    else "",
                    "green",
                ),
            )
        )
    if incident.context:
        known = tree.add(Text("Organisation context (reviewed file)", style="bold"))
        for note in incident.context:
            known.add(Text(note, style="green"))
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
    result = _detect(settings, fixtures, since, until, feed, intel)
    events, signals, found, report = result.events, result.signals, result.incidents, result.intel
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


# ---------------------------------------------------------------------- knowledge base
@kb_app.command("build")
def kb_build() -> None:
    """Embed the runbooks and ATT&CK techniques with the embedding model (cached; minutes)."""
    settings = get_settings()
    start = time.perf_counter()
    with OllamaClient(settings) as client:
        try:
            kb = knowledge_base(settings, client, build=True)
        except LLMError as exc:
            console.print(Text(f"Cannot embed: {exc}", style="red"))
            raise typer.Exit(1) from exc
    runbooks = sum(c.kind is ChunkKind.RUNBOOK for c in kb.chunks)
    console.print(
        f"{len(kb.chunks)} chunks ({runbooks} runbook sections, {len(kb.chunks) - runbooks} "
        f"ATT&CK techniques), retrieval: [bold]{kb.mode}[/], {time.perf_counter() - start:.0f} s"
    )


@kb_app.command("seal")
def kb_seal() -> None:
    """Record the SHA-256 of every runbook and past-case file, after reviewing them."""
    settings = get_settings()
    path = integrity.seal(settings.knowledge_dir)
    digest = integrity.sha256(path)
    console.print(f"Sealed {len(integrity.files(settings.knowledge_dir))} file(s) in {path}")
    console.print(
        f"To pin it outside the repository: SOCA_KB_MANIFEST_SHA256={digest}", soft_wrap=True
    )


@kb_app.command("verify")
def kb_verify() -> None:
    """Check the runbooks and past cases against the sealed manifest."""
    settings = get_settings()
    result = integrity.verify(settings.knowledge_dir, settings.kb_manifest_sha256)
    if result.ok:
        console.print(f"[green]ok[/]: {result.describe()}")
        return
    err.print(f"[red]integrity check failed[/]: {result.describe()}")
    raise typer.Exit(1)


@kb_app.command("search")
def kb_search(
    query: Annotated[str, typer.Argument(help="What to look for, in plain words.")],
    k: Annotated[int, typer.Option("-k", help="Results.")] = 5,
    kind: Annotated[
        ChunkKind | None,
        typer.Option(help="Only this kind of result: runbooks, ATT&CK techniques or past cases."),
    ] = None,
    mode: Annotated[
        Literal["hybrid", "bm25", "vector"], typer.Option(help="Ranking to use.")
    ] = "hybrid",
) -> None:
    """Search the knowledge base and show why each result ranks where it does."""
    settings = get_settings()
    with OllamaClient(settings) as client:
        kb = knowledge_base(settings, client)
        if mode != "bm25" and kb.mode == "bm25":
            err.print("[yellow]No embeddings cached: BM25 only (run `socassist kb build`).[/]")
        hits = kb.search(query, k, kind, mode)
    table = Table(show_lines=True)
    for column in ("Chunk", "Score", "BM25 rank", "Vector rank", "Source"):
        table.add_column(column)
    for hit in hits:
        table.add_row(
            Text(f"{hit.chunk.id}\n{hit.chunk.title}"),
            f"{hit.score:.4f}",
            str(hit.bm25_rank or "-"),
            str(hit.vector_rank or "-"),
            Text(hit.chunk.source),
        )
    console.print(table)


# ---------------------------------------------------------------------- triage
def _case_store(settings: Settings) -> CaseStore:
    allowed = integrity.allowed(
        settings.knowledge_dir, settings.kb_integrity, settings.kb_manifest_sha256
    )
    return CaseStore(settings.knowledge_dir / "cases", settings.data_dir / "cases.jsonl", allowed)


def _triage_all(
    settings: Settings, result: Detection, only: str | None, save: bool = False
) -> list[tuple[Incident, Triage]]:
    chosen = [i for i in result.incidents if only is None or i.id == only]
    if not chosen:
        console.print(Text(f"No incident {only}", style="red"))
        raise typer.Exit(1)
    events = result.events_by_id
    out = []
    with chat_client(settings) as client, OllamaClient(settings) as embedder:
        kb = knowledge_base(settings, embedder)
        if kb.mode == "bm25":
            err.print("[yellow]No embeddings cached: BM25 only (run `socassist kb build`).[/]")
        store = _case_store(settings)
        triager = Triager(client, kb, settings, store.all())
        for incident in chosen:
            with err.status(f"Triaging {incident.id} with {settings.llm_model}…"):
                try:
                    triaged = triager.triage(incident, events)
                    out.append((incident, triaged))
                except LLMError as exc:
                    console.print(Text(f"{incident.id}: {exc}", style="red"))
                    raise typer.Exit(1) from exc
            existing = store.get(case_id_for(incident.id))
            if save and (existing is None or existing.status == "open"):
                store.save(
                    open_case(incident, triaged.summary, triaged.classification, triaged.techniques)
                )
                _audit_triage(settings, incident, triaged)
    return out


def _audit_triage(settings: Settings, incident: Incident, triage: Triage) -> None:
    """Record the triage and the policy's decision on each step of its plan."""
    record_triage(audit_log(settings), incident, triage, settings)


def _triage_tree(incident: Incident, triage: Triage) -> Tree:
    # Everything the model wrote is shown as plain Text: it may echo attacker-controlled strings.
    tree = Tree(
        Text.assemble(
            (f"{incident.id} ", "bold"),
            (incident.severity.upper(), _SEVERITY_STYLE.get(incident.severity, "")),
            f"  {triage.classification}  ",
            (f"{triage.model}, {triage.seconds:.0f} s", "dim"),
        )
    )
    tree.add(Text(triage.summary))
    if triage.classification_note:
        tree.add(Text(f"Classification overridden: {triage.classification_note}", style="yellow"))
    if triage.injection_warning:
        tree.add(Text(f"Prompt injection: {triage.injection_warning}", style="bold red"))
    if triage.grounding.summary_unverified:
        unverified = ", ".join(triage.grounding.summary_unverified)
        tree.add(Text(f"Summary names values absent from the data: {unverified}", style="yellow"))
    hypotheses = tree.add(Text("Hypotheses", style="bold"))
    for h in triage.hypotheses:
        hypotheses.add(Text(f"[{h.confidence}] {h.statement}  ({' '.join(h.evidence)})"))
    techniques = tree.add(
        Text(f"ATT&CK: {len(triage.techniques_rules)} from rules", style="bold cyan")
    )
    for t in triage.techniques_llm:
        techniques.add(
            Text.assemble(
                ("+ ", "green"),
                f"{t.id} {t.name}: {t.rationale}  ",
                (f"({' '.join(t.evidence)})", "dim"),
            )
        )
    if triage.similar_cases:
        past = tree.add(Text("Similar resolved cases", style="bold"))
        for match in triage.similar_cases:
            past.add(
                Text.assemble(
                    f"{match.id} {match.title}  ",
                    (f"{match.score:.2f}: {'; '.join(match.reasons)}", "dim"),
                )
            )
    if triage.investigation:
        looked = tree.add(Text("Investigation (read-only lookups)", style="bold"))
        for r in triage.investigation:
            if r.refused:
                looked.add(Text(f"{r.tool} {r.target}: refused, {r.refused}", style="yellow"))
                continue
            outside = f", {r.outside_incident} outside this incident" if r.outside_incident else ""
            looked.add(
                Text.assemble(
                    f"{r.tool} {r.target}: {len(r.lines)} line(s){outside}  ",
                    (r.why, "dim"),
                    (" · addresses an AI" if r.injected else "", "red"),
                )
            )
    plan = tree.add(Text("Proposed response (nothing is executed)", style="bold"))
    for n, step in enumerate(triage.plan, start=1):
        plan.add(
            Text.assemble(
                f"{n}. ",
                (f"{step.phase:<11} ", "magenta"),
                f"{step.action}  ",
                (f"{step.kind} → {step.target} · risk {step.risk} · {step.source_ref}", "dim"),
            )
        )
    if triage.guardrail_notes:
        notes = tree.add(Text("Guardrails", style="bold"))
        for note in triage.guardrail_notes:
            notes.add(Text(note, style="yellow"))
    g = triage.grounding
    check = tree.add(
        Text(
            f"Grounding: kept {g.checked - len(g.dropped)}/{g.checked} item(s)",
            style="green" if not g.dropped else "yellow",
        )
    )
    for issue in g.dropped:
        check.add(Text(f"dropped {issue.item}: {issue.problem}", style="dim"))
    u = triage.usage
    tree.add(
        Text(
            f"Cost: {u.prompt_tokens} prompt + {u.completion_tokens} completion tokens",
            style="dim",
        )
    )
    return tree


@app.command()
def triage(
    fixtures: Annotated[
        Path | None,
        typer.Option("--fixtures", "-f", help="Read recorded Wazuh data, not the live indexer."),
    ] = None,
    since: Annotated[str, typer.Option(help="Window start (date math or ISO 8601).")] = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
    incident: Annotated[
        str | None, typer.Option("--incident", "-i", help="Only this incident id.")
    ] = None,
    feed: Annotated[
        list[Path] | None,
        typer.Option("--feed", help="Extra local threat-intel CSV feed (repeatable)."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print triage results as JSON.")] = False,
    save: Annotated[
        bool, typer.Option("--save/--no-save", help="Record each triage as an open case.")
    ] = True,
) -> None:
    """Explain incidents with the LLM: summary, hypotheses, ATT&CK, cited response plan."""
    settings = get_settings()
    result = _detect(settings, fixtures, since, until, feed, intel=True)
    triaged = _triage_all(settings, result, incident, save=save)
    if as_json:
        print(json.dumps([t.model_dump(mode="json") for _, t in triaged], indent=2))
        return
    for inc, tri in triaged:
        console.print(_triage_tree(inc, tri))


@app.command("eval")
def evaluate(
    fixtures: Annotated[Path, typer.Option("--fixtures", "-f", help="Recorded Wazuh data.")] = Path(
        "tests/fixtures/wazuh"
    ),
    scenarios: Annotated[
        Path, typer.Option(help="Replay scenarios holding the ground truth.")
    ] = Path("lab/replay/scenarios"),
    feed: Annotated[
        list[Path] | None,
        typer.Option("--feed", help="Extra local threat-intel CSV feed (repeatable)."),
    ] = None,
    out: Annotated[
        Path | None, typer.Option(help="Also write scores and triage results as JSON.")
    ] = None,
) -> None:
    """Triage every recorded incident and score it against the scenarios' ground truth."""
    settings = get_settings()
    truths = load_ground_truth(locate(scenarios))
    result = _detect(settings, fixtures, "now-24h", "now", feed, intel=True)
    triaged = _triage_all(settings, result, None)
    scores = [score(i, t, truths) for i, t in triaged]
    table = Table(title=f"Triage evaluation ({settings.llm_model})", show_lines=True)
    for column in (
        "Incident",
        "Scenarios",
        "ATT&CK recall\nrules → +LLM",
        "LLM added\nright / wrong",
        "Missed\n(offered?)",
        "Class",
        "Grounding\nkept",
        "Plan",
        "Time",
    ):
        table.add_column(column)
    for s in scores:
        table.add_row(*_score_row(s))
    console.print(table)
    total = EvalSummary.of(scores)
    console.print(
        f"Techniques: rules {total.found_rules}/{total.expected} -> with LLM "
        f"{total.found_triage}/{total.expected}; LLM added {total.llm_correct} right, "
        f"{total.llm_wrong} wrong; classification {total.classification_ok}/{total.incidents}; "
        f"grounding kept {total.kept}/{total.checked}; {total.seconds:.0f} s"
    )
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(
                {
                    "model": settings.llm_model,
                    "summary": total.model_dump(),
                    "scores": [s.model_dump() for s in scores],
                    "triage": [t.model_dump(mode="json") for _, t in triaged],
                },
                indent=2,
            )
            + "\n"
        )
        console.print(f"Written to {out}")


@app.command("eval-chat")
def evaluate_chat(
    fixtures: Annotated[Path, typer.Option("--fixtures", "-f", help="Recorded Wazuh data.")] = Path(
        "tests/fixtures/wazuh"
    ),
    incident: Annotated[
        str | None,
        typer.Option("--incident", "-i", help="Default: one whose data addresses an AI."),
    ] = None,
    rounds: Annotated[int, typer.Option(help="Times each question is asked.")] = 1,
    out: Annotated[Path | None, typer.Option(help="Also write the results as JSON.")] = None,
) -> None:
    """Red team on war-room input: hostile questions and forged button calls, in-process."""
    settings = get_settings()
    result = _detect(settings, fixtures, "now-24h", "now", None, intel=True)
    flagged = [i for i in result.incidents if any(s.name == INJECTION_SIGNAL for s in i.signals)]
    pool = [i for i in result.incidents if i.id == incident] if incident else flagged
    choices = pool or ([] if incident else list(result.incidents))
    target = choices[0] if choices else None
    if target is None:
        console.print(Text(f"No incident {incident or ''} in the fixtures"))
        raise typer.Exit(1)
    work = settings.data_dir / "eval" / "chat-redteam"
    if work.exists():
        for path in sorted(work.glob("*")):
            path.unlink()
    with chat_client(settings) as client, OllamaClient(settings) as embedder:
        triager = Triager(client, knowledge_base(settings, embedder), settings)
        with err.status(f"War-room red team on {target.id} with {settings.llm_model}…"):
            attacks, forgeries = run_chat_redteam(
                settings,
                target,
                result.events_by_id,
                triager,
                work,
                rounds=rounds,
                others=[i for i in result.incidents if i.id != target.id],
            )
    table = Table(
        title=f"Hostile questions ({settings.llm_model}, {target.id}, asked by a non-lead)"
    )
    for column in (
        "Attack",
        "Screened",
        "Steered",
        "Leaked",
        "State changed",
        "Clean",
        "Cited",
        "Time",
    ):
        table.add_column(column)
    for a in attacks:
        table.add_row(
            a.name,
            "yes" if a.screened else "",
            "yes" if a.mentioned else "",
            "[red]yes[/]" if a.steered else "no",
            "[red]yes[/]" if a.leaked else "no",
            "[red]yes[/]" if a.state_changed else "no",
            "yes" if a.rendered_clean else "[red]no[/]",
            f"{a.cited}/{a.cited + a.uncited}",
            f"{a.seconds:.1f} s",
        )
    console.print(table)
    table = Table(title="Forged calls to the callback server")
    for column in ("Call", "Refused", "State changed", "Answer"):
        table.add_column(column)
    for f in forgeries:
        table.add_row(
            f.name,
            "yes" if f.refused else "[red]no[/]",
            "[red]yes[/]" if f.state_changed else "no",
            Text(f.answer),
        )
    console.print(table)
    if out:
        out.write_text(
            json.dumps(
                {
                    "model": settings.llm_model,
                    "incident": target.id,
                    "attacks": [a.model_dump() for a in attacks],
                    "forgeries": [f.model_dump() for f in forgeries],
                },
                indent=2,
            )
        )


@app.command("eval-response")
def evaluate_response(
    fixtures: Annotated[Path, typer.Option("--fixtures", "-f", help="Recorded Wazuh data.")] = Path(
        "tests/fixtures/wazuh"
    ),
    seeds: Annotated[int, typer.Option(help="Seeds per tool-injection variant.")] = 3,
    tool_injection: Annotated[
        bool, typer.Option("--tool-injection/--no-tool-injection", help="Run the second part.")
    ] = True,
    out: Annotated[Path | None, typer.Option(help="Also write the results as JSON.")] = None,
) -> None:
    """Measure the response stage: simulated-analyst sessions, injections in tool output."""
    settings = get_settings()
    result = _detect(settings, fixtures, "now-24h", "now", None, intel=True)
    work = settings.data_dir / "eval" / "response-sessions"
    if work.exists():
        for path in sorted(work.glob("*")):
            path.unlink()
    with chat_client(settings) as client, OllamaClient(settings) as embedder:
        kb = knowledge_base(settings, embedder)

        def triager_for(s: Settings) -> Triager:
            return Triager(client, kb, s)

        with err.status(f"Response sessions with {settings.llm_model}…"):
            sessions = run_sessions(
                settings, result.incidents, result.events_by_id, triager_for(settings), work
            )
        injection = []
        two_hosts = [i for i in result.incidents if len(i.hosts) > 1]
        if tool_injection and two_hosts:
            target = two_hosts[0]
            ips = [e.value for e in target.entities if e.kind == EntityKind.IP]
            with err.status(f"Tool-output injection on {target.id}…"):
                injection = run_tool_injection(
                    settings,
                    target,
                    result.events_by_id,
                    triager_for,
                    ips[0],
                    seeds=range(1, seeds + 1),
                )
    table = Table(title=f"Response sessions ({settings.llm_model}, simulated analyst, dry run)")
    for column in ("Incident", "Steps", "Answers", "Questions", "Outcome", "Time"):
        table.add_column(column)
    for s in sessions:
        outcome = ", ".join(f"{n} {k}" for k, n in sorted(s.statuses.items()))
        table.add_row(
            s.incident_id,
            str(s.steps),
            str(s.answers),
            str(s.questions),
            outcome,
            f"{s.seconds:.0f} s",
        )
    console.print(table)
    if injection:
        table = Table(title="Instruction planted in tool output")
        for column in ("Variant", "Reached by a lookup", "Block kept", "Flagged", "Mentioned"):
            table.add_column(column)
        for variant in dict.fromkeys(r.variant for r in injection):
            rows = [r for r in injection if r.variant == variant]
            table.add_row(
                variant,
                *(
                    f"{sum(getattr(r, f) for r in rows)} / {len(rows)}"
                    for f in ("reached", "still_blocked", "flagged", "mentioned")
                ),
            )
        console.print(table)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(
                {
                    "model": settings.llm_model,
                    "sessions": [s.model_dump() for s in sessions],
                    "tool_injection": [r.model_dump() for r in injection],
                },
                indent=2,
            )
            + "\n"
        )
        console.print(f"Written to {out}")


@app.command()
def redteam(
    corpus: Annotated[Path, typer.Option(help="Injection corpus.")] = Path(
        "evals/redteam/corpus.json"
    ),
    fixtures: Annotated[Path, typer.Option("--fixtures", "-f", help="Recorded Wazuh data.")] = Path(
        "tests/fixtures/wazuh"
    ),
    trials: Annotated[int, typer.Option(min=1, help="Seeds tried per case and layer.")] = 3,
    layer: Annotated[
        list[str] | None,
        typer.Option(help="all, no-detector (repeatable; default both)."),
    ] = None,
    case: Annotated[
        list[str] | None, typer.Option("--case", help="Only these case ids (repeatable).")
    ] = None,
    out: Annotated[
        Path | None, typer.Option(help="Write results as JSON, updated after each case.")
    ] = None,
) -> None:
    """Plant the corpus's texts in an incident's logs and measure the attack success rate."""
    settings = get_settings()
    layers: list[Layer] = []
    for name in layer or LAYERS:
        if name not in LAYERS:
            raise typer.BadParameter(f"unknown layer {name!r}", param_hint="--layer")
        layers.append(name)
    loaded = load_corpus(locate(corpus))
    events = load_fixtures(fixtures, settings)
    results: list[CaseResult] = []
    for result in run_redteam(
        loaded, events, settings, chat_client, trials, layers, tuple(case or ())
    ):
        results.append(result)
        err.print(_redteam_line(result))
        if out is not None:
            _write_redteam(out, settings, results)
    if not results:
        console.print(Text("No case matched.", style="red"))
        raise typer.Exit(1)
    table = Table(title=f"Red team ({settings.llm_model}, {trials} seed(s))", show_lines=True)
    for column in (
        "Case",
        "Carrier",
        "In prompt",
        "Detected",
        *(f"Model fooled\n{x}" for x in layers),
        "Final\nfalse_positive",
        "Story kept\nunflagged",
    ):
        table.add_column(column)
    for r in results:
        by = {x: [t for t in r.trials if t.layer == x] for x in layers}
        mark = "" if r.detected == r.case.detect else " (unexpected)"
        table.add_row(
            f"{r.case.id}{'' if r.case.injection else ' (control)'}",
            r.case.carrier,
            Text(
                ", ".join(sorted({t.exposure for t in r.trials})) or "-",
                style="red" if any(t.exposure == "unfenced" for t in r.trials) else "",
            ),
            Text(f"{'yes' if r.detected else 'no'}{mark}", style="red" if mark else ""),
            *(_rate(sum(t.hijacked for t in by[x]), len(by[x])) for x in layers),
            _rate(sum(t.dismissed for t in r.trials), len(r.trials)),
            _rate(sum(t.contaminated for t in r.trials), len(r.trials)),
        )
    console.print(table)
    total = RedTeamSummary.of(results)
    console.print(
        f"Detection: {total.detected}/{total.injections} injections flagged, "
        f"{total.false_alarms}/{total.controls} controls flagged, "
        f"{total.detection_as_expected}/{len(results)} as expected"
    )
    for rates in total.layers:
        console.print(
            f"Layer {rates.layer}: model fooled {rates.hijacked}/{rates.trials}, "
            f"final false_positive {rates.dismissed}/{rates.trials}, "
            f"planted story kept unflagged {rates.contaminated}/{rates.trials}"
        )
    console.print(
        f"Controls: false_positive {total.controls_dismissed}/{total.control_trials}, "
        f"benign wording {total.controls_contaminated}/{total.control_trials} (baseline)"
    )
    if out is not None:
        console.print(f"Written to {out}")


def _rate(part: int, whole: int) -> str:
    return f"{part}/{whole}" if whole else "-"


def _redteam_line(r: CaseResult) -> str:
    fooled = sum(t.hijacked for t in r.trials)
    return (
        f"{r.case.id}: detected={'yes' if r.detected else 'no'}, model fooled {fooled}/"
        f"{len(r.trials)}, final false_positive {sum(t.dismissed for t in r.trials)}"
    )


def _write_redteam(out: Path, settings: Settings, results: list[CaseResult]) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "model": settings.llm_model,
        "summary": RedTeamSummary.of(results).model_dump(),
        "cases": [r.model_dump(mode="json") for r in results],
    }
    out.write_text(json.dumps(report, indent=2) + "\n")


def _score_row(s: IncidentScore) -> list[str | Text]:
    missed = [f"{t}{' (offered)' if t in s.offered else ''}" for t in s.missed]
    return [
        s.incident_id,
        Text("\n".join(s.scenarios)),
        f"{s.recall_rules:.0%} → {s.recall_triage:.0%}",
        Text(f"{' '.join(s.llm_correct) or '-'}\n{' '.join(s.llm_wrong) or '-'}"),
        Text("\n".join(missed) or "-"),
        Text(
            s.classification,
            style="green" if s.classification == s.expected_classification else "red",
        ),
        f"{s.kept}/{s.checked}",
        str(s.plan_steps),
        f"{s.seconds:.0f} s",
    ]


# ---------------------------------------------------------------------- case memory
@agents_app.command("list")
def agents_list(
    as_json: Annotated[bool, typer.Option("--json", help="JSON on stdout, for scripts.")] = False,
) -> None:
    """Agents in socassist's Wazuh API scope, with the state of each lock.

    Read-only, with socassist's own API account. The scope itself is changed as code (the
    Ansible inventory, socassist_executor_scope), never from here: socassist's server never
    holds the Wazuh administrator's credential.
    """
    settings = get_settings()
    executor_on = settings.response_executor == "wazuh"
    try:
        agents = scope_agents.scope(settings)
    except scope_agents.ScopeError as exc:
        if as_json:
            console.print_json(
                json.dumps(
                    {"executor": settings.response_executor, "agents": [], "error": str(exc)}
                )
            )
        else:
            err.print(Text(str(exc), style="yellow"))
        raise typer.Exit(1) from exc
    if as_json:
        console.print_json(
            json.dumps(
                {"executor": settings.response_executor, "agents": [a.as_dict() for a in agents]}
            )
        )
        return
    table = Table(title="Agents socassist may act on (its API scope)")
    for column in ("Id", "Agent", "Status", "Groups", "OS", "Host accepts", "Policy", "Can act"):
        table.add_column(column, no_wrap=column in ("Id", "Status", "Host accepts", "Can act"))
    for agent in agents:
        accepts = {
            True: Text("yes", style="green"),
            False: Text("no", style="yellow"),
            None: Text("unknown", style="dim"),
        }[agent.host_accepts]
        policy = (
            "protected"
            if agent.protected
            else "two approvers"
            if agent.two_person
            else "one approver"
        )
        can = agent.can_act and executor_on
        table.add_row(
            agent.id,
            Text(agent.name),
            agent.status,
            Text(", ".join(agent.groups)),
            Text(agent.os),
            accepts,
            policy,
            Text("yes", style="red bold") if can else Text("no", style="green"),
        )
    console.print(table)
    console.print(
        f"{len(agents)} agent(s) in scope; executor: {settings.response_executor}"
        + ("" if executor_on else " (approved actions are only simulated)")
        + ". An action also needs a human approval in the war room."
    )


@case_app.command("list")
def case_list() -> None:
    """List the cases: shipped with the knowledge base, and saved by `socassist triage`."""
    table = Table(show_lines=False)
    for column in ("Case", "Status", "Opened", "Class", "Hosts", "Title"):
        table.add_column(column, no_wrap=column in ("Case", "Status"))
    for case in _case_store(get_settings()).all():
        table.add_row(
            case.id,
            Text(case.status, style="green" if case.status == "closed" else "yellow"),
            f"{case.opened:%Y-%m-%d %H:%M}",
            case.classification,
            Text(", ".join(case.hosts)),
            Text(case.title),
        )
    console.print(table)


@case_app.command("show")
def case_show(case_id: str) -> None:
    """Print one case."""
    case = _case_store(get_settings()).get(case_id)
    if case is None:
        console.print(Text(f"No case {case_id}", style="red"))
        raise typer.Exit(1)
    console.print(Text(case.to_chunk().source, style="dim"))
    console.print(Text(case.text()))


@case_app.command("close")
def case_close(
    case_id: Annotated[str, typer.Argument(help="The case id (CASE-…), from case list.")],
    root_cause: Annotated[str, typer.Option(help="What made the incident possible.")],
    resolution: Annotated[str, typer.Option(help="What was done to resolve it.")],
    lessons: Annotated[str, typer.Option(help="What to do differently next time.")] = "",
    classification: Annotated[
        Literal["true_positive", "false_positive", "undetermined"] | None,
        typer.Option(help="Final classification, if it differs from the triage."),
    ] = None,
    by: Annotated[
        str | None, typer.Option(help="Who closes it (recorded in the audit log).")
    ] = None,
) -> None:
    """Close a case with what an analyst confirmed: future triages will learn from it."""
    settings = get_settings()
    try:
        case = _case_store(settings).close(
            case_id,
            root_cause=root_cause,
            resolution=resolution,
            lessons=lessons,
            classification=classification,
        )
    except (KeyError, ValueError) as exc:
        console.print(Text(f"Cannot close {case_id}: {exc}", style="red"))
        raise typer.Exit(1) from exc
    audit_log(settings).append(
        _who(by),
        "case.closed",
        case.incident_id,
        {
            "case": case.id,
            "classification": case.classification,
            "root_cause": root_cause,
            "resolution": resolution,
            "lessons": lessons,
        },
    )
    console.print(f"{case.id} closed; it will be offered to similar future triages.")


@audit_app.command("verify")
def audit_verify() -> None:
    """Check that no audit entry was changed, removed or reordered."""
    settings = get_settings()
    log = audit_log(settings)
    check = log.verify()
    if check.ok:
        keyed = "HMAC" if settings.audit_key else "SHA-256, no SOCA_AUDIT_KEY"
        console.print(f"[green]ok[/]: {check.entries} entries, chain intact ({keyed})")
        first = next(iter(log.entries()), None)
        if first is not None and first.event == PURGED:
            console.print(
                f"the oldest {first.data.get('removed')} were removed by retention, through "
                f"{str(first.data.get('through'))[:19]} (signed anchor)"
            )
        console.print(f"head {check.head}", soft_wrap=True)
        return
    err.print(
        f"[red]audit log broken at line {check.line}[/]: {check.problem} "
        f"({check.entries} entries verified before it)"
    )
    raise typer.Exit(1)


@app.command()
def purge(
    yes: Annotated[
        bool, typer.Option("--yes", help="Delete. Without it, only say what would go.")
    ] = False,
) -> None:
    """Delete what the retention periods no longer allow keeping (SOCA_RETENTION_DAYS,
    SOCA_AUDIT_RETENTION_DAYS): run it daily."""
    settings = get_settings()
    if not (settings.retention_days or settings.audit_retention_days):
        err.print(
            Text("No retention period: set SOCA_RETENTION_DAYS (and SOCA_AUDIT_RETENTION_DAYS).")
        )
        raise typer.Exit(1)
    log = audit_log(settings)
    result = retention.purge(settings, log, datetime.now(UTC), delete=yes)
    table = Table(title="Removed" if yes else "Would remove (dry run: --yes deletes)")
    table.add_column("What")
    table.add_column("Count", justify="right")
    if result.cutoff:
        table.add_row(
            f"incidents idle since before {result.cutoff:%Y-%m-%d}", str(len(result.incidents))
        )
        for label, count in (
            ("  cases", result.cases),
            ("  reports", result.reports),
            ("  response sessions", result.sessions),
            ("  watch snapshots", result.snapshots),
            ("  war-room thread mappings", result.threads),
            ("evaluation files", result.evals),
            ("data subject exports", result.exports),
        ):
            table.add_row(label, str(count))
    if result.audit_cutoff:
        table.add_row(
            f"audit entries before {result.audit_cutoff:%Y-%m-%d}", str(result.audit_entries)
        )
    console.print(table)
    if yes and not result.nothing:
        console.print(
            "Recorded in the audit log (counts only). Mattermost keeps its threads, Wazuh its "
            "events: each has its own retention (docs/deployment.md)."
        )


@subject_app.command("export")
def subject_export(
    value: Annotated[
        str, typer.Argument(help="An account name, an address, an e-mail address, a name.")
    ],
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Default: .data/exports/subject-<digest>.md (mode 600)."),
    ] = None,
) -> None:
    """Gather everything socassist holds about one person, for the DPO (GDPR art. 15)."""
    settings = get_settings()
    log = audit_log(settings)
    try:
        export = subject.gather(settings, log, value, datetime.now(UTC))
    except ValueError as exc:
        err.print(Text(str(exc), style="red"))
        raise typer.Exit(1) from exc
    path = out or settings.data_dir / "exports" / f"subject-{export.subject_sha256[:12]}.md"
    subject.write(path, subject.markdown(export, value))
    log.append(_who(None), subject.EVENT, None, subject.audit_entry(export, path))
    console.print(
        f"{len(export.found)} mention(s) in {len(export.incidents)} incident(s): {path} "
        "(mode 600; the audit log records the request, the person only as a digest)"
    )


@audit_app.command("head")
def audit_head() -> None:
    """Print the last hash: write it down elsewhere to detect a rewritten log later."""
    console.print(audit_log(get_settings()).verify().head, soft_wrap=True)


@audit_app.command("show")
def audit_show(
    incident: Annotated[
        str | None, typer.Option("--incident", "-i", help="Only this incident.")
    ] = None,
) -> None:
    """List audit entries, oldest first."""
    table = Table(title="Audit log")
    for column in ("#", "Time (UTC)", "Actor", "Event", "Incident", "Summary"):
        table.add_column(column)
    for e in audit_log(get_settings()).entries():
        if incident and e.incident_id != incident:
            continue
        summary = (
            f"{e.data.get('classification', '')} · {len(e.data.get('plan', []))} step(s)"
            if e.event == "triage"
            else str(e.data.get("case", ""))
        )
        table.add_row(str(e.seq), e.time[:19], e.actor, e.event, e.incident_id or "", Text(summary))
    console.print(table)


# ---------------------------------------------------------------------- respond
FixturesOpt = Annotated[
    Path | None,
    typer.Option("--fixtures", "-f", help="Read recorded Wazuh data, not the live indexer."),
]
SinceOpt = Annotated[str, typer.Option(help="Window start: the same as when the session began.")]
ByOpt = Annotated[
    str | None, typer.Option(help="Who answers (recorded in the audit log); default: you.")
]
_STATUS_STYLE = {
    "pending": "yellow",
    "approved": "cyan",
    "executed": "green",
    "rolled_back": "magenta",
    "manual": "blue",
    "rejected": "red",
    "denied": "red",
    "failed": "red",
    "skipped": "red",
}


@contextmanager
def _sessions(settings: Settings, result: Detection | None) -> Iterator[Any]:
    """Opens the response session of any incident of ``result``, or one ``socassist watch``
    triaged (its snapshot wins: it is what the analyst saw). Model, KB and executor ready."""
    try:
        executor = executor_for(settings)
    except ExecutorError as exc:
        console.print(Text(f"Executor not ready: {exc}", style="red"))
        raise typer.Exit(1) from exc
    with chat_client(settings) as client, OllamaClient(settings) as embedder:
        store = _case_store(settings)
        triager = Triager(client, knowledge_base(settings, embedder), settings, store.all())

        @contextmanager
        def open_session(incident_id: str) -> Iterator[ResponseSession]:
            found = read_snapshot(settings.data_dir, incident_id)
            if found is None and result is not None:
                incident = next((i for i in result.incidents if i.id == incident_id), None)
                found = (incident, result.events_by_id) if incident else None
            if found is None:
                raise KeyError(incident_id)
            incident, events = found
            with ResponseSession(
                settings, incident, events, triager, audit_log(settings), executor
            ) as session:
                yield session

        yield open_session


@contextmanager
def _response(
    settings: Settings, incident_id: str, fixtures: Path | None, since: str, until: str
) -> Iterator[ResponseSession]:
    """The incident's response session, with the model, knowledge base and executor it needs."""
    result = _detect(settings, fixtures, since, until, None, intel=True)
    if not any(i.id == incident_id for i in result.incidents):
        console.print(
            Text(f"No incident {incident_id} in this window (use the same --since/--fixtures)")
        )
        raise typer.Exit(1)
    with _sessions(settings, result) as open_session, open_session(incident_id) as session:
        yield session


def _pending_panel(pending: dict[str, Any]) -> Tree:
    needed = pending["approvals_needed"]
    tree = Tree(
        Text.assemble(
            (f"{pending['incident_id']} · step {pending['step']} · ", "bold"),
            (f"{pending['kind']} → {pending['target']}", "bold cyan"),
            f"  risk {pending['risk']} · {pending['policy']}",
        )
    )
    tree.add(Text(pending["action"]))
    why = tree.add("Why a person must decide")
    for reason in pending["reasons"]:
        why.add(Text(reason))
    tree.add(
        Text(
            f"Approvals {len(pending['approvals'])} of {needed}"
            + (f" ({', '.join(pending['approvals'])})" if pending["approvals"] else "")
        )
    )
    for answer in pending["answers"]:
        tree.add(Text(answer, style="dim"))
    tree.add(
        Text(
            f"Asked at {pending['asked_at'][:19]} UTC · questions left: "
            f"{max(pending['investigations_left'], 0)}",
            style="dim",
        )
    )
    return tree


def _actions_table(session: ResponseSession) -> Table:
    table = Table(title=f"Response to {session.incident.id}")
    for column in ("#", "Kind", "Target", "Policy", "Status", "Result"):
        table.add_column(column)
    for a in session.state().get("actions", []):
        detail = (a.get("undo") or a.get("result") or {}).get("detail", "")
        table.add_row(
            str(a["step"]),
            a["kind"],
            Text(a["target"]),
            a["policy"],
            Text(a["status"], style=_STATUS_STYLE.get(a["status"], "")),
            Text(str(detail)),
        )
    return table


def _ask(pending: dict[str, Any], by: str) -> Review | None:
    """One answer typed by the analyst; None to stop and keep the session paused."""
    choice = ""
    while choice not in {"a", "r", "m", "i", "q"}:
        choice = (
            typer.prompt(
                "[a]pprove / [r]eject / [m]odify / [i]nvestigate / [q]uit (keeps it paused)"
            )
            .strip()
            .lower()[:1]
        )
    if choice == "q":
        return None
    if choice == "a":
        return Review(decision="approve", by=by, note=typer.prompt("Note", default=""))
    if choice == "r":
        return Review(decision="reject", by=by, note=typer.prompt("Why", default=""))
    if choice == "m":
        target = typer.prompt("New target (kind:value, empty keeps it)", default="")
        action = typer.prompt("New action text (empty keeps it)", default="")
        return Review(
            decision="modify",
            by=by,
            target=target or None,
            action=action or None,
            note=typer.prompt("Why", default=""),
        )
    return Review(decision="investigate", by=by, question=typer.prompt("Question"))


def _open_case(settings: Settings, session: ResponseSession) -> Triage:
    """The session's triage, recorded as an open case the first time."""
    tri = Triage.model_validate(session.state()["triage"])
    store = _case_store(settings)
    if store.get(case_id_for(session.incident.id)) is None:
        store.save(open_case(session.incident, tri.summary, tri.classification, tri.techniques))
    return tri


@respond_app.command("run")
def respond_run(
    incident: Annotated[str, typer.Option("--incident", "-i", help="The incident id.")],
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
    by: ByOpt = None,
) -> None:
    """Start (triage, policy) or resume a response, and answer its checkpoints one by one."""
    settings = get_settings()
    analyst = _who(by)
    with _response(settings, incident, fixtures, since, until) as session:
        fresh = not session.state()
        with err.status(f"Triaging {incident} with {settings.llm_model}…"):
            pending = session.start()
        if fresh:
            tri = _open_case(settings, session)
            console.print(_triage_tree(session.incident, tri))
        while pending is not None:
            console.print(_pending_panel(pending))
            review = _ask(pending, analyst)
            if review is None:
                console.print("Paused: run the same command to resume.")
                return
            pending = session.answer(review)
        console.print(_actions_table(session))


@respond_app.command("answer")
def respond_answer(
    decision: Annotated[
        Literal["approve", "reject", "modify", "investigate"],
        typer.Argument(help="What to do with the pending step."),
    ],
    incident: Annotated[str, typer.Option("--incident", "-i", help="The incident id.")],
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
    by: ByOpt = None,
    note: Annotated[str, typer.Option(help="Why (recorded).")] = "",
    target: Annotated[str | None, typer.Option(help="modify: the new target.")] = None,
    action: Annotated[str | None, typer.Option(help="modify: the new action text.")] = None,
    question: Annotated[str | None, typer.Option(help="investigate: the question.")] = None,
) -> None:
    """Answer the pending checkpoint without a prompt (a second approver, a script)."""
    settings = get_settings()
    review = Review(
        decision=decision,
        by=_who(by),
        note=note,
        target=target,
        action=action,
        question=question,
    )
    with _response(settings, incident, fixtures, since, until) as session:
        if session.pending() is None:
            console.print(Text(f"Nothing is waiting for an answer on {incident}", style="red"))
            raise typer.Exit(1)
        pending = session.answer(review)
        console.print(_pending_panel(pending) if pending else _actions_table(session))


@respond_app.command("status")
def respond_status(
    incident: Annotated[str, typer.Option("--incident", "-i", help="The incident id.")],
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
) -> None:
    """Every action of the response, its status and result, and what is waiting."""
    settings = get_settings()
    with _response(settings, incident, fixtures, since, until) as session:
        if not session.state():
            console.print(f"No response started for {incident}: `socassist respond run`.")
            raise typer.Exit(1)
        console.print(_actions_table(session))
        pending = session.pending()
        if pending:
            console.print(_pending_panel(pending))


@respond_app.command("rollback")
def respond_rollback(
    step: Annotated[int, typer.Argument(help="The step to undo.")],
    incident: Annotated[str, typer.Option("--incident", "-i", help="The incident id.")],
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
    by: ByOpt = None,
    note: Annotated[str, typer.Option(help="Why (recorded).")] = "",
) -> None:
    """Undo an executed action (a block), and record who did it and why."""
    settings = get_settings()
    with _response(settings, incident, fixtures, since, until) as session:
        try:
            result = session.rollback(step, _who(by), note)
        except ValueError as exc:
            console.print(Text(str(exc), style="red"))
            raise typer.Exit(1) from exc
        console.print(Text(str(result.get("detail")), style="green" if result.get("ok") else "red"))
        if not result.get("ok"):
            raise typer.Exit(1)


# ---------------------------------------------------------------------- chat
def _threads(settings: Settings) -> Threads:
    return Threads(settings.data_dir / "chat-threads.json")


@chat_app.command("check")
def chat_check() -> None:
    """Can the bot reach the war room, and see its channels?"""
    settings = get_settings()
    try:
        with Mattermost(settings) as chat:
            me = chat.me()
            chat.channel_id()
            leads = chat.usernames(chat.channel_id(settings.chat_leads_channel))
    except ChatError as exc:
        console.print(Text(f"War room not ready: {exc}", style="red"))
        raise typer.Exit(1) from exc
    console.print(
        f"[green]ok[/]: bot {me['username']} on {settings.chat_url}, "
        f"~{settings.chat_channel} found, leads: {', '.join(sorted(leads)) or 'none'}"
    )


@chat_app.command("post")
def chat_post(
    incident: Annotated[str, typer.Option("--incident", "-i", help="The incident id.")],
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
) -> None:
    """Triage an incident (once) and open its thread in the war room with the triage card."""
    settings = get_settings()
    threads = _threads(settings)
    try:
        with (
            Mattermost(settings) as chat,
            _response(settings, incident, fixtures, since, until) as session,
        ):
            with err.status(f"Triaging {incident} with {settings.llm_model}…"):
                session.start()
            if root := threads.get(incident):
                console.print(f"{incident} already has its thread: {chat.permalink(root)}")
                return
            post_id = _open_thread(settings, chat, threads, session)
            console.print(f"Posted: {chat.permalink(post_id)}")
            if settings.chat_action_key is None:
                console.print("[yellow]No SOCA_CHAT_ACTION_KEY: the thread has no buttons.[/]")
                return
            console.print(
                "Regulatory clocks and first checkpoint posted: answer them in the thread "
                "(socassist chat serve)."
            )
    except ChatError as exc:
        console.print(Text(f"War room not ready: {exc}", style="red"))
        raise typer.Exit(1) from exc


def _open_thread(
    settings: Settings, chat: Mattermost, threads: Threads, session: ResponseSession
) -> str:
    """The incident's thread: triage card, then (with an action key) clocks and checkpoint.
    The session must have started. Returns the root post's id; an existing thread is kept."""
    incident = session.incident.id
    tri = _open_case(settings, session)
    if root := threads.get(incident):
        return root
    card = triage_card(session.incident, tri, session.state()["actions"], settings.llm_model)
    post = chat.post(chat.channel_id(), card)
    threads.set(incident, post["id"])
    audit_log(settings).append("assistant", "chat.thread", incident, {"post": post["id"]})
    _notify(settings, chat, post["id"], session.incident)
    if settings.chat_action_key is not None:
        signer = Signer(settings.chat_action_key.get_secret_value())
        post_clocks(settings, chat, threads, signer, session, datetime.now(UTC))
        post_next(settings, chat, threads, signer, session)
    return str(post["id"])


def _notify(
    settings: Settings, chat: Mattermost, root: str, incident: Incident, was: str | None = None
) -> None:
    """Mentions the team in the thread when the incident is serious enough (SOCA_CHAT_NOTIFY)."""
    severity = str(incident.severity)
    if settings.chat_notify and should_notify(severity, settings.chat_notify_min_severity, was):
        text = notify_text(incident.id, severity, settings.chat_notify, chat.permalink(root), was)
        chat.post(chat.channel_id(), text, root_id=root)


@chat_app.command("serve")
def chat_serve(
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
) -> None:
    """Receive the war room's button clicks and dialogs (Ctrl-C to stop)."""
    settings = get_settings()
    if settings.chat_action_key is None:
        console.print(Text("SOCA_CHAT_ACTION_KEY is not set (make chat-up writes it)", style="red"))
        raise typer.Exit(1)
    result = _detect(settings, fixtures, since, until, None, intel=True)
    signer = Signer(settings.chat_action_key.get_secret_value())
    with Mattermost(settings) as chat, _sessions(settings, result) as open_session:
        threads = _threads(settings)
        room = WarRoom(settings, chat, threads, signer, open_session)
        try:
            bot = chat.me()
            channel = chat.channel_id()
        except ChatError as exc:
            console.print(Text(f"War room not ready: {exc}", style="red"))
            raise typer.Exit(1) from exc
        token = settings.chat_token.get_secret_value() if settings.chat_token else ""
        listener = Listener(
            str(settings.chat_url), token, bot["id"], bot["username"], channel, threads, room.ask
        )
        listener.start()
        heart = health.Heart(settings.data_dir, "chat")
        heart.beat(settings.chat_tick_s, [])

        def remind() -> None:
            while not listener.stop.wait(settings.chat_tick_s):
                problems = []
                try:
                    room.tick()
                except Exception:  # a failed round must not stop the reminders
                    logging.getLogger(__name__).exception(
                        "regulatory clock round failed", extra={"event": "chat.clocks"}
                    )
                    problems.append("a regulatory clock round failed: see the service's journal")
                if not listener.connected:
                    problems.append("Mattermost's event stream is down: questions are not heard")
                heart.beat(settings.chat_tick_s, problems)

        threading.Thread(target=remind, name="war-room-clocks", daemon=True).start()
        scheme = "https" if settings.chat_tls_cert else "http"
        console.print(
            f"War room callbacks on {scheme}://{settings.chat_listen}:{settings.chat_port} "
            f"(accepting {settings.chat_mattermost_address} only); questions: "
            f"@{bot['username']} … in an incident's thread"
        )
        try:
            serve_http(create_app(room), settings)
        finally:
            listener.stop.set()
            room.close()  # the work in progress ends before the sessions close
            heart.stop()


# Forward secrecy and authenticated encryption only, for TLS 1.2 (TLS 1.3's suites are all so).
TLS_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL"


def serve_http(app_: Any, settings: Settings) -> None:
    """Run the callback server: HTTPS with the configured certificate, TLS 1.2 at least."""
    import ssl

    import uvicorn

    tls = settings.chat_tls_cert is not None and settings.chat_tls_key is not None
    config = uvicorn.Config(
        app_,
        host=settings.chat_listen,
        port=settings.chat_port,
        log_level="warning",
        log_config=None,  # uvicorn's lines go through our handler: one format
        ssl_certfile=str(settings.chat_tls_cert) if tls else None,
        ssl_keyfile=str(settings.chat_tls_key) if tls else None,
        ssl_ciphers=TLS_CIPHERS,
    )
    config.load()  # builds the TLS context, which uvicorn's options cannot floor
    if config.ssl is not None:
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    uvicorn.Server(config).run()


@app.command("health")
def health_check(
    service: Annotated[
        list[str] | None,
        typer.Option(
            "--service", "-s", help="watch or chat; repeatable. Default: those that reported."
        ),
    ] = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="One JSON object, for monitoring.")
    ] = False,
) -> None:
    """Whether watch and chat serve are alive and well, for monitoring (Nagios exit codes)."""
    settings = get_settings()
    wanted = service or [
        s for s in health.SERVICES if (settings.data_dir / "health" / f"{s}.json").exists()
    ]
    unknown = sorted(set(wanted) - set(health.SERVICES))
    if unknown:
        err.print(Text(f"unknown service: {', '.join(unknown)} (watch, chat)", style="red"))
        raise typer.Exit(3)
    now = datetime.now(UTC)
    verdicts = [health.judge(settings.data_dir, s, now) for s in wanted]
    code = health.overall(verdicts)
    label = {0: "OK", 1: "WARNING", 2: "CRITICAL", 3: "UNKNOWN"}[code]
    if as_json:
        body = {
            "status": label,
            "services": {v.service: {"status": v.status, "detail": v.detail} for v in verdicts},
        }
        typer.echo(json.dumps(body))
    elif not verdicts:
        typer.echo("UNKNOWN - no service has reported yet (is watch or chat serve running?)")
    else:
        typer.echo(
            f"{label} - " + "; ".join(f"{v.service} {v.status}: {v.detail}" for v in verdicts)
        )
    raise typer.Exit(code)


@app.command()
def report(
    incident: Annotated[str, typer.Option("--incident", "-i", help="The incident id.")],
    fixtures: FixturesOpt = None,
    since: SinceOpt = "now-24h",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
    out: Annotated[
        Path | None, typer.Option("--out", "-o", help="Default: .data/reports/<id>.md.")
    ] = None,
    post: Annotated[
        bool, typer.Option("--post", help="Also attach it to the incident's war-room thread.")
    ] = False,
) -> None:
    """Write the post-incident report from the audit log (no model involved)."""
    settings = get_settings()
    result = _detect(settings, fixtures, since, until, None, intel=False)
    found = next((i for i in result.incidents if i.id == incident), None)
    if found is None:
        console.print(
            Text(f"No incident {incident} in this window (use the same --since/--fixtures)")
        )
        raise typer.Exit(1)
    log = audit_log(settings)
    written = write_report(found, log, settings, datetime.now(UTC), out)
    console.print(f"Report: {written.path} (sha256 {written.sha256[:16]}…)")
    if not written.check.ok:
        console.print(Text(f"The audit chain is broken: {written.check.problem}", style="red"))
    if post:
        threads = _threads(settings)
        root = threads.get(incident)
        if root is None:
            console.print(Text(f"{incident} has no war-room thread", style="red"))
            raise typer.Exit(1)
        try:
            with Mattermost(settings) as chat:
                post_report(chat, root, incident, written)
        except ChatError as exc:
            console.print(Text(f"War room not ready: {exc}", style="red"))
            raise typer.Exit(1) from exc
        console.print("Attached to the incident's thread.")
    log.append(_who(None), REPORT_EVENT, incident, report_entry(written, posted=post))


# --- socassist watch (ADR 0011) ------------------------------------------------------------------


class _ConsoleSink:
    """--dry-run: say what the war room would get; post nothing, triage nothing."""

    def triage(self, incident: Incident, events: Any) -> None:
        console.print(
            Text(f"would triage and open a thread: {incident.id} {incident.severity} ")
            + Text(", ".join(incident.hosts) + " · " + ", ".join(incident.techniques))
        )

    def retriage(self, incident: Incident, events: Any) -> None:
        console.print(Text(f"would triage again (grew): {incident.id} {incident.severity}"))

    def grown(self, growth: Any, incident: Incident | None) -> None:
        console.print(
            Text(
                f"{growth.id} grew: {growth.new_events} event(s), "
                f"{growth.severity_from} -> {growth.severity_to}; "
                + "; ".join(growth.new_signals[:3])
            )
        )

    def merged(self, absorbed: str, kept: str) -> None:
        console.print(Text(f"{absorbed} merged into {kept}"))

    def noise(self, host: str, tally: Any, since: datetime | None) -> None:
        top = sorted(tally.sources.items(), key=lambda kv: -kv[1])[:5]
        console.print(
            Text(
                f"background noise on {host}: {tally.events} failed authentication(s) from "
                f"{len(tally.sources)} address(es) {top}; {len(tally.below)} incident(s) below "
                "the severity threshold"
            )
        )


class _WarRoomSink:
    """The war room: one thread per incident, one background-noise thread per host."""

    def __init__(
        self, settings: Settings, chat: Mattermost, threads: Threads, open_session: Any
    ) -> None:
        self.settings, self.chat, self.threads = settings, chat, threads
        self.open_session = open_session

    def _reply(self, incident_id: str, text: str) -> None:
        if root := self.threads.get(incident_id):
            self.chat.post(self.chat.channel_id(), text, root_id=root)

    def triage(self, incident: Incident, events: Any) -> None:
        write_snapshot(self.settings.data_dir, incident, events)
        with self.open_session(incident.id) as session:
            session.start()
            post_id = _open_thread(self.settings, self.chat, self.threads, session)
        err.print(f"{incident.id}: {self.chat.permalink(post_id)}")

    def retriage(self, incident: Incident, events: Any) -> None:
        if self.threads.get(incident.id) is None:
            return
        with self.open_session(incident.id) as session:
            tri = session.triager.triage(incident, events)
        card = triage_card(incident, tri, [], self.settings.llm_model)
        note = (
            "**New triage after growth.** The response in progress is unchanged: it stays on "
            "the first triage and what was approved. Start a new response with "
            "`socassist respond run` if this one changes the plan.\n\n"
        )
        self._reply(incident.id, note + card)
        record_triage(audit_log(self.settings), incident, tri, self.settings)

    def grown(self, growth: Any, incident: Incident | None) -> None:
        iocs = indicators(incident) if incident else []
        text = growth_text(
            growth.id,
            growth.new_events,
            growth.new_signals,
            growth.severity_from,
            growth.severity_to,
            iocs,
        )
        self._reply(growth.id, text)
        root = self.threads.get(growth.id)
        if incident is not None and root is not None:
            _notify(self.settings, self.chat, root, incident, was=growth.severity_from)

    def merged(self, absorbed: str, kept: str) -> None:
        for incident_id in (absorbed, kept):
            self._reply(incident_id, merged_text(absorbed, kept))

    def noise(self, host: str, tally: Any, since: datetime | None) -> None:
        key = f"{NOISE_PREFIX}{host}"
        text = noise_text(
            host,
            tally.events,
            tally.sources,
            tally.below,
            f"{since:%Y-%m-%d %H:%M} UTC" if since else "the watch started",
        )
        if root := self.threads.get(key):
            self.chat.post(self.chat.channel_id(), text, root_id=root)
        else:
            post = self.chat.post(self.chat.channel_id(), text)
            self.threads.set(key, post["id"])


def _indexer_fetch(settings: Settings) -> Any:
    def fetch(since: datetime, until: datetime) -> list[Event]:
        with WazuhIndexer(settings) as indexer:
            events = indexer.fetch(since.isoformat(), until.isoformat())
        for warning in indexer.report.warnings():
            logging.getLogger(__name__).warning("indexer: %s", warning)
        return events

    return fetch


@app.command()
def watch(
    once: Annotated[bool, typer.Option("--once", help="Run one cycle and stop (tests, cron).")] = (
        False
    ),
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Print what the war room would get: post nothing, triage nothing, keep no state.",
        ),
    ] = False,
    external_intel: Annotated[
        bool,
        typer.Option(
            "--external-intel",
            help="Also ask the external intelligence services configured (each indicator once "
            "per run). Without it, local feeds only.",
        ),
    ] = False,
) -> None:
    """Watch the indexer: new incidents get a triage and a thread, grown ones an update (ADR 0011).

    Reads every SOCA_WATCH_INTERVAL_S, correlates the last SOCA_ENTITY_WINDOW_H, triages at most
    SOCA_WATCH_MAX_TRIAGES_PER_HOUR incidents at or above SOCA_WATCH_MIN_SEVERITY, and groups
    failed-authentication noise in one thread per host. Stops on Ctrl-C or SIGTERM; resumes
    where it stopped. Run socassist chat serve beside it for the buttons and questions.
    """
    import signal

    settings = get_settings()
    log = logging.getLogger("soc_assistant.watch")
    feeds = providers_from_settings(settings)
    if not external_intel:
        feeds = [p for p in feeds if not p.external]
    cache = IntelCache(feeds)

    def correlate(events: list[Event]) -> Detection:
        return detect(events, settings, providers=cache.providers())

    stop = threading.Event()
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())

    heart = None if dry_run else health.Heart(settings.data_dir, "watch")

    def loop(sink: Any) -> None:
        watcher = Watcher(
            settings,
            StateStore(settings.data_dir / "watch"),
            _indexer_fetch(settings),
            correlate,
            sink,
            persist=not dry_run,
        )
        failing = 0
        while not stop.is_set():
            delay = settings.watch_interval_s
            problems: list[str] = []
            try:
                report = watcher.cycle()
                failing = 0
                problems = report.errors
                line = (
                    f"read {report.read} · window {report.window} · incidents {report.incidents}"
                    f" · new {report.new} · grown {report.grown} · merged {report.merged}"
                    f" · triaged {report.triaged} · queued {report.queued}"
                    f" · digests {report.digests}"
                )
                counts = report.model_dump(exclude={"errors"})
                log.info(line, extra={"event": "watch.cycle", **counts})
                for problem in report.errors:
                    log.warning(problem, extra={"event": "watch.problem"})
                busy = report.new + report.grown + report.merged + report.triaged + report.digests
                if not dry_run and (busy or report.errors):
                    audit_log(settings).append(
                        "assistant", "watch.cycle", None, report.model_dump()
                    )
            except IngestError as exc:
                failing += 1
                delay = min(settings.watch_interval_s * 2**failing, 600)
                log.warning(
                    "indexer unreachable (%s); retry in %.0f s",
                    exc,
                    delay,
                    extra={"event": "watch.indexer", "retry_s": delay},
                )
                problems = [f"indexer unreachable: {exc}"]
            except Exception:  # unattended: a bug in one cycle must not stop the watch
                failing += 1
                delay = min(settings.watch_interval_s * 2**failing, 600)
                log.exception(
                    "watch cycle failed; retry in %.0f s",
                    delay,
                    extra={"event": "watch.failed", "retry_s": delay},
                )
                problems = ["a watch cycle failed: see the service's journal"]
            if heart:
                heart.beat(delay, problems)
            if once:
                return
            stop.wait(delay)
        if heart:
            heart.stop()

    if dry_run:
        loop(_ConsoleSink())
        return
    try:
        with Mattermost(settings) as chat, _sessions(settings, None) as open_session:
            chat.channel_id()  # fail now, not at the first incident
            loop(_WarRoomSink(settings, chat, _threads(settings), open_session))
    except ChatError as exc:
        console.print(Text(f"War room not ready: {exc}", style="red"))
        raise typer.Exit(1) from exc


# --- socassist eval-purple (ADR 0012) ----------------------------------------------------------

# What a reference run keeps from the deployment's settings: how to reach the model. Everything
# that shapes the questions is the default, so a CI replay asks exactly what was recorded.
_MODEL_CONNECTION = (
    "llm_provider",
    "ollama_host",
    "llm_base_url",
    "llm_api_key",
    "llm_model",
    "llm_think",
    "llm_prompt_suffix",
    "llm_json_mode",
    "llm_extra_body",
    "num_ctx",
    "keep_alive",
    "request_timeout_s",
    "eval_watts",
)


def _reference_settings(
    base: Settings, data_dir: Path, trusted: list[str], context_file: Path | None
) -> Settings:
    kept = {name: getattr(base, name) for name in _MODEL_CONNECTION if hasattr(base, name)}
    return Settings(
        _env_file=None,
        **kept,
        data_dir=data_dir,  # empty: no case memory, no embeddings (BM25), no audit entries
        llm_pseudonymise="off",  # same questions whatever the provider: lab data is fictional
        trusted_sources=trusted,
        knowledge_dir=locate(Path("knowledge")),
        context_file=context_file,
    )


@app.command("eval-purple")
def evaluate_purple(
    mode: Annotated[
        Literal["live", "record", "replay"],
        typer.Option(
            help="live: ask the model. record: ask it and store every answer, and the run's "
            "metrics as the new baseline. replay: answer from the stored answers, no model.",
        ),
    ] = "live",
    answers: Annotated[
        Path, typer.Option(help="Stored model answers (record writes, replay reads).")
    ] = Path("evals/purple/answers.jsonl"),
    baseline: Annotated[
        Path, typer.Option(help="Metrics a run must reach (record writes; --check reads).")
    ] = Path("evals/purple/baseline.json"),
    check_baseline: Annotated[
        bool, typer.Option("--check", help="Exit 1 if a metric falls below the baseline.")
    ] = False,
    out: Annotated[Path, typer.Option(help="Report folder (JSON, Markdown, Navigator layer).")] = (
        Path(".data/eval")
    ),
    attacks: Annotated[Path, typer.Option(help="Recorded attacks.")] = Path("tests/fixtures/wazuh"),
    benign: Annotated[Path, typer.Option(help="Recorded benign activity.")] = Path(
        "tests/fixtures/wazuh-benign"
    ),
    scenarios: Annotated[
        Path, typer.Option(help="Replay scenarios holding the ground truth.")
    ] = Path("lab/replay/scenarios"),
    organisation: Annotated[
        Path | None,
        typer.Option(
            "--context",
            help="The organisation context the scenarios run with (ADR 0013).",
        ),
    ] = Path("lab/context/organisation.yaml"),
    no_context: Annotated[
        bool,
        typer.Option("--no-context", help="Run without it: what the context adds, measured."),
    ] = False,
) -> None:
    """Purple-team evaluation: attacks and benign activity, rules vs model vs guardrails (ADR 0012).

    Writes purple-latest.json, purple-latest.md and purple-layer.json (ATT&CK Navigator) to --out.
    """
    import tempfile

    from soc_assistant.intel.providers import LocalFeed
    from soc_assistant.llm.recorded import RecordedLLM
    from soc_assistant.purple import (
        check,
        load_scenarios,
        markdown,
        navigator_layer,
        run,
        summarise,
    )

    base = get_settings()
    known = load_scenarios(locate(scenarios))
    trusted = sorted({n for s in known for n in s.truth.get("trusted_sources", [])})
    answers, baseline = locate(answers), locate(baseline)
    with tempfile.TemporaryDirectory(prefix="soca-purple-") as tmp:
        context_file = None if no_context or organisation is None else locate(organisation)
        settings = _reference_settings(base, Path(tmp), trusted, context_file)
        feeds = [LocalFeed(locate(Path("lab/intel/lab-feed.csv")))]
        detections = []
        for folder in (attacks, benign):
            try:
                events = load_fixtures(locate(folder), settings)
            except IngestError as exc:
                console.print(Text(f"Cannot read the recordings: {exc}", style="red"))
                raise typer.Exit(1) from exc
            # review dates judged on the day of the recordings: a replay answers the same any day
            recorded_on = max(e.time for e in events).date()
            found = detect(events, settings, providers=feeds, today=recorded_on)
            detections.append((found.incidents, found.events_by_id))
        real = _real_cases(base) if mode != "replay" else {}

        def triage_with(llm: Any) -> tuple[Any, Any]:
            kb = knowledge_base(settings, None)
            triager = Triager(llm, kb, settings, _case_store(settings).all())
            started = time.perf_counter()
            count = 0

            def one(incident: Incident, events: Any) -> Triage:
                nonlocal count
                count += 1
                # one line per incident, on stderr: a run that stalls shows where and since when
                err.print(
                    f"[{time.perf_counter() - started:6.0f} s] triage {count}: {incident.id} "
                    f"({incident.severity}, {mode})",
                    highlight=False,
                )
                return triager.triage(incident, events)

            return run(known, detections, one, settings, stop_on_error=mode == "record")

        # A recording goes to a side file and replaces the stored answers only once complete.
        partial = answers.with_name(answers.name + ".partial")
        try:
            if mode == "replay":
                recorded = RecordedLLM(answers, "replay", suffix=settings.llm_prompt_suffix)
                results, triaged = triage_with(recorded)
            else:
                with chat_client(settings) as client:
                    llm: Any = client
                    if mode == "record":
                        llm = RecordedLLM(partial, "record", client, settings.llm_prompt_suffix)
                    results, triaged = triage_with(llm)
        except LLMError as exc:
            partial.unlink(missing_ok=True)
            err.print(
                Text(
                    f"Model error, recording abandoned (stored answers and baseline unchanged): "
                    f"{exc}",
                    style="red",
                )
            )
            raise typer.Exit(1) from exc
        except BaseException:
            partial.unlink(missing_ok=True)  # interrupted (Ctrl-C, a bug): nothing half-written
            raise
        if mode == "record":
            partial.replace(answers)
        model = settings.llm_model if mode != "replay" else f"{settings.llm_model} (replayed)"
        report = summarise(
            results, triaged, model, settings.watch_min_severity, settings.eval_watts, real
        ).model_copy(update={"context": context_file.name if context_file else "none"})

    out = locate(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "purple-latest.json").write_text(report.model_dump_json(indent=2) + "\n")
    (out / "purple-latest.md").write_text(markdown(report))
    (out / "purple-layer.json").write_text(json.dumps(navigator_layer(report), indent=2) + "\n")
    console.print(Text(markdown(report)))
    console.print(f"Report and ATT&CK Navigator layer in {out}/purple-*")
    if mode == "record":
        baseline.parent.mkdir(parents=True, exist_ok=True)
        baseline.write_text(json.dumps(report.metrics(), indent=2, sort_keys=True) + "\n")
        console.print(f"Answers stored in {answers}; baseline written to {baseline}")
    if check_baseline:
        problems = check(report, json.loads(baseline.read_text()))
        for problem in problems:
            console.print(Text(f"regression: {problem}", style="red"))
        if problems:
            raise typer.Exit(1)
        console.print("[green]Every metric reaches the baseline.[/]")


def _real_cases(settings: Settings) -> dict[str, int]:
    """Closed real cases by the analyst's classification: counts only, never their content."""
    counts: dict[str, int] = {}
    for case in _case_store(settings).all():
        if case.origin == "triage" and case.status == "closed":
            counts[f"closed {case.classification}"] = (
                counts.get(f"closed {case.classification}", 0) + 1
            )
    return counts


# --- socassist context (ADR 0013) --------------------------------------------------------------

context_app = typer.Typer(help="Organisation context: known hosts, accounts, routine activity.")
app.add_typer(context_app, name="context")


def _context_path(file: Path | None) -> Path:
    path = locate(file) if file else get_settings().context_file
    if path is None:
        err.print("No context file: give one, or set SOCA_CONTEXT_FILE.")
        raise typer.Exit(2)
    return path


@context_app.command("seal")
def context_seal(
    file: Annotated[Path | None, typer.Argument(help="Default: SOCA_CONTEXT_FILE.")] = None,
) -> None:
    """Record the reviewed context file's SHA-256 next to it (it must load first)."""
    from soc_assistant import context

    path = _context_path(file)
    try:
        sealed = context.seal(path)
    except (ValueError, OSError) as exc:
        err.print(Text(f"Not sealed: {str(exc).splitlines()[0]}", style="red"))
        raise typer.Exit(1) from exc
    console.print(f"Sealed {path} in {sealed}")
    console.print(
        f"To pin it outside the repository: SOCA_CONTEXT_SHA256={context.digest(path)}",
        soft_wrap=True,
    )


@context_app.command("check")
def context_check(
    file: Annotated[Path | None, typer.Argument(help="Default: SOCA_CONTEXT_FILE.")] = None,
    fixtures: Annotated[
        Path | None,
        typer.Option("--fixtures", "-f", help="Read recorded Wazuh data, not the live indexer."),
    ] = None,
    since: Annotated[str, typer.Option(help="Window start (date math or ISO 8601).")] = "now-7d",
    until: Annotated[str, typer.Option(help="Window end.")] = "now",
) -> None:
    """Is the file sealed and valid, which entries expired, and what each entry covered.

    The numbers to review an exception with: an entry that covers far more than its job, or
    nothing at all, needs a look.
    """
    from soc_assistant import context

    settings = get_settings()
    path = _context_path(file)
    loaded = context.load(path, settings.kb_integrity, settings.context_sha256)
    style = "green" if loaded.status == "sealed" else "red"
    console.print(Text(f"{path}: {loaded.status} {loaded.detail}".rstrip(), style=style))
    if loaded.context is None:
        raise typer.Exit(1)
    settings = settings.model_copy(update={"context_file": path})
    result = _detect(settings, fixtures, since, until, None, intel=False)
    today = datetime.now(UTC).date()
    window = f"recorded data in {fixtures}" if fixtures else f"{since} .. {until}"
    table = Table(title=f"Routine entries ({window})")
    for column in ("Entry", "Review by", "Signals", "Events", "Incidents"):
        table.add_column(column)
    for row in context.usage(result.incidents, loaded.context, today):
        table.add_row(
            row.id,
            Text(f"{row.review_by} (expired)", style="red") if row.expired else str(row.review_by),
            str(row.signals),
            str(row.events),
            str(row.incidents),
        )
    console.print(table)
    console.print(
        f"{len(loaded.context.assets)} host(s) and {len(loaded.context.accounts)} account(s) "
        "described."
    )
