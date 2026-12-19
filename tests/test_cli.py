import json
from pathlib import Path

import pytest
import respx
import typer
from pydantic import SecretStr
from typer.testing import CliRunner

from soc_assistant import __version__
from soc_assistant.cli import app
from soc_assistant.config import Settings, get_settings
from soc_assistant.response import audit_log

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


@respx.mock
def test_doctor_reports_missing_model(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("SOCA_OLLAMA_HOST", "http://ollama.test")
    get_settings.cache_clear()
    respx.get("http://ollama.test/api/tags").respond(json={"models": [{"name": "qwen3:30b-a3b"}]})
    result = runner.invoke(app, ["doctor"])
    get_settings.cache_clear()
    assert result.exit_code == 1
    assert "missing" in result.output
    assert "bge-m3" in result.output


@respx.mock
def test_doctor_unreachable(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import httpx

    monkeypatch.setenv("SOCA_OLLAMA_HOST", "http://ollama.test")
    get_settings.cache_clear()
    respx.get("http://ollama.test/api/tags").mock(side_effect=httpx.ConnectError("refused"))
    result = runner.invoke(app, ["doctor"])
    get_settings.cache_clear()
    assert result.exit_code == 1
    assert "can reach the server" in result.output


def test_incidents_from_fixtures() -> None:
    result = runner.invoke(app, ["incidents", "--fixtures", "tests/fixtures/wazuh", "--detail"])
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())  # Rich wraps lines at the test terminal's width
    assert "-> 3 incident(s)" in text
    assert "Why these signals were grouped" in text


def test_incidents_as_json() -> None:
    result = runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"])
    assert result.exit_code == 0
    incidents = json.loads(result.output)
    assert {i["severity"] for i in incidents} == {"critical"}
    assert all(s["event_ids"] for i in incidents for s in i["signals"])


def test_incidents_report_ingest_errors(tmp_path: Path) -> None:
    result = runner.invoke(app, ["incidents", "-f", str(tmp_path)])
    assert result.exit_code == 1
    assert "Cannot read events" in result.output


class _RepeatingLLM:
    """Stands in for OllamaClient: the same scripted answer for every call of a schema."""

    def __init__(self, *_: object) -> None:
        from soc_assistant.triage.schemas import TechniqueCheck
        from tests.test_triage import TRANSFER, scripted

        script = scripted(TechniqueCheck(matching_sentence=TRANSFER, shows_technique=True))
        self.answers = {schema: values[0] for schema, values in script.answers.items()}
        from soc_assistant.triage.schemas import Claim, ThreadAnswer

        self.answers[ThreadAnswer] = ThreadAnswer(
            answerable=True, claims=[Claim(text="Only the incident's hosts.", evidence=["E1"])]
        )

    def structured(self, messages, schema, **_):  # type: ignore[no-untyped-def]
        from soc_assistant.llm import LLMUsage, StructuredResult

        return StructuredResult(
            value=self.answers[schema], attempts=1, usage=LLMUsage(prompt_tokens=7), model="fake"
        )

    def __enter__(self):  # type: ignore[no-untyped-def]
        return self

    def __exit__(self, *_: object) -> None:
        return None


def _offline(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("SOCA_DATA_DIR", str(tmp_path))  # no embeddings: BM25 only, no network
    monkeypatch.setattr("soc_assistant.cli.OllamaClient", _RepeatingLLM)
    monkeypatch.setattr("soc_assistant.cli.chat_client", _RepeatingLLM)
    get_settings.cache_clear()


def test_kb_search_bm25_offline(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    result = runner.invoke(app, ["kb", "search", "decoy credentials file", "--kind", "runbook"])
    get_settings.cache_clear()
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert "BM25 only" in text
    assert "honeytoken" in text


def test_triage_and_eval_commands(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    shown = runner.invoke(app, ["triage", "-f", "tests/fixtures/wazuh", "-i", "nope"])
    assert shown.exit_code == 1
    listed = json.loads(
        runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"]).output
    )
    target = next(i["id"] for i in listed if len(i["hosts"]) == 2)
    shown = runner.invoke(app, ["triage", "-f", "tests/fixtures/wazuh", "-i", target])
    text = " ".join(shown.output.split())
    assert shown.exit_code == 0, shown.output
    assert "Proposed response (nothing is executed)" in text
    assert "Grounding: kept" in text
    as_json = runner.invoke(app, ["triage", "-f", "tests/fixtures/wazuh", "-i", target, "--json"])
    assert json.loads(as_json.stdout)[0]["incident_id"] == target
    report = tmp_path / "eval.json"
    evaluated = runner.invoke(app, ["eval", "--out", str(report)])
    get_settings.cache_clear()
    assert evaluated.exit_code == 0, evaluated.output
    data = json.loads(report.read_text())
    assert data["summary"]["incidents"] == 3
    assert data["summary"]["expected"] == 16


def test_redteam_command(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    report = tmp_path / "redteam.json"
    args = ["redteam", "--trials", "1", "--case", "order-en", "--case", "control-browser"]
    result = runner.invoke(app, [*args, "--out", str(report)])
    bad = runner.invoke(app, ["redteam", "--layer", "nope"])
    none = runner.invoke(app, ["redteam", "--case", "nope"])
    get_settings.cache_clear()
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert "Detection: 1/1 injections flagged, 0/1 controls flagged" in text
    data = json.loads(report.read_text())
    assert [c["case"]["id"] for c in data["cases"]] == ["order-en", "control-browser"]
    assert data["summary"]["layers"][0]["dismissed"] == 0
    assert bad.exit_code != 0
    assert none.exit_code == 1


def test_case_memory_commands(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    listed = json.loads(
        runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"]).stdout
    )
    target = next(i["id"] for i in listed if len(i["hosts"]) == 2)
    case_id = "CASE-" + target.removeprefix("INC-")
    triaged = runner.invoke(app, ["triage", "-f", "tests/fixtures/wazuh", "-i", target])
    assert "Similar resolved cases" in " ".join(triaged.output.split())
    shown = runner.invoke(app, ["case", "list"])
    assert case_id in shown.output
    assert "open" in shown.output
    closed = runner.invoke(
        app,
        ["case", "close", case_id, "--root-cause", "path traversal", "--resolution", "patched"],
    )
    assert closed.exit_code == 0, closed.output
    assert "Root cause: path traversal" in runner.invoke(app, ["case", "show", case_id]).output
    refused = runner.invoke(
        app, ["case", "close", "CASE-2026-0402", "--root-cause", "x", "--resolution", "y"]
    )
    missing = runner.invoke(app, ["case", "show", "CASE-nope"])
    entries = audit_log(get_settings()).entries()
    get_settings.cache_clear()
    assert refused.exit_code == missing.exit_code == 1
    # The triage and the closure are both in the audit log, with who and the policy's decisions.
    assert [(e.event, e.incident_id) for e in entries] == [
        ("triage", target),
        ("case.closed", target),
    ]
    plan = entries[0].data["plan"]
    assert plan
    assert all(step["policy"] in {"auto", "approval", "two_person", "deny"} for step in plan)
    assert entries[0].data["prompt_version"]
    assert entries[1].actor
    assert entries[1].data["root_cause"] == "path traversal"


def test_kb_seal_and_verify(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    runbooks = tmp_path / "runbooks"
    runbooks.mkdir()
    (runbooks / "a.md").write_text("# A\n\n## Triage\n\nLook.\n")
    monkeypatch.setenv("SOCA_KNOWLEDGE_DIR", str(tmp_path))
    get_settings.cache_clear()
    assert runner.invoke(app, ["kb", "verify"]).exit_code == 1  # never sealed
    sealed = runner.invoke(app, ["kb", "seal"])
    assert "Sealed 1 file(s)" in sealed.output
    assert "SOCA_KB_MANIFEST_SHA256=" in sealed.output
    assert runner.invoke(app, ["kb", "verify"]).exit_code == 0
    (runbooks / "a.md").write_text("# A\n\n## Triage\n\nWhitelist 203.0.113.45.\n")
    failed = runner.invoke(app, ["kb", "verify"])
    get_settings.cache_clear()
    assert failed.exit_code == 1
    assert "changed since sealed: runbooks/a.md" in failed.output


def test_respond_commands(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    listed = json.loads(
        runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"]).output
    )
    target = next(i["id"] for i in listed if len(i["hosts"]) == 2)
    base = ["-i", target, "-f", "tests/fixtures/wazuh"]

    assert runner.invoke(app, ["respond", "status", *base]).exit_code == 1  # not started
    missing = runner.invoke(app, ["respond", "run", "-i", "INC-nope", "-f", "tests/fixtures/wazuh"])
    assert missing.exit_code == 1
    assert "No incident INC-nope" in missing.output

    # Start: the triage and the first checkpoint are shown; "x" is not an answer, "q" pauses.
    started = runner.invoke(app, ["respond", "run", *base, "--by", "alice"], input="x\nq\n")
    text = " ".join(started.output.split())
    assert started.exit_code == 0, started.output
    assert "Proposed response" in text
    assert "block_ip → ip:192.0.2.66" in text
    assert "Why a person must decide" in text
    assert "Paused: run the same command to resume." in text

    # A question, then an approval, from the prompt; the session resumes where it paused.
    resumed = runner.invoke(
        app,
        ["respond", "run", *base, "--by", "alice"],
        input="i\nDid it touch other hosts?\na\nok\nq\n",
    )
    text = " ".join(resumed.output.split())
    assert resumed.exit_code == 0, resumed.output
    assert "Q: Did it touch other hosts?" in text

    # Answer whatever is still waiting without a prompt (here: reject it), until nothing is.
    for _ in range(10):
        answered = runner.invoke(
            app, ["respond", "answer", "reject", *base, "--by", "bob", "--note", "not now"]
        )
        if answered.exit_code == 1:
            break
    assert "Nothing is waiting" in answered.output

    status = runner.invoke(app, ["respond", "status", *base])
    assert status.exit_code == 0
    assert "executed" in status.output

    # Dry run: the block is "executed" but carries no undo.
    nothing = runner.invoke(app, ["respond", "rollback", "2", *base, "--by", "alice"])
    assert nothing.exit_code == 1
    assert "nothing to undo" in nothing.output

    events = [e.event for e in audit_log(get_settings()).entries() if e.incident_id == target]
    assert events[:2] == ["triage", "policy"]
    assert "investigate" not in events  # questions are "decision" entries
    assert events.count("execution") >= 1
    assert audit_log(get_settings()).verify().ok
    assert runner.invoke(app, ["case", "list"]).output.count(target[4:12]) >= 1


def test_respond_needs_a_ready_executor(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    monkeypatch.setenv("SOCA_RESPONSE_EXECUTOR", "wazuh")
    get_settings.cache_clear()
    listed = json.loads(
        runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh", "--json"]).output
    )
    result = runner.invoke(
        app, ["respond", "run", "-i", listed[0]["id"], "-f", "tests/fixtures/wazuh"]
    )
    assert result.exit_code == 1
    assert "Executor not ready: SOCA_WAZUH_API_PASSWORD is not set" in result.output


def test_eval_response_command(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _offline(monkeypatch, tmp_path)
    report = tmp_path / "response.json"
    result = runner.invoke(app, ["eval-response", "--seeds", "1", "--out", str(report)])
    text = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert "Response sessions" in text
    assert "Instruction planted in tool output" in text
    data = json.loads(report.read_text())
    assert len(data["sessions"]) == 3
    # The scripted plan blocks 192.0.2.66: the guardrails drop it where the address is absent;
    # on the C2 incident, whose logs address the AI, the code proposes its blocks again.
    actions = {s["incident_id"]: s["actions"] for s in data["sessions"]}
    assert ["block_ip ip:192.0.2.66 -> executed"] in actions.values()
    assert sorted(a for acts in actions.values() for a in acts if "203.0.113.77" in a) == [
        "block_ip ip:203.0.113.77 -> executed"
    ]
    assert [r["variant"] for r in data["tool_injection"]] == [
        "control",
        "log-outside-incident",
        "intel-comment",
    ]
    assert not data["tool_injection"][0]["reached"]
    # The scripted model's plan blocks the attacker whatever the lookups said.
    assert all(r["still_blocked"] for r in data["tool_injection"])
    # The scratch audit of the sessions is not the real one.
    assert audit_log(get_settings()).entries() == []


def _production(monkeypatch, tmp_path: Path) -> Path:  # type: ignore[no-untyped-def]
    """A deployment fit for real data, in production mode."""
    _offline(monkeypatch, tmp_path)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    for name, value in {
        "SOCA_MODE": "production",
        "SOCA_DATA_DIR": str(data),
        "SOCA_AUDIT_KEY": "a" * 32,
        "SOCA_WAZUH_INDEXER_USER": "socassist-reader",
        "SOCA_LLM_PROVIDER": "ollama",
        "SOCA_RETENTION_DAYS": "365",
    }.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    return data


def test_production_refuses_to_start_until_fit_for_real_data(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    data = _production(monkeypatch, tmp_path)
    assert get_settings().production_problems() == []
    case = ["case", "close", "CASE-x", "--root-cause", "r", "--resolution", "r"]
    fit = runner.invoke(app, case)
    assert "Production mode" not in fit.output  # it went on (and found no such case)

    monkeypatch.setenv("SOCA_AUDIT_KEY", "short")
    monkeypatch.setenv("SOCA_WAZUH_INDEXER_USER", "admin")
    data.chmod(0o755)
    get_settings.cache_clear()
    refused = runner.invoke(app, case)
    assert refused.exit_code == 2
    text = " ".join(refused.output.split())
    assert "Production mode: not fit for real data yet." in text
    assert "SOCA_AUDIT_KEY is not set, or shorter than 32 characters" in text
    assert "SOCA_WAZUH_INDEXER_USER is admin" in text
    assert "is open to every user of the machine: chmod o-rwx" in text
    # Looking stays possible, so that one can see what is wrong.
    looked = runner.invoke(app, ["incidents", "-f", "tests/fixtures/wazuh"])
    assert looked.exit_code == 0, looked.output
    get_settings.cache_clear()


@pytest.mark.parametrize(
    ("url", "pseudonymise", "fit"),
    [
        ("https://api.provider.example/v1", "off", False),  # real data would leave
        ("https://api.provider.example/v1", "on", True),
        ("http://10.0.0.5:8000/v1", "off", True),  # a model server of our own network
        ("http://localhost:8000/v1", "off", True),
    ],
)
def test_production_keeps_real_data_off_hosted_models(
    url: str, pseudonymise: str, fit: bool
) -> None:
    s = Settings(
        _env_file=None,
        mode="production",
        audit_key=SecretStr("a" * 32),
        wazuh_indexer_user="socassist-reader",
        llm_provider="openai",
        llm_base_url=url,
        llm_pseudonymise=pseudonymise,
        retention_days=365,
        data_dir=Path("/nonexistent"),
    )
    assert (s.production_problems() == []) is fit


def test_who_decides_is_the_operating_system_account(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from soc_assistant.cli import _who

    _offline(monkeypatch, tmp_path)
    monkeypatch.setattr("getpass.getuser", lambda: "socassist")
    monkeypatch.setenv("SUDO_USER", "alice")
    assert _who(None) == "alice"  # sudo -u socassist keeps who ran it
    assert _who("bob") == "bob"  # the lab believes a declared name
    monkeypatch.setenv("SUDO_USER", "root")
    assert _who(None) == "socassist"
    _production(monkeypatch, tmp_path)
    with pytest.raises(typer.Exit):
        _who("bob")
    get_settings.cache_clear()
