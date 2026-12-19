"""The response session: a LangGraph state machine with a human checkpoint per action.

::

    triage -> policy -> prepare -> review (pauses for a human) -> prepare ... -> execute -> end

* **triage** runs the grounded triage (analysis, lookups, plan) and records it;
* **policy** decides who must approve each step (``response/policy.py``); denied steps are never
  shown for approval, ``auto`` ones need none, and an action an analyst rejected earlier for the
  same incident is not proposed again (the audit log is the memory);
* **review** pauses with ``interrupt()`` on one action at a time. The analyst approves, rejects,
  modifies (the policy checks the new version, which needs a fresh approval) or investigates (a
  question answered by read-only lookups, at most ``SOCA_REVIEW_MAX_INVESTIGATIONS`` rounds,
  then the action is rejected). ``two_person`` needs two different people. No answer within
  ``SOCA_APPROVAL_TIMEOUT_MIN`` minutes, or an answer that does not parse, is a rejection;
* **execute** runs what was approved, in plan order, through an executor (a dry run by default).
  It obeys the *latest* decision on each action, checks the policy once more, and refuses a
  destructive step unless the evidence on that host was collected first in this session.

The state is saved after every step in SQLite (``.data/response.sqlite``): a session stopped at a
checkpoint resumes after a restart, with the same pending action. Every decision goes to the
audit log.
"""

from __future__ import annotations

import os

# LangGraph pulls in LangSmith, LangChain's hosted tracing. It is off unless asked for; make sure
# it stays off: no incident data leaves the lab through a library's telemetry.
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"

import sqlite3
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from pydantic import BaseModel, ValidationError

from soc_assistant.config import Settings
from soc_assistant.correlation import Incident
from soc_assistant.detection.injection import injection_cues
from soc_assistant.ingest import Event
from soc_assistant.response.audit import AuditLog
from soc_assistant.response.executor import DryRun, Executor
from soc_assistant.response.policy import decide
from soc_assistant.triage import Triage, Triager
from soc_assistant.triage.engine import PROMPT_VERSION
from soc_assistant.triage.schemas import Step

Status = Literal[
    "pending",
    "approved",
    "rejected",
    "denied",
    "executed",
    "failed",
    "skipped",
    "manual",
    "rolled_back",
]
_STEP_FIELDS = ("phase", "kind", "target", "action", "source", "evidence", "risk")


class Review(BaseModel):
    """What an analyst answers at a checkpoint."""

    decision: Literal["approve", "reject", "modify", "investigate"]
    by: str
    note: str = ""
    target: str | None = None  # modify
    action: str | None = None  # modify
    question: str | None = None  # investigate


class ResponseState(TypedDict, total=False):
    incident_id: str
    triage: dict[str, Any]
    actions: list[dict[str, Any]]
    current: int | None
    finished: bool


def _now() -> datetime:
    return datetime.now(UTC)


def record_triage(audit: AuditLog, incident: Incident, triage: Triage, settings: Settings) -> None:
    """The triage and the policy's decision on each step, as one audit entry."""
    steps = [Step(**s.model_dump(include=set(Step.model_fields))) for s in triage.plan]
    decisions = decide(steps, incident, settings)
    audit.append(
        "assistant",
        "triage",
        incident.id,
        {
            "model": triage.model,
            "prompt_version": PROMPT_VERSION,
            "classification": triage.classification,
            "classification_llm": triage.classification_llm,
            "summary": triage.summary,
            "techniques": list(triage.techniques),
            "plan": [
                {
                    "step": d.step,
                    **{f: getattr(s, f) for f in ("phase", "kind", "target", "risk", "action")},
                    "policy": d.decision,
                    "reasons": list(d.reasons),
                }
                for s, d in zip(steps, decisions, strict=True)
            ],
            "grounding": f"{triage.grounding.checked - len(triage.grounding.dropped)}/"
            f"{triage.grounding.checked}",
            "guardrail_notes": triage.guardrail_notes,
            "injection_warning": triage.injection_warning,
            "investigation": [
                {
                    "tool": r.tool,
                    "target": r.target,
                    "refused": r.refused,
                    "lines": len(r.lines),
                    "outside_incident": r.outside_incident,
                    "injected": r.injected,
                }
                for r in triage.investigation
            ],
        },
    )


def _step(action: Mapping[str, Any]) -> Step:
    return Step(**{f: action[f] for f in _STEP_FIELDS})


class ResponseSession:
    """One incident's response, resumable across restarts (thread id = incident id)."""

    def __init__(
        self,
        settings: Settings,
        incident: Incident,
        events: Mapping[str, Event],
        triager: Triager,
        audit: AuditLog,
        executor: Executor | None = None,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self.settings = settings
        self.incident = incident
        self.events = events
        self.triager = triager
        self.audit = audit
        self.executor = executor or DryRun()
        self.clock = clock
        path = settings.data_dir / "response.sqlite"
        path.parent.mkdir(parents=True, exist_ok=True)
        # Sessions of several incidents may write at once (chat serve): wait for each other.
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.app = self._graph().compile(checkpointer=SqliteSaver(self._db))
        self.config: Any = {"configurable": {"thread_id": incident.id}}

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> ResponseSession:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ------------------------------------------------------------------ public API
    def start(self) -> dict[str, Any] | None:
        """Run until the first checkpoint (or the end). Returns what the analyst must decide."""
        if self.state():
            return self.pending()  # already started: never triage the same session twice
        self.app.invoke({"incident_id": self.incident.id}, self.config)
        return self.pending()

    def answer(self, review: Review | Mapping[str, Any]) -> dict[str, Any] | None:
        """Resume the paused session with the analyst's answer."""
        if self.pending() is None:
            raise ValueError(f"no decision is pending for {self.incident.id}")
        value = review.model_dump() if isinstance(review, Review) else dict(review)
        self.app.invoke(Command(resume=value), self.config)
        return self.pending()

    def rollback(self, step: int, by: str, note: str = "") -> dict[str, Any]:
        """Undo an action the executor ran (or sent without confirmation), and record it."""
        state = self.state()
        if not state.get("finished"):
            raise ValueError(f"the response to {self.incident.id} has not run yet")
        actions = [dict(a) for a in state["actions"]]
        action = next((a for a in actions if a["step"] == step), None)
        undo = (action or {}).get("result", {}) or {}
        if action is None or "rollback" not in undo or action["status"] == "rolled_back":
            raise ValueError(f"step {step} of {self.incident.id} has nothing to undo")
        result = self.executor.undo(undo["rollback"], self.incident)
        if result.get("ok"):
            action["status"] = "rolled_back"
        action["undo"] = result
        self.audit.append(
            by,
            "rollback",
            self.incident.id,
            {
                "step": step,
                "kind": action["kind"],
                "target": action["target"],
                "ok": bool(result.get("ok")),
                "detail": result.get("detail"),
                "note": note,
            },
        )
        self.app.update_state(self.config, {"actions": actions}, as_node="execute")
        return result

    def state(self) -> ResponseState:
        return self.app.get_state(self.config).values  # type: ignore[return-value]

    def pending(self) -> dict[str, Any] | None:
        """The checkpoint the session waits on, as shown to the analyst, or None."""
        snapshot = self.app.get_state(self.config)
        for task in snapshot.tasks:
            for item in task.interrupts:
                return dict(item.value)
        return None

    # ------------------------------------------------------------------ the graph
    def _graph(self) -> StateGraph[ResponseState]:
        graph: StateGraph[ResponseState] = StateGraph(ResponseState)
        graph.add_node("triage", self._triage)
        graph.add_node("policy", self._policy)
        graph.add_node("prepare", self._prepare)
        graph.add_node("review", self._review)
        graph.add_node("execute", self._execute)
        graph.add_edge(START, "triage")
        graph.add_edge("triage", "policy")
        graph.add_edge("policy", "prepare")
        graph.add_conditional_edges(
            "prepare", lambda s: "execute" if s.get("current") is None else "review"
        )
        graph.add_edge("review", "prepare")
        graph.add_edge("execute", END)
        return graph

    def _triage(self, state: ResponseState) -> ResponseState:
        triage = self.triager.triage(self.incident, self.events)
        record_triage(self.audit, self.incident, triage, self.settings)
        return {"triage": triage.model_dump(mode="json")}

    def _rejected_before(self) -> set[tuple[str, str]]:
        return {
            (e.data["kind"], e.data["target"])
            for e in self.audit.entries()
            if e.event == "decision"
            and e.incident_id == self.incident.id
            and e.data.get("status") == "rejected"
        }

    def _policy(self, state: ResponseState) -> ResponseState:
        plan = state["triage"]["plan"]
        steps = [_step(p) for p in plan]
        rejected = self._rejected_before()
        actions = []
        for p, d in zip(plan, decide(steps, self.incident, self.settings), strict=True):
            status: Status = "pending"
            reasons = list(d.reasons)
            if d.decision == "deny":
                status = "denied"
            elif (d.kind, d.target) in rejected:
                status = "rejected"
                reasons.append("rejected by an analyst earlier for this incident")
            elif d.decision == "auto":
                status = "approved"
            actions.append(
                {
                    "step": d.step,
                    **{f: p[f] for f in _STEP_FIELDS},
                    "policy": d.decision,
                    "reasons": reasons,
                    "status": status,
                    "approvals": [],
                    "asked_at": None,
                    "rounds": 0,
                    "answers": [],
                    "result": None,
                }
            )
        self.audit.append(
            "policy",
            "policy",
            self.incident.id,
            {
                "actions": [
                    {k: a[k] for k in ("step", "kind", "target", "policy", "status", "reasons")}
                    for a in actions
                ]
            },
        )
        return {"actions": actions}

    def _prepare(self, state: ResponseState) -> ResponseState:
        actions = [dict(a) for a in state["actions"]]
        for i, action in enumerate(actions):
            if action["status"] == "pending":
                if action["asked_at"] is None:
                    action["asked_at"] = self.clock().isoformat()
                return {"actions": actions, "current": i}
        return {"current": None}

    def _review(self, state: ResponseState) -> ResponseState:
        actions = [dict(a) for a in state["actions"]]
        current = state["current"]
        if current is None:  # pragma: no cover - the graph only routes here with an action
            raise RuntimeError("review without a pending action")
        action = actions[current]
        needed = 2 if action["policy"] == "two_person" else 1
        raw = interrupt(
            {
                "incident_id": self.incident.id,
                **{k: action[k] for k in ("step", "phase", "kind", "target", "action", "risk")},
                "policy": action["policy"],
                "reasons": action["reasons"],
                "approvals": action["approvals"],
                "approvals_needed": needed,
                "answers": action["answers"],
                "asked_at": action["asked_at"],
                "investigations_left": self.settings.review_max_investigations - action["rounds"],
            }
        )
        try:
            review = Review.model_validate(raw)
        except ValidationError:
            self._settle(action, "unknown", "rejected", "the answer did not parse: rejected")
            return {"actions": actions}
        late = self.clock() - datetime.fromisoformat(action["asked_at"])
        if late > timedelta(minutes=self.settings.approval_timeout_min):
            self._settle(
                action,
                review.by,
                "rejected",
                f"no answer within {self.settings.approval_timeout_min} min: rejected",
            )
            return {"actions": actions}

        if review.decision == "reject":
            self._settle(action, review.by, "rejected", review.note or "rejected")
        elif review.decision == "approve":
            if review.by in action["approvals"]:
                self._log(action, review.by, "approve", "pending", "same person again: ignored")
            else:
                action["approvals"] = [*action["approvals"], review.by]
                done = len(action["approvals"]) >= needed
                self._settle(
                    action,
                    review.by,
                    "approved" if done else "pending",
                    review.note or f"approval {len(action['approvals'])} of {needed}",
                )
        elif review.decision == "modify":
            self._modify(actions, current, review)
        else:
            self._investigate(action, review)
        return {"actions": actions}

    def _settle(self, action: dict[str, Any], by: str, status: Status, note: str) -> None:
        action["status"] = status
        self._log(action, by, "decision", status, note)

    def _log(self, action: dict[str, Any], by: str, decision: str, status: str, note: str) -> None:
        self.audit.append(
            by,
            "decision",
            self.incident.id,
            {
                "step": action["step"],
                "kind": action["kind"],
                "target": action["target"],
                "action": action["action"],
                "decision": decision,
                "status": status,
                "note": note,
                "approvals": action["approvals"],
            },
        )

    def _modify(self, actions: list[dict[str, Any]], current: int, review: Review) -> None:
        action = actions[current]
        changed = {
            **{f: action[f] for f in _STEP_FIELDS},
            **({"target": review.target} if review.target else {}),
            **({"action": review.action} if review.action else {}),
        }
        steps = [_step(changed if i == current else a) for i, a in enumerate(actions)]
        decision = decide(steps, self.incident, self.settings)[current]
        action.update(
            {
                **changed,
                "policy": decision.decision,
                "reasons": [*decision.reasons, f"modified by {review.by}"],
                "approvals": [],
                "asked_at": None,
                "rounds": 0,
            }
        )
        status: Status = (
            "denied"
            if decision.decision == "deny"
            else "approved"
            if decision.decision == "auto"
            else "pending"
        )
        self._settle(action, review.by, status, f"modified: {review.note or 'new version'}")

    def _investigate(self, action: dict[str, Any], review: Review) -> None:
        action["rounds"] += 1
        question = (review.question or review.note).strip()
        if action["rounds"] > self.settings.review_max_investigations:
            self._settle(
                action,
                review.by,
                "rejected",
                f"more than {self.settings.review_max_investigations} investigation rounds: "
                "rejected",
            )
            return
        if cues := injection_cues(question):
            answer = f"question not run: it reads as text addressed to an AI ({', '.join(cues)})"
        elif not question:
            answer = "question not run: empty"
        else:
            # Read-only lookups, then a short answer whose every sentence cites what shows it.
            reply = self.triager.answer(
                self.incident, self.events, question, action=action["action"]
            )
            answer = reply.render().partition("\n")[2]  # without the question, added below
        action["answers"] = [*action["answers"], f"Q: {question}\n{answer}"]
        action["asked_at"] = self.clock().isoformat()  # a new question restarts the clock
        self._log(action, review.by, "investigate", "pending", question)

    def _execute(self, state: ResponseState) -> ResponseState:
        actions = [dict(a) for a in sorted(state["actions"], key=lambda a: a["step"])]
        collected: list[Step] = []  # evidence collections that really ran in this session
        for action in actions:
            if action["status"] != "approved":
                continue  # the latest decision wins: only what is approved now runs
            # Last gate: the policy again, counting as preserved only what was really collected.
            again = decide([*collected, _step(action)], self.incident, self.settings)[-1]
            if again.decision == "deny":
                action["status"] = "skipped"
                action["result"] = {"ok": False, "detail": f"not executed: {again.reasons[0]}"}
            else:
                result = self.executor.run(action, self.incident)
                action["result"] = result
                action["status"] = (
                    "executed"
                    if result.get("ok")
                    else "manual"
                    if result.get("manual")
                    else "failed"
                )
                if action["status"] == "executed" and action["kind"] == "collect_evidence":
                    collected.append(_step(action))
            self.audit.append(
                "executor",
                "execution",
                self.incident.id,
                {
                    "step": action["step"],
                    "kind": action["kind"],
                    "target": action["target"],
                    "status": action["status"],
                    "result": action["result"],
                },
            )
        return {"actions": actions, "finished": True}
