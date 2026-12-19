"""The war room's callback server: button clicks and dialogs become answers to the session.

``socassist chat serve`` runs it on the war-room network's gateway only (``SOCA_CHAT_LISTEN``),
and it accepts calls from Mattermost's own address only (``SOCA_CHAT_MATTERMOST_ADDRESS``).
Every call is checked, in this order:

1. it comes from Mattermost;
2. its context carries a valid signature (``actions.Signer``): the button was posted by the
   assistant, for this incident, this step and this decision;
3. the action is still the one waiting, unchanged since the button was posted;
4. who clicked is the Mattermost user of the call; a two-person action takes two different
   people, one of them a member of ``~soc-leads``.

Only then does the session get the answer, with the same rules as the command line.

Mattermost waits 30 seconds for an answer to a click or a dialog, and a model's answer to an
Investigate, or an action confirmed by a Wazuh agent, takes minutes. So a call is checked at
once, under its incident's lock (taken for at most ``LOCK_WAIT_S``: if the incident is busy, the
person is told to try again), and the slow part runs in the background with the lock still held:
the post shows "⏳" at once, then the outcome. Each incident has its own lock, so a long
question on one incident never holds up the others.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, ExitStack, contextmanager
from datetime import UTC, datetime
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soc_assistant.chat.actions import (
    Signer,
    action_props,
    action_text,
    decided_text,
    report_props,
    version,
)
from soc_assistant.chat.cards import indicators, reply_text, safe
from soc_assistant.chat.clocks import clocks_props, clocks_text, reminder_text
from soc_assistant.chat.clocks import version as clock_version
from soc_assistant.chat.mattermost import ChatError, Mattermost
from soc_assistant.chat.threads import NOISE_PREFIX, Threads
from soc_assistant.config import Settings
from soc_assistant.report import REPORT_EVENT, Written, report_post, write_report
from soc_assistant.response.audit import AuditEntry
from soc_assistant.response.compliance import EVENT, REMINDER, obligations, reminders_due
from soc_assistant.response.session import ResponseSession, Review
from soc_assistant.triage import Reply

SessionOpener = Callable[[str], AbstractContextManager[ResponseSession]]
Job = Callable[[], None]
STALE = "This action was already decided or changed: see the latest post in the thread."
LOCK_WAIT_S = 2.0  # well inside Mattermost's 30 s, and nothing quick holds a lock longer
log = logging.getLogger(__name__)


class Busy(Exception):
    """The incident's lock is held by slow work (a model's answer, an action running)."""


class UnknownIncident(Exception):
    """An incident this server does not read (another time window, other data)."""


def _busy(incident_id: str) -> str:
    return (
        f"The assistant is still working on {incident_id} (a question to the model or an "
        "action running): try again in a minute. The thread shows when it is done."
    )


def _unknown(incident_id: str) -> str:
    return (
        f"{incident_id} is not among the incidents this server reads (its time window or its "
        "data). Run socassist chat serve where it was posted, or decide with socassist respond."
    )


_STATUS = {
    "executed": "✅ executed",
    "manual": "🖐 to do by hand",
    "rejected": "❌ rejected",
    "denied": "⛔ refused by the policy",
    "skipped": "⏭ skipped at the last check",
    "failed": "⚠️ failed",
    "rolled_back": "↩ rolled back",
}


def results_text(session: ResponseSession) -> str:
    iocs = indicators(session.incident)
    lines = [
        f"**Response to {session.incident.id} finished.** What ran is in the audit log.",
        "",
        "| # | Action | Target | Outcome | Detail |",
        "|---|---|---|---|---|",
    ]
    for a in session.state()["actions"]:
        detail = (a.get("result") or {}).get("detail", "")
        lines.append(
            f"| {a['step']} | {a['kind']} | {safe(a['target'], iocs, 100)} | "
            f"{_STATUS.get(a['status'], a['status'])} | {safe(str(detail), iocs, 160)} |"
        )
    return "\n".join(lines)


def post_next(
    settings: Settings, chat: Mattermost, threads: Threads, signer: Signer, session: ResponseSession
) -> None:
    """The next checkpoint as a post with buttons, or the results once nothing waits."""
    root = threads.get(session.incident.id)
    if root is None:
        raise ChatError(f"{session.incident.id} has no thread: socassist chat post first")
    channel = chat.channel_id()
    pending = session.pending()
    if pending is None:
        props = report_props(session.incident.id, signer, settings.chat_callback_url)
        chat.post(channel, results_text(session), root_id=root, props=props)
        return
    chat.post(
        channel,
        action_text(pending, indicators(session.incident)),
        root_id=root,
        props=action_props(pending, signer, settings.chat_callback_url),
    )


def aware_at(incident_id: str, entries: Sequence[AuditEntry]) -> datetime | None:
    """When the team was told: the incident's thread was opened."""
    for e in entries:
        if e.event == "chat.thread" and e.incident_id == incident_id:
            return datetime.fromisoformat(e.time)
    return None


def post_clocks(
    settings: Settings,
    chat: Mattermost,
    threads: Threads,
    signer: Signer,
    session: ResponseSession,
    now: datetime,
) -> None:
    """The regulatory clocks post, with the leads' buttons, in the incident's thread."""
    entries = session.audit.entries()
    aware = aware_at(session.incident.id, entries)
    root = threads.get(session.incident.id)
    if aware is None or root is None:
        raise ChatError(f"{session.incident.id} has no thread: socassist chat post first")
    found = obligations(session.incident, aware, entries, settings)
    chat.post(
        chat.channel_id(),
        clocks_text(session.incident.id, found, aware, now, settings.chat_leads_channel),
        root_id=root,
        props=clocks_props(session.incident.id, found, signer, settings.chat_callback_url),
    )


class WarRoom:
    def __init__(
        self,
        settings: Settings,
        chat: Mattermost,
        threads: Threads,
        signer: Signer,
        open_session: SessionOpener,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        run: Callable[[Job], object] | None = None,
    ) -> None:
        self.settings = settings
        self.chat = chat
        self.threads = threads
        self.signer = signer
        self.open_session = open_session
        self.clock = clock
        # One answer at a time per incident: each session is a state machine.
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._pool: ThreadPoolExecutor | None = None
        if run is None:
            self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="war-room")
            run = self._pool.submit
        self._run = run

    def close(self) -> None:
        """Lets the work in progress finish (an action half-run is worse than a slow stop)."""
        if self._pool is not None:
            self._pool.shutdown(wait=True)

    def _lock(self, incident_id: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(incident_id, threading.Lock())

    def _hold(self, incident_id: str, wait: float | None) -> threading.Lock:
        """The incident's lock, taken; ``wait`` None waits as long as it takes."""
        lock = self._lock(incident_id)
        if not lock.acquire(timeout=-1 if wait is None else wait):
            raise Busy(incident_id)
        return lock

    @contextmanager
    def _opened(self, incident_id: str) -> Iterator[ResponseSession]:
        """The incident's session, the caller holding its lock."""
        with ExitStack() as stack:
            try:
                session = stack.enter_context(self.open_session(incident_id))
            except KeyError:
                raise UnknownIncident(incident_id) from None
            yield session

    @contextmanager
    def _session(
        self, incident_id: str, wait: float | None = LOCK_WAIT_S
    ) -> Iterator[ResponseSession]:
        lock = self._hold(incident_id, wait)
        try:
            with self._opened(incident_id) as session:
                yield session
        finally:
            lock.release()

    def _later(
        self,
        incident_id: str,
        lock: threading.Lock,
        what: str,
        work: Callable[[ResponseSession], None],
    ) -> None:
        """Runs ``work`` on the session in the background, then releases the incident's lock
        (taken by the call that checked the request)."""

        def job() -> None:
            try:
                with self._opened(incident_id) as session:
                    work(session)
            except Exception as exc:
                log.exception("war room: %s on %s failed", what, incident_id)
                self._failed(incident_id, what, exc)
            finally:
                lock.release()

        try:
            self._run(job)
        except BaseException:
            lock.release()
            raise

    def _failed(self, incident_id: str, what: str, exc: Exception) -> None:
        """Says so in the thread, and shows the waiting step again, its buttons with it."""
        root = self.threads.get(incident_id)
        if root is None:
            return
        try:
            self.chat.post(
                self.chat.channel_id(),
                f"⚠️ {what} could not be completed ({type(exc).__name__}): the details are in "
                "the log of socassist chat serve. The thread below shows the current state.",
                root_id=root,
            )
            with self._opened(incident_id) as session:
                self.post_next(session)
        except Exception:
            log.exception("war room: could not report the failure on %s", incident_id)

    # ------------------------------------------------------------------ regulatory clocks
    def tick(self) -> int:
        """Posts the reminders now due in every incident's thread; returns how many."""
        posted = 0
        for incident_id in self.threads.incidents():
            try:
                with self._session(incident_id, wait=None) as session:
                    posted += self._remind(session)
            except UnknownIncident:
                continue  # not in the window chat serve watches
        return posted

    def _remind(self, session: ResponseSession) -> int:
        entries = session.audit.entries()
        aware = aware_at(session.incident.id, entries)
        root = self.threads.get(session.incident.id)
        if aware is None or root is None:
            return 0
        now = self.clock()
        found = obligations(session.incident, aware, entries, self.settings)
        due = reminders_due(found, entries, session.incident.id, now)
        if not due:
            return 0
        leads = sorted(self._leads())
        for deadline, reached in due:
            self.chat.post(
                self.chat.channel_id(),
                reminder_text(session.incident.id, deadline, reached, now, leads),
                root_id=root,
            )
            session.audit.append(
                "assistant",
                REMINDER,
                session.incident.id,
                {"deadline": deadline.key, "stage": reached},
            )
        return len(due)

    def _compliance(self, context: Mapping[str, Any], user: str) -> tuple[int, dict[str, Any]]:
        if user not in self._leads():
            return 200, {
                "ephemeral_text": "Regulatory decisions are taken by a lead "
                f"(~{self.settings.chat_leads_channel})."
            }
        with self._session(str(context["incident"])) as session:
            entries = session.audit.entries()
            aware = aware_at(session.incident.id, entries)
            if aware is None:
                return 200, {"ephemeral_text": STALE}
            found = obligations(session.incident, aware, entries, self.settings)
            target = next((o for o in found if o.regulation == context["regulation"]), None)
            if target is None or clock_version(target) != context["version"]:
                return 200, {"ephemeral_text": STALE}
            session.audit.append(
                user,
                EVENT,
                session.incident.id,
                {
                    "regulation": target.regulation,
                    "decision": context["decision"],
                    "deadline": context.get("deadline") or None,
                },
            )
            entries = session.audit.entries()
            found = obligations(session.incident, aware, entries, self.settings)
            return 200, {
                "update": {
                    "message": clocks_text(
                        session.incident.id,
                        found,
                        aware,
                        self.clock(),
                        self.settings.chat_leads_channel,
                    ),
                    "props": clocks_props(
                        session.incident.id, found, self.signer, self.settings.chat_callback_url
                    ),
                }
            }

    # ------------------------------------------------------------------ posting
    def post_next(self, session: ResponseSession) -> None:
        post_next(self.settings, self.chat, self.threads, self.signer, session)

    # ------------------------------------------------------------------ questions
    def ask(self, incident_id: str, user_id: str, question: str) -> None:
        """A question addressed to the bot in the thread: a cited answer, in the thread."""
        root = self.threads.get(incident_id)
        if root is None or incident_id.startswith(NOISE_PREFIX):
            return  # a background-noise thread holds no incident to answer about
        user = self.chat.username(user_id)
        channel = self.chat.channel_id()
        limit = self.settings.chat_question_max_chars
        # The lock only while reading: the model's answer takes minutes, and the incident's
        # buttons must keep working meanwhile. The audit log has its own file lock.
        with self._session(incident_id, wait=None) as session:
            incident, events, triager, audit = (
                session.incident,
                session.events,
                session.triager,
                session.audit,
            )
        iocs = indicators(incident)
        asked = sum(
            e.event == "chat.question" and e.incident_id == incident_id for e in audit.entries()
        )
        if asked >= self.settings.chat_max_questions:
            self.chat.post(
                channel,
                f"{safe(user, iocs, 60)}: this incident's {asked} questions are used "
                "(SOCA_CHAT_MAX_QUESTIONS); ask with socassist respond answer.",
                root_id=root,
            )
            return
        if len(question) > limit:
            reply = Reply(question=question[:limit], refused=f"is longer than {limit} characters")
        else:
            reply = triager.answer(incident, events, question)
        audit.append(
            user,
            "chat.question",
            incident_id,
            {
                "question": question[:limit],
                "refused": reply.refused,
                "answerable": reply.answerable,
                "claims": [c.model_dump() for c in reply.claims],
                "lookups": [f"{r.tool} {r.target}" for r in reply.lookups],
                "notes": reply.notes,
            },
        )
        self.chat.post(channel, reply_text(reply, user, events, iocs), root_id=root)

    # ------------------------------------------------------------------ checks
    def _from_mattermost(self, client: str | None) -> bool:
        return client == self.settings.chat_mattermost_address

    def _current(
        self, session: ResponseSession, context: Mapping[str, Any]
    ) -> dict[str, Any] | None:
        pending = session.pending()
        if (
            pending is None
            or pending["step"] != int(context["step"])
            or version(pending) != context["version"]
        ):
            return None
        return pending

    def _leads(self) -> set[str]:
        return self.chat.usernames(self.chat.channel_id(self.settings.chat_leads_channel))

    # ------------------------------------------------------------------ handlers
    def click(self, payload: Mapping[str, Any], client: str | None) -> tuple[int, dict[str, Any]]:
        if not self._from_mattermost(client):
            return 403, {"error": "not from the war room"}
        context = payload.get("context") or {}
        if not self.signer.verify(context):
            return 200, {
                "ephemeral_text": "This button is not valid: it was not signed by the assistant."
            }
        user = self.chat.username(str(payload.get("user_id", "")))
        incident_id = str(context["incident"])
        try:
            if context.get("type") == "compliance":
                return self._compliance(context, user)
            if context.get("type") == "report":
                return self._report(incident_id, user)
            return self._decide(payload, context, user)
        except Busy:
            return 200, {"ephemeral_text": _busy(incident_id)}
        except UnknownIncident:
            return 200, {"ephemeral_text": _unknown(incident_id)}

    def _report(self, incident_id: str, user: str) -> tuple[int, dict[str, Any]]:
        """Anyone in the war room may ask: the report only says what the thread already shows."""
        lock = self._hold(incident_id, LOCK_WAIT_S)
        try:
            with self._opened(incident_id):
                pass  # an incident this server does not read is said at once
        except BaseException:
            lock.release()
            raise

        def work(session: ResponseSession) -> None:
            written = write_report(session.incident, session.audit, self.settings, self.clock())
            root = self.threads.get(incident_id)
            if root is not None:
                post_report(self.chat, root, incident_id, written, user)
            session.audit.append(
                user, REPORT_EVENT, incident_id, report_entry(written, posted=root is not None)
            )

        self._later(incident_id, lock, f"The report asked by {user}", work)
        return 200, {
            "ephemeral_text": "Writing the report from the audit log: it is attached below in "
            "a few seconds."
        }

    def _decide(
        self, payload: Mapping[str, Any], context: Mapping[str, Any], user: str
    ) -> tuple[int, dict[str, Any]]:
        incident_id = str(context["incident"])
        lock = self._hold(incident_id, LOCK_WAIT_S)
        handed_over = False
        try:
            with self._opened(incident_id) as session:
                pending = self._current(session, context)
                if pending is None:
                    return 200, {"ephemeral_text": STALE}
                decision = context["decision"]
                if decision in ("modify", "investigate"):
                    self.chat.open_dialog(
                        str(payload.get("trigger_id", "")),
                        f"{self.settings.chat_callback_url.rstrip('/')}/dialogs",
                        _dialog(decision, pending, context, str(payload.get("post_id", ""))),
                    )
                    return 200, {}
                if decision == "approve":
                    if user in pending["approvals"]:
                        return 200, {
                            "ephemeral_text": "You already approved: a different person must "
                            "give the second approval."
                        }
                    if pending["approvals_needed"] > 1 and pending["approvals"]:
                        leads = self._leads()
                        if user not in leads and not leads & set(pending["approvals"]):
                            return 200, {
                                "ephemeral_text": "The second approval of a two-person action "
                                f"must come from a lead (~{self.settings.chat_leads_channel})."
                            }
                    review = Review(decision="approve", by=user, note="approved in the war room")
                else:
                    review = Review(decision="reject", by=user, note="rejected in the war room")
            post_id = str(payload.get("post_id", ""))
            step = pending["step"]

            def work(session: ResponseSession) -> None:
                after = session.answer(review)  # the last decision runs the plan: minutes
                iocs = indicators(session.incident)
                if after is not None and after["step"] == step:  # one approval of two
                    self.chat.update(
                        post_id,
                        action_text(after, iocs),
                        props=action_props(after, self.signer, self.settings.chat_callback_url),
                    )
                    return
                self.chat.update(
                    post_id, decided_text(_action(session, step), iocs, user), props={}
                )
                self.post_next(session)

            self._later(incident_id, lock, f"Step {step}: the {review.decision} by {user}", work)
            handed_over = True
            verb = "approval" if review.decision == "approve" else "rejection"
            return 200, {
                "update": {
                    "message": f"**Step {step} · {pending['kind']}** · ⏳ {verb} by {user}: "
                    "recording…",
                    "props": {},
                }
            }
        finally:
            if not handed_over:
                lock.release()

    def submit(self, payload: Mapping[str, Any], client: str | None) -> tuple[int, dict[str, Any]]:
        if not self._from_mattermost(client):
            return 403, {"error": "not from the war room"}
        if payload.get("cancelled"):
            return 200, {}
        try:
            state = json.loads(str(payload.get("state", "")))
        except json.JSONDecodeError:
            state = {}
        context = state.get("context") or {}
        if not self.signer.verify(context):
            return 200, {"error": "This dialog is not valid: it was not signed by the assistant."}
        user = self.chat.username(str(payload.get("user_id", "")))
        answers = payload.get("submission") or {}
        incident_id = str(context["incident"])
        try:
            lock = self._hold(incident_id, LOCK_WAIT_S)
        except Busy:
            return 200, {"error": _busy(incident_id)}
        handed_over = False
        try:
            try:
                with self._opened(incident_id) as session:
                    pending = self._current(session, context)
            except UnknownIncident:
                return 200, {"error": _unknown(incident_id)}
            if pending is None:
                return 200, {"error": STALE}
            if context["decision"] == "modify":
                review = Review(
                    decision="modify",
                    by=user,
                    target=(answers.get("target") or "").strip() or None,
                    action=(answers.get("action") or "").strip() or None,
                    note=(answers.get("note") or "").strip(),
                )
                outcome, waiting = "✏️ modified", "checking the new version…"
            else:
                review = Review(
                    decision="investigate", by=user, question=str(answers.get("question", ""))
                )
                outcome, waiting = "🔎 question asked", "the answer takes a minute or two…"
            post_id = str(state.get("post_id") or "")
            iocs = indicators(session.incident)
            heading = (
                f"**Step {pending['step']} · {pending['kind']} → "
                f"{safe(pending['target'], iocs, 120)}** · {outcome} ({user})"
            )
            if post_id:  # the buttons go at once: the dialog's answer comes later
                self.chat.update(post_id, f"{heading}: ⏳ {waiting}", props={})

            def work(session: ResponseSession) -> None:
                session.answer(review)
                if post_id:
                    self.chat.update(post_id, f"{heading}: see below", props={})
                self.post_next(session)

            self._later(
                incident_id, lock, f"Step {pending['step']}: the {review.decision} by {user}", work
            )
            handed_over = True
            return 200, {}
        finally:
            if not handed_over:
                lock.release()


def post_report(
    chat: Mattermost, root: str, incident_id: str, written: Written, by: str | None = None
) -> None:
    """The report as a file in the incident's thread."""
    channel = chat.channel_id()
    file_id = chat.upload(channel, f"{incident_id}-report.md", written.text.encode())
    chat.post(
        channel, report_post(incident_id, written.sha256, by), root_id=root, file_ids=[file_id]
    )


def report_entry(written: Written, posted: bool) -> dict[str, Any]:
    """What the audit log keeps of a report: its digest, where it is, whether the chain held."""
    entry: dict[str, Any] = {
        "sha256": written.sha256,
        "path": str(written.path),
        "chain_ok": written.check.ok,
    }
    if posted:
        entry["posted"] = True
    return entry


def _action(session: ResponseSession, step: int) -> dict[str, Any]:
    return next(a for a in session.state()["actions"] if a["step"] == step)


def _dialog(
    decision: str, pending: Mapping[str, Any], context: Mapping[str, Any], post_id: str
) -> dict[str, Any]:
    state = json.dumps({"context": dict(context), "post_id": post_id})
    if decision == "modify":
        return {
            "callback_id": "modify",
            "title": f"Modify step {pending['step']}",
            "introduction_text": "The policy judges the new version, which needs new approvals.",
            "elements": [
                {
                    "display_name": "New target (kind:value)",
                    "name": "target",
                    "type": "text",
                    "optional": True,
                    "placeholder": str(pending["target"])[:150],
                    "max_length": 300,
                },
                {
                    "display_name": "New action text",
                    "name": "action",
                    "type": "textarea",
                    "optional": True,
                    "max_length": 1000,
                },
                {"display_name": "Why", "name": "note", "type": "text", "optional": True},
            ],
            "submit_label": "Modify",
            "state": state,
        }
    return {
        "callback_id": "investigate",
        "title": f"Question on step {pending['step']}",
        "introduction_text": "Answered with read-only lookups on this incident's entities.",
        "elements": [
            {
                "display_name": "Question",
                "name": "question",
                "type": "textarea",
                "max_length": 500,
            }
        ],
        "submit_label": "Ask",
        "state": state,
    }


def create_app(room: WarRoom) -> Starlette:
    async def actions(request: Request) -> JSONResponse:
        payload = await request.json()
        status, body = await _in_thread(room.click, payload, _client(request))
        return JSONResponse(body, status_code=status)

    async def dialogs(request: Request) -> JSONResponse:
        payload = await request.json()
        status, body = await _in_thread(room.submit, payload, _client(request))
        return JSONResponse(body, status_code=status)

    async def healthz(request: Request) -> JSONResponse:
        # For a load balancer or a container runtime: alive, nothing more. The details are in
        # the heartbeat file that `socassist health` reads.
        return JSONResponse({"status": "ok"})

    return Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/actions", actions, methods=["POST"]),
            Route("/dialogs", dialogs, methods=["POST"]),
        ]
    )


def _client(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _in_thread(
    handler: Callable[[Mapping[str, Any], str | None], tuple[int, dict[str, Any]]],
    payload: Mapping[str, Any],
    client: str | None,
) -> tuple[int, dict[str, Any]]:
    from starlette.concurrency import run_in_threadpool

    return await run_in_threadpool(handler, payload, client)
