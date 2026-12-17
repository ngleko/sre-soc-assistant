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
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from soc_assistant.chat.actions import Signer, action_props, action_text, decided_text, version
from soc_assistant.chat.cards import indicators, reply_text, safe
from soc_assistant.chat.mattermost import ChatError, Mattermost
from soc_assistant.chat.threads import Threads
from soc_assistant.config import Settings
from soc_assistant.response.session import ResponseSession, Review
from soc_assistant.triage import Reply

SessionOpener = Callable[[str], AbstractContextManager[ResponseSession]]
STALE = "This action was already decided or changed: see the latest post in the thread."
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
        chat.post(channel, results_text(session), root_id=root)
        return
    chat.post(
        channel,
        action_text(pending, indicators(session.incident)),
        root_id=root,
        props=action_props(pending, signer, settings.chat_callback_url),
    )


class WarRoom:
    def __init__(
        self,
        settings: Settings,
        chat: Mattermost,
        threads: Threads,
        signer: Signer,
        open_session: SessionOpener,
    ) -> None:
        self.settings = settings
        self.chat = chat
        self.threads = threads
        self.signer = signer
        self.open_session = open_session
        self._lock = threading.Lock()  # one answer at a time: the session is a state machine

    # ------------------------------------------------------------------ posting
    def post_next(self, session: ResponseSession) -> None:
        post_next(self.settings, self.chat, self.threads, self.signer, session)

    # ------------------------------------------------------------------ questions
    def ask(self, incident_id: str, user_id: str, question: str) -> None:
        """A question addressed to the bot in the thread: a cited answer, in the thread."""
        root = self.threads.get(incident_id)
        if root is None:
            return
        user = self.chat.username(user_id)
        channel = self.chat.channel_id()
        limit = self.settings.chat_question_max_chars
        with self._lock, self.open_session(incident_id) as session:
            iocs = indicators(session.incident)
            asked = sum(
                e.event == "chat.question" and e.incident_id == incident_id
                for e in session.audit.entries()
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
                reply = Reply(
                    question=question[:limit], refused=f"is longer than {limit} characters"
                )
            else:
                reply = session.triager.answer(session.incident, session.events, question)
            session.audit.append(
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
            self.chat.post(channel, reply_text(reply, user, session.events, iocs), root_id=root)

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
        with self._lock, self.open_session(str(context["incident"])) as session:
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
                        "ephemeral_text": "You already approved: a different person must give "
                        "the second approval."
                    }
                if pending["approvals_needed"] > 1 and pending["approvals"]:
                    leads = self._leads()
                    if user not in leads and not leads & set(pending["approvals"]):
                        return 200, {
                            "ephemeral_text": "The second approval of a two-person action must "
                            f"come from a lead (~{self.settings.chat_leads_channel})."
                        }
                review = Review(decision="approve", by=user, note="approved in the war room")
            else:
                review = Review(decision="reject", by=user, note="rejected in the war room")
            after = session.answer(review)
            iocs = indicators(session.incident)
            if after is not None and after["step"] == pending["step"]:  # one approval of two
                return 200, {
                    "update": {
                        "message": action_text(after, iocs),
                        "props": action_props(after, self.signer, self.settings.chat_callback_url),
                    }
                }
            action = _action(session, pending["step"])
            self.post_next(session)
            return 200, {"update": {"message": decided_text(action, iocs, user), "props": {}}}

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
        with self._lock, self.open_session(str(context["incident"])) as session:
            pending = self._current(session, context)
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
                outcome = "✏️ modified"
            else:
                review = Review(
                    decision="investigate", by=user, question=str(answers.get("question", ""))
                )
                outcome = "🔎 question asked"
            session.answer(review)
            if post_id := state.get("post_id"):
                iocs = indicators(session.incident)
                self.chat.update(
                    post_id,
                    f"**Step {pending['step']} · {pending['kind']} → "
                    f"{safe(pending['target'], iocs, 120)}** · {outcome} ({user}): see below",
                    props={},
                )
            self.post_next(session)
            return 200, {}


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

    return Starlette(
        routes=[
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
