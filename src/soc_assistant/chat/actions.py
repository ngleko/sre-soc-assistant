"""The checkpoint as a Mattermost post: one action, four buttons, each bound to that decision.

Mattermost does not sign the calls its buttons make. A button's ``context`` therefore carries an
HMAC over the incident, the step, the decision and the moment the action was put to the analysts
(its ``version``: target, text, when it was asked, answers so far), with a key only the assistant
holds (``SOCA_CHAT_ACTION_KEY``): a button cannot be forged, moved to another action, or reused
once the action was decided, modified or questioned. The identity
of who clicked comes from Mattermost (``user_id``), checked on the server side (``server.py``).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from typing import Any

from soc_assistant.chat.cards import POLICY_LABEL, safe
from soc_assistant.response.compliance import DECISIONS as COMPLIANCE_DECISIONS

ANSWER_LINES = 12  # per answer to a question, each line escaped on its own
DECISIONS = ("approve", "reject", "modify", "investigate")
_LABEL = {
    "approve": "Approve",
    "reject": "Reject",
    "modify": "Modify…",
    "investigate": "Investigate…",
}
_STYLE = {"approve": "good", "reject": "danger", "modify": "default", "investigate": "primary"}


def version(pending: Mapping[str, Any]) -> str:
    """What a button is valid for: this exact version of the action (approvals aside)."""
    seen = [pending[k] for k in ("kind", "target", "action", "asked_at")]
    seen.append(len(pending["answers"]))
    return hashlib.sha256(json.dumps(seen).encode()).hexdigest()[:32]


class Signer:
    """Signs a button's context, every field of it, so none can be changed or made up.

    Three kinds of buttons: a response checkpoint (incident, step, decision, version), a
    regulatory clock (``type: compliance``, incident, regulation, decision, deadline, version)
    and the report (``type: report``, incident, decision ``write``).
    """

    def __init__(self, key: str) -> None:
        if len(key) < 16:
            raise ValueError("the action key must be at least 16 characters")
        self._key = key.encode()

    def _mac(self, fields: Mapping[str, Any]) -> str:
        message = json.dumps(dict(fields), sort_keys=True, separators=(",", ":")).encode()
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def sign(self, fields: Mapping[str, Any]) -> dict[str, Any]:
        return {**fields, "sig": self._mac(fields)}

    def context(self, incident: str, step: int, decision: str, version: str) -> dict[str, Any]:
        return self.sign(
            {"incident": incident, "step": step, "decision": decision, "version": version}
        )

    def verify(self, context: Mapping[str, Any]) -> bool:
        if not isinstance(context, Mapping):
            return False
        fields = {k: v for k, v in context.items() if k != "sig"}
        if not {"incident", "decision", "version"} <= fields.keys():
            return False
        if fields.get("type") == "compliance":
            allowed = fields["decision"] in COMPLIANCE_DECISIONS
        elif fields.get("type") == "report":
            allowed = fields["decision"] == "write"
        else:
            allowed = fields["decision"] in DECISIONS and isinstance(fields.get("step"), int)
        try:
            expected = self._mac(fields)
        except (TypeError, ValueError):
            return False
        return allowed and hmac.compare_digest(expected, str(context.get("sig", "")))


def action_text(pending: Mapping[str, Any], indicators: Sequence[str]) -> str:
    needed = pending["approvals_needed"]
    approvals = pending["approvals"]
    lines = [
        f"**Step {pending['step']} · {pending['kind']} → "
        f"{safe(pending['target'], indicators, 120)}** · risk {pending['risk']} · "
        f"{POLICY_LABEL.get(pending['policy'], pending['policy'])}",
        safe(pending["action"], indicators, 400),
        "",
        "Why a person must decide: "
        + "; ".join(safe(r, indicators, 200) for r in pending["reasons"]),
        f"Approvals: {len(approvals)} of {needed}"
        + (f" ({', '.join(approvals)})" if approvals else ""),
    ]
    for answer in pending["answers"]:
        shown = answer.splitlines()
        lines.append("")
        lines += [f"> {safe(line, indicators, 300)}" for line in shown[:ANSWER_LINES]]
        if len(shown) > ANSWER_LINES:
            lines.append(
                f"> … {len(shown) - ANSWER_LINES} more line(s): socassist respond answer shows all"
            )
    return "\n".join(lines)


def action_props(pending: Mapping[str, Any], signer: Signer, callback_url: str) -> dict[str, Any]:
    """Four buttons, each carrying its own signed context."""
    actions = [
        {
            "id": decision,
            "name": _LABEL[decision],
            "style": _STYLE[decision],
            "integration": {
                "url": f"{callback_url.rstrip('/')}/actions",
                "context": signer.context(
                    pending["incident_id"], pending["step"], decision, version(pending)
                ),
            },
        }
        for decision in DECISIONS
        if decision != "investigate" or pending["investigations_left"] > 0
    ]
    return {"attachments": [{"actions": actions}]}


def report_props(incident_id: str, signer: Signer, callback_url: str) -> dict[str, Any]:
    """One button: the post-incident report, written again from the log at each click."""
    context = signer.sign(
        {"type": "report", "incident": incident_id, "decision": "write", "version": "1"}
    )
    button = {
        "id": "report",
        "name": "Post-incident report",
        "style": "primary",
        "integration": {"url": f"{callback_url.rstrip('/')}/actions", "context": context},
    }
    return {"attachments": [{"actions": [button]}]}


def decided_text(action: Mapping[str, Any], indicators: Sequence[str], by: str) -> str:
    """What the post of a decided action becomes: no more buttons, the outcome and who."""
    outcome = {
        "approved": "✅ approved",
        "rejected": "❌ rejected",
        "denied": "⛔ refused by the policy",
        "pending": "⏳ still waiting",
        "executed": "✅ approved and executed",
        "manual": "✅ approved, to do by hand",
        "skipped": "⏭ approved, skipped at the last check",
        "failed": "⚠️ approved, execution failed",
    }.get(action["status"], action["status"])
    approvals = action.get("approvals") or []
    who = f" by {', '.join(approvals)}" if approvals else f" ({by})"
    return (
        f"**Step {action['step']} · {action['kind']} → {safe(action['target'], indicators, 120)}**"
        f" · {outcome}{who}\n{safe(action['action'], indicators, 400)}"
    )
