"""The regulatory clocks as a post in the incident's thread, and their reminders.

Only bot-written text and the incident's own fields appear here (no model text), and what comes
from the incident still goes through ``safe()``. A reminder mentions the leads: they decide.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from soc_assistant.chat.actions import Signer
from soc_assistant.chat.cards import safe
from soc_assistant.response.compliance import (
    SOURCE,
    TITLE,
    Deadline,
    Obligation,
    rulings_text,
)

_STATUS = {
    "to_assess": "⚖️ to assess by a lead",
    "applies": "✅ applies",
    "not_applicable": "🚫 does not apply",
}
_STAGE = {
    "half": "half the time is gone",
    "three_quarters": "three quarters of the time are gone",
    "one_hour": "less than one hour left",
    "overdue": "**the deadline has passed**",
}


def left(due: datetime | None, now: datetime) -> str:
    if due is None:
        return "without undue delay"
    seconds = (due - now).total_seconds()
    if seconds <= 0:
        return f"overdue by {_span(-seconds)}"
    return f"{_span(seconds)} left"


def _span(seconds: float) -> str:
    hours = int(seconds // 3600)
    if hours >= 48:
        return f"{hours // 24} d"
    return f"{hours} h {int(seconds % 3600 // 60):02d}" if hours else f"{int(seconds // 60)} min"


def version(obligation: Obligation) -> str:
    # the number of rulings too: after applies -> does not apply -> applies, a button of the
    # first "applies" state must not count as a decision on the third
    seen = [
        obligation.regulation,
        obligation.status,
        sorted(obligation.sent),
        len(obligation.rulings),
    ]
    return hashlib.sha256(json.dumps(seen).encode()).hexdigest()[:32]


def clocks_text(
    incident_id: str,
    obligations: Sequence[Obligation],
    aware: datetime,
    now: datetime,
    leads_channel: str,
) -> str:
    lines = [
        f"#### ⏱ Regulatory clocks · {incident_id}",
        f"Started {aware:%Y-%m-%d %H:%M} UTC, when this thread opened (the legal start is when "
        "the organisation became aware). The assistant computes dates; whether a text applies "
        f"is a legal decision, taken by a lead of ~{leads_channel} with the DPO or legal.",
    ]
    for o in obligations:
        who = f" ({safe(o.decided_by, (), 40)})" if o.decided_by else ""
        lines += [
            "",
            f"**{TITLE[o.regulation]}** · {SOURCE[o.regulation]} · {_STATUS[o.status]}{who}",
        ]
        if o.revised:
            lines.append(f"Revised: {rulings_text(o, lambda name: safe(name, (), 40))}.")
        if o.hints:
            lines.append("May apply: " + "; ".join(safe(h, (), 200) for h in o.hints))
        elif o.status == "to_assess":
            lines.append("No sign of it in the incident's data: a lead confirms.")
        if o.status == "not_applicable":
            continue
        lines += ["", "| Report | Due (UTC) | Left | Status |", "|---|---|---|---|"]
        for d in o.deadlines:
            sent = o.sent.get(d.key)
            status = f"✅ sent ({sent[0]}, {sent[1][5:16].replace('T', ' ')} UTC)" if sent else "⏳"
            due = f"{d.due:%m-%d %H:%M}" if d.due else "none"
            lines.append(f"| {d.title} | {due} | {'' if sent else left(d.due, now)} | {status} |")
        lines += [f"* {d.title}: {d.contents}." for d in o.deadlines if d.key not in o.sent]
    return "\n".join(lines)


def clocks_props(
    incident_id: str, obligations: Sequence[Obligation], signer: Signer, callback_url: str
) -> dict[str, Any]:
    url = f"{callback_url.rstrip('/')}/actions"
    actions: list[dict[str, Any]] = []

    def button(o: Obligation, decision: str, name: str, style: str, deadline: str = "") -> None:
        context = signer.sign(
            {
                "type": "compliance",
                "incident": incident_id,
                "regulation": o.regulation,
                "decision": decision,
                "deadline": deadline,
                "version": version(o),
            }
        )
        actions.append(
            {
                "id": f"{o.regulation}{decision}{deadline}".replace("_", ""),
                "name": name,
                "style": style,
                "integration": {"url": url, "context": context},
            }
        )

    for o in obligations:
        title = TITLE[o.regulation]
        if o.status == "to_assess":
            button(o, "applies", f"{title} applies", "danger")
            button(o, "not_applicable", f"{title} does not apply", "default")
        elif o.status == "applies":  # a ruling can be revised; the audit log keeps both
            button(o, "not_applicable", f"{title} no longer applies", "default")
        else:
            button(o, "applies", f"{title} applies after all", "danger")
        if o.status != "not_applicable":
            for d in o.open:
                button(o, "sent", f"{title}: {d.short}", "good", d.key)
    return {"attachments": [{"actions": actions}]} if actions else {}


def reminder_text(
    incident_id: str, deadline: Deadline, stage: str, now: datetime, leads: Sequence[str]
) -> str:
    who = " ".join(f"@{name}" for name in sorted(leads)) or "leads"
    due = f"{deadline.due:%Y-%m-%d %H:%M} UTC" if deadline.due else "without undue delay"
    return (
        f"⏰ {who}: {TITLE[deadline.regulation]} · {deadline.title} for {incident_id}: "
        f"{_STAGE[stage]} (due {due}, {left(deadline.due, now)}). Mark it sent, or rule the "
        "regulation out, in the clocks post above."
    )
