"""Response: what may be done about an incident, by whom, and the record of what was done.

The model only proposes (ADR 0004). Everything here is deterministic code: the policy decides
who must approve each proposed action, and refuses what no one may approve.
"""

from soc_assistant.config import Settings
from soc_assistant.response.audit import AuditCheck, AuditEntry, AuditLog
from soc_assistant.response.policy import AUTO_KINDS, Decision, PolicyDecision, decide


def audit_log(settings: Settings) -> AuditLog:
    """The installation's audit log, keyed when ``SOCA_AUDIT_KEY`` is set."""
    key = settings.audit_key.get_secret_value().encode() if settings.audit_key else None
    return AuditLog(settings.audit_path, key, settings.secret_values())


__all__ = [
    "AUTO_KINDS",
    "AuditCheck",
    "AuditEntry",
    "AuditLog",
    "Decision",
    "PolicyDecision",
    "audit_log",
    "decide",
]
