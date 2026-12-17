"""Response: what may be done about an incident, by whom, and the record of what was done.

The model only proposes (ADR 0004). Everything here is deterministic code: the policy decides
who must approve each proposed action, and refuses what no one may approve.
"""

from soc_assistant.response.policy import AUTO_KINDS, Decision, PolicyDecision, decide

__all__ = ["AUTO_KINDS", "Decision", "PolicyDecision", "decide"]
