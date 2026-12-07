"""Correlation: signals → incidents."""

from soc_assistant.correlation.engine import TACTIC_ORDER, Incident, correlate

__all__ = ["TACTIC_ORDER", "Incident", "correlate"]
