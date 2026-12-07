"""Detection: Wazuh alerts and behavioural detectors → signals."""

from soc_assistant.detection.signals import DETECTORS, Signal, alert_signals, build_signals

__all__ = ["DETECTORS", "Signal", "alert_signals", "build_signals"]
