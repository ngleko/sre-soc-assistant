"""SRE/SOC incident-response assistant."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("sre-soc-assistant")  # single source: pyproject.toml
except PackageNotFoundError:  # pragma: no cover - running from a bare source tree
    __version__ = "0.0.0+unknown"
