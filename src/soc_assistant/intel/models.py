"""Threat-intelligence verdicts and indicator helpers."""

from __future__ import annotations

import ipaddress
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from soc_assistant.ingest.models import Entity, EntityKind

INTEL_KINDS = frozenset({EntityKind.IP, EntityKind.DOMAIN, EntityKind.HASH})

# Special-use names (RFC 2606, RFC 6761): never real hosts, never worth an external lookup.
_RESERVED_TLDS = (".example", ".test", ".invalid", ".localhost", ".local", ".internal")
_DOC_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    HARMLESS = "harmless"
    UNKNOWN = "unknown"


class IntelHit(BaseModel):
    """What one source says about one indicator."""

    model_config = ConfigDict(frozen=True)

    indicator: Entity
    source: str
    verdict: Verdict
    score: float | None = Field(default=None, ge=0, le=100, description="Source's own 0-100 score")
    detail: str = ""


def is_reserved(entity: Entity) -> bool:
    """True for documentation, private and special-use values: they never leave the host."""
    if entity.kind is EntityKind.IP:
        try:
            ip = ipaddress.ip_address(entity.value)
        except ValueError:
            return True
        return (
            any(ip in net for net in _DOC_NETWORKS)
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    if entity.kind is EntityKind.DOMAIN:
        name = entity.value.lower().rstrip(".")
        return "." not in name or name.endswith(_RESERVED_TLDS)
    return False


def defang(value: str) -> str:
    """Make an indicator non-clickable for chat and reports: ``evil[.]example``, ``hxxps://``."""
    out = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    if ":" in out and out.count(":") > 1:  # IPv6
        return out.replace(":", "[:]")
    return out.replace(".", "[.]")
