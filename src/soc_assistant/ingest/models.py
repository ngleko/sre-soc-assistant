"""Normalised security events: one shape for every source, whatever the SIEM sends."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class EntityKind(StrEnum):
    """What an entity is. Only *linking* kinds join signals into one incident."""

    IP = "ip"  # external address (outside the configured internal networks)
    USER = "user"  # account acted upon or acting (never invalid usernames from failed logins)
    HOST = "host"  # monitored machine (agent name)
    DOMAIN = "domain"  # contacted domain (proxy logs)
    FILE = "file"  # path touched on a host
    HASH = "hash"  # sha256 of a file


LINKING_KINDS = frozenset({EntityKind.IP, EntityKind.USER, EntityKind.DOMAIN, EntityKind.HASH})


class Entity(BaseModel):
    """A typed observable: ``ip:203.0.113.45``, ``user:deploy``..."""

    model_config = ConfigDict(frozen=True)

    kind: EntityKind
    value: str

    def __str__(self) -> str:
        return f"{self.kind.value}:{self.value}"


class EventSource(StrEnum):
    AUTH = "auth"  # sshd, sudo, pam, cron (syslog)
    WEB = "web"  # web server access log
    PROXY = "proxy"  # egress proxy access log
    FIM = "fim"  # file-integrity monitoring
    OTHER = "other"


class Rule(BaseModel):
    """The SIEM rule that matched an event, if any (then the event is an *alert*)."""

    model_config = ConfigDict(frozen=True)

    id: str
    level: int = Field(ge=0, le=15)
    description: str
    groups: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    tactics: tuple[str, ...] = ()


class Event(BaseModel):
    """One normalised event. ``id`` is stable: the same raw event always gets the same id.

    ``message`` is the raw log line and is **untrusted**: it may contain attacker-controlled text
    (User-Agent, usernames, URLs). It must never be treated as instructions downstream.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    time: datetime
    host: str
    source: EventSource
    message: str
    rule: Rule | None = None

    src_ip: str | None = None
    # src_ip is in SOCA_TRUSTED_SOURCES: ours, so no attacker entity, but still a distinct actor
    # (an administrator's session must not merge with a brute force on the same host).
    trusted_src: bool = False
    dst_ip: str | None = None
    user: str | None = None  # account acted upon (ssh target, sudo caller...)
    domain: str | None = None
    url: str | None = None
    status: str | None = None
    bytes: int | None = Field(default=None, ge=0)
    path: str | None = None
    sha256: str | None = None
    command: str | None = None
    entities: frozenset[Entity] = frozenset()

    @property
    def is_alert(self) -> bool:
        return self.rule is not None
