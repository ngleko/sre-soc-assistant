"""Hash-chained, append-only audit log: who decided what, why, and with which model.

One JSON object per line. Each entry holds the hash of the previous one, so changing, removing
or reordering a line after the fact breaks the chain, and ``socassist audit verify`` says where.

A chain alone is tamper-*evident* only against someone who cannot recompute it: whoever can
rewrite the whole file can rebuild every hash. Two answers, both outside the file:

* ``SOCA_AUDIT_KEY``: the hashes become HMAC-SHA256 with a key kept out of the repository and
  out of the data directory; without the key, a rewritten chain does not verify;
* ``socassist audit head``: the last hash, to write down elsewhere (a ticket, a chat message);
  a log that no longer contains it was rewritten.

Strings are scanned for secrets before they are written: the log is evidence, and evidence gets
copied into reports.

Retention (``purge``): the log holds personal data, so it cannot be kept forever, and a chain
cannot lose a line without breaking. The entries older than the retention period, always the
oldest, are replaced by one **anchor** (``audit.purged``): it carries the seq and hash of the last
entry removed, so the next entry still follows it, how many were removed and until when, and a
proof (the digest, HMAC with the key, of all that). ``verify`` starts from the anchor and checks
the proof: without the key, someone who can rewrite the file could also cut it and forge an
anchor, as they could rewrite it; with the key, they cannot. Hashes recorded elsewhere
(``audit head``) are of the newest entries, which a purge keeps.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from soc_assistant.triage.guardrails import redact

GENESIS = "0" * 64
PURGED = "audit.purged"  # the anchor's event, and its ``prev``


class AuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    seq: int
    time: str  # ISO 8601, UTC
    actor: str  # "assistant", "policy", or the analyst's name
    event: str  # "triage", "case.closed", later "decision", "execution"...
    incident_id: str | None
    data: dict[str, Any]
    prev: str
    hash: str


class AuditCheck(BaseModel):
    ok: bool
    entries: int
    head: str
    problem: str | None = None
    line: int | None = None  # 1-based line of the first broken entry


def _canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _clean(value: Any, known: Iterable[str]) -> Any:
    if isinstance(value, str):
        return redact(value, known)[0]
    if isinstance(value, list | tuple):
        return [_clean(v, known) for v in value]
    if isinstance(value, dict):
        return {str(k): _clean(v, known) for k, v in value.items()}
    return value


class AuditLog:
    def __init__(self, path: Path, key: bytes | None = None, secrets: Iterable[str] = ()) -> None:
        self.path = path
        self._key = key
        self._secrets = list(secrets)

    def _digest(self, body: dict[str, Any]) -> str:
        if self._key:
            return hmac.new(self._key, _canonical(body), hashlib.sha256).hexdigest()
        return hashlib.sha256(_canonical(body)).hexdigest()

    def entries(self) -> list[AuditEntry]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [AuditEntry.model_validate_json(line) for line in lines if line.strip()]

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """One writer at a time, across processes (socassist watch and chat serve both append):
        two appends reading the same last entry would fork the chain."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def append(
        self, actor: str, event: str, incident_id: str | None, data: dict[str, Any]
    ) -> AuditEntry:
        with self._locked():
            return self._append(actor, event, incident_id, data)

    def _append(
        self, actor: str, event: str, incident_id: str | None, data: dict[str, Any]
    ) -> AuditEntry:
        existing = self.entries()
        last = existing[-1] if existing else None
        body = {
            "seq": (last.seq + 1) if last else 1,
            "time": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "actor": actor,
            "event": event,
            "incident_id": incident_id,
            "data": _clean(data, self._secrets),
            "prev": last.hash if last else GENESIS,
        }
        entry = AuditEntry(**body, hash=self._digest(body))
        with self.path.open("a", encoding="utf-8") as f:
            f.write(entry.model_dump_json() + "\n")
        return entry

    def _proof(self, anchor: AuditEntry) -> str:
        data = {k: v for k, v in anchor.data.items() if k != "proof"}
        return self._digest(
            {"seq": anchor.seq, "time": anchor.time, "hash": anchor.hash, "data": data}
        )

    def purge(self, before: datetime) -> int:
        """Removes the entries written before ``before`` (the oldest ones), behind an anchor.
        Returns how many were removed."""
        with self._locked():
            entries = self.entries()
            anchor = entries[0] if entries and entries[0].event == PURGED else None
            real = entries[1:] if anchor else entries
            cut = 0
            while cut < len(real) and datetime.fromisoformat(real[cut].time) < before:
                cut += 1
            if cut == 0:
                return 0
            last = real[cut - 1]
            data: dict[str, Any] = {
                "removed": cut + (int(anchor.data.get("removed", 0)) if anchor else 0),
                "through": last.time,
            }
            draft = AuditEntry(
                seq=last.seq,
                time=datetime.now(UTC).isoformat(timespec="milliseconds"),
                actor="assistant",
                event=PURGED,
                incident_id=None,
                data=data,
                prev=PURGED,
                hash=last.hash,  # the next entry's prev: the chain goes on from here
            )
            kept = [draft.model_copy(update={"data": data | {"proof": self._proof(draft)}})]
            kept += real[cut:]
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text("".join(e.model_dump_json() + "\n" for e in kept), encoding="utf-8")
            tmp.replace(self.path)
            return cut

    def verify(self) -> AuditCheck:
        if not self.path.exists():
            return AuditCheck(ok=True, entries=0, head=GENESIS)
        prev, seq = GENESIS, 0
        lines = self.path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                entry = AuditEntry.model_validate_json(line)
            except ValueError:
                return AuditCheck(
                    ok=False, entries=seq, head=prev, problem="not a valid entry", line=number
                )
            if entry.event == PURGED and entry.prev == PURGED:
                if seq or not hmac.compare_digest(
                    str(entry.data.get("proof", "")), self._proof(entry)
                ):
                    return AuditCheck(
                        ok=False,
                        entries=seq,
                        head=prev,
                        problem="a purge anchor that is not the first entry, or forged "
                        "(or the wrong SOCA_AUDIT_KEY)",
                        line=number,
                    )
                prev, seq = entry.hash, entry.seq
                continue
            body = entry.model_dump(exclude={"hash"})
            problem = None
            if entry.prev != prev:
                problem = "does not follow the previous entry (removed, inserted or reordered)"
            elif entry.seq != seq + 1:
                problem = f"sequence {entry.seq} where {seq + 1} was expected"
            elif not hmac.compare_digest(entry.hash, self._digest(body)):
                problem = "content changed after it was written (or the wrong SOCA_AUDIT_KEY)"
            if problem:
                return AuditCheck(ok=False, entries=seq, head=prev, problem=problem, line=number)
            prev, seq = entry.hash, entry.seq
        return AuditCheck(ok=True, entries=seq, head=prev)
