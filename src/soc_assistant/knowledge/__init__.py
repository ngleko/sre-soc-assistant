"""Knowledge base for grounded triage: runbooks + ATT&CK, hybrid retrieval with provenance."""

from pathlib import Path

from soc_assistant.config import Settings
from soc_assistant.knowledge import integrity
from soc_assistant.knowledge.chunks import (
    Chunk,
    ChunkKind,
    attack_chunks,
    load_runbook,
    load_runbooks,
)
from soc_assistant.knowledge.index import BM25, Embedder, Hit, KnowledgeBase, Mode, tokenize


def knowledge_base(
    settings: Settings, embedder: Embedder | None = None, build: bool = False
) -> KnowledgeBase:
    """Runbooks from ``settings.knowledge_dir`` + the ATT&CK extract, vectors cached per model.

    Only runbooks that match the sealed manifest are loaded (``SOCA_KB_INTEGRITY``).
    """
    allowed = integrity.allowed(
        settings.knowledge_dir, settings.kb_integrity, settings.kb_manifest_sha256
    )
    chunks = load_runbooks(settings.knowledge_dir / "runbooks", allowed) + attack_chunks()
    cache = settings.data_dir / "kb" / f"{settings.embed_model.replace(':', '_')}.npz"
    return KnowledgeBase.load(chunks, Path(cache), embedder, build=build)


__all__ = [
    "BM25",
    "Chunk",
    "ChunkKind",
    "Embedder",
    "Hit",
    "KnowledgeBase",
    "Mode",
    "attack_chunks",
    "integrity",
    "knowledge_base",
    "load_runbook",
    "load_runbooks",
    "tokenize",
]
