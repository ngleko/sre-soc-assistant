"""Hybrid retrieval over the knowledge chunks: BM25 (exact words) + bge-m3 vectors (meaning).

Why both: BM25 finds rare exact tokens (``kworkerd``, ``3333``, ``authorized_keys``, ``T1105``)
that embeddings blur; embeddings find paraphrases ("named like a kernel thread" ~ "match a
legitimate name") that share no word. The two rankings are fused with Reciprocal Rank Fusion,
which needs no score calibration between them.
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, Protocol

import numpy as np
from pydantic import BaseModel, ConfigDict

from soc_assistant.knowledge.chunks import Chunk, ChunkKind

log = logging.getLogger(__name__)

Mode = Literal["hybrid", "bm25", "vector"]
_RRF_K = 60  # standard constant: damps the weight of the very first ranks
_POOL = 50  # candidates taken from each ranking before fusion
_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = frozenset(
    {"a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of"}
    | {"on", "or", "that", "the", "this", "to", "was", "were", "with"}
)


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


class BM25:
    """Okapi BM25 over a fixed corpus (k1 = 1.5, b = 0.75)."""

    def __init__(self, documents: Sequence[str], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1, self.b = k1, b
        self.docs = [Counter(tokenize(d)) for d in documents]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lengths) / max(1, len(self.docs))
        df = Counter(t for d in self.docs for t in d)
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def scores(self, query: str) -> list[float]:
        terms = [t for t in set(tokenize(query)) if t in self.idf]
        out = []
        for doc, length in zip(self.docs, self.lengths, strict=True):
            norm = self.k1 * (1 - self.b + self.b * length / self.avg)
            out.append(
                sum(
                    self.idf[t] * doc[t] * (self.k1 + 1) / (doc[t] + norm)
                    for t in terms
                    if t in doc
                )
            )
        return out


class Hit(BaseModel):
    """A retrieved chunk and why it was retrieved (rank in each list, fused score)."""

    model_config = ConfigDict(frozen=True)

    chunk: Chunk
    score: float
    bm25_rank: int | None = None
    vector_rank: int | None = None


class KnowledgeBase:
    """Chunks + BM25 + (optional) normalised embeddings, cached on disk by chunk digest."""

    def __init__(
        self,
        chunks: Sequence[Chunk],
        vectors: np.ndarray | None = None,
        embedder: Embedder | None = None,
    ) -> None:
        self.chunks = list(chunks)
        self.bm25 = BM25([f"{c.title}\n{c.text}" for c in self.chunks])
        self.vectors = vectors
        self.embedder = embedder

    @property
    def mode(self) -> Mode:
        return "hybrid" if self.vectors is not None and self.embedder is not None else "bm25"

    # ------------------------------------------------------------------ building
    @classmethod
    def load(
        cls,
        chunks: Sequence[Chunk],
        cache: Path,
        embedder: Embedder | None = None,
        build: bool = False,
        batch: int = 16,
    ) -> KnowledgeBase:
        """Reuse cached vectors; embed missing chunks only when ``build`` (it takes minutes).

        Without an embedder or a complete cache the base works in BM25-only mode.
        """
        known: dict[str, np.ndarray] = {}
        if cache.exists():
            with np.load(cache) as data:
                known = dict(zip(data["digests"].tolist(), data["vectors"], strict=True))
        missing = [c for c in chunks if c.digest not in known]
        if missing and build and embedder is not None:
            log.info("Embedding %d chunk(s)", len(missing))
            for i in range(0, len(missing), batch):
                part = missing[i : i + batch]
                vectors = embedder.embed([f"{c.title}\n{c.text}" for c in part])
                for chunk, vector in zip(part, vectors, strict=True):
                    known[chunk.digest] = _normalise(np.asarray(vector, dtype=np.float32))
            cache.parent.mkdir(parents=True, exist_ok=True)
            digests = [c.digest for c in chunks]
            np.savez(
                cache, digests=np.array(digests), vectors=np.stack([known[d] for d in digests])
            )
            missing = []
        if missing or not chunks:
            if missing:
                log.debug("%d chunk(s) not embedded: BM25-only retrieval", len(missing))
            return cls(chunks, None, embedder)
        return cls(chunks, np.stack([known[c.digest] for c in chunks]), embedder)

    # ------------------------------------------------------------------ search
    def get(self, chunk_id: str) -> Chunk | None:
        return next((c for c in self.chunks if c.id == chunk_id), None)

    def search(
        self, query: str, k: int = 5, kind: ChunkKind | None = None, mode: Mode = "hybrid"
    ) -> list[Hit]:
        allowed = [i for i, c in enumerate(self.chunks) if kind is None or c.kind is kind]
        rankings: dict[str, list[int]] = {}
        if mode in ("hybrid", "bm25"):
            scores = self.bm25.scores(query)
            ranked = sorted((i for i in allowed if scores[i] > 0), key=lambda i: -scores[i])
            rankings["bm25"] = ranked[:_POOL]
        if mode in ("hybrid", "vector") and self.vectors is not None and self.embedder is not None:
            query_vector = _normalise(np.asarray(self.embedder.embed([query])[0], np.float32))
            similarity = self.vectors[allowed] @ query_vector
            rankings["vector"] = [allowed[int(j)] for j in np.argsort(-similarity)[:_POOL]]
        fused: dict[int, float] = {}
        for ranked in rankings.values():
            for rank, index in enumerate(ranked):
                fused[index] = fused.get(index, 0.0) + 1.0 / (_RRF_K + rank + 1)
        best = sorted(fused, key=lambda i: -fused[i])[:k]
        return [
            Hit(
                chunk=self.chunks[i],
                score=round(fused[i], 5),
                bm25_rank=_rank(rankings.get("bm25"), i),
                vector_rank=_rank(rankings.get("vector"), i),
            )
            for i in best
        ]


def _rank(ranking: list[int] | None, index: int) -> int | None:
    if ranking is None or index not in ranking:
        return None
    return ranking.index(index) + 1


def _normalise(vector: np.ndarray) -> np.ndarray:
    norm = float(np.linalg.norm(vector))
    return vector / norm if norm else vector
