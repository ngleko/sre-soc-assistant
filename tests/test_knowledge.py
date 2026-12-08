"""Knowledge base: runbook chunking with provenance, ATT&CK chunks, BM25, hybrid fusion, cache."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from soc_assistant.attack import TechniqueStatus, catalogue
from soc_assistant.knowledge import (
    BM25,
    Chunk,
    ChunkKind,
    KnowledgeBase,
    attack_chunks,
    load_runbook,
    load_runbooks,
    tokenize,
)

ROOT = Path(__file__).resolve().parent.parent
RUNBOOKS = ROOT / "knowledge" / "runbooks"


class BagOfWords:
    """Deterministic fake embedder: one dimension per vocabulary word. Counts its calls."""

    def __init__(self, vocabulary: list[str]) -> None:
        self.vocabulary = vocabulary
        self.calls = 0

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls += 1
        return [[float(w in tokenize(t)) for w in self.vocabulary] for t in texts]


def chunk(cid: str, text: str, kind: ChunkKind = ChunkKind.RUNBOOK) -> Chunk:
    return Chunk(id=cid, kind=kind, title=cid, text=text, source="test")


def test_every_runbook_splits_into_cited_sections() -> None:
    chunks = load_runbooks(RUNBOOKS)
    assert len({c.id for c in chunks}) == len(chunks)
    assert {c.id.split("#")[0] for c in chunks} == {
        f"runbook:{p.stem}" for p in RUNBOOKS.glob("*.md")
    }
    for c in chunks:
        path, lines = c.source.rsplit(":", 1)
        first = int(lines.split("-")[0])
        heading = (ROOT / path).read_text().splitlines()[first - 1]
        assert heading == f"## {c.title.split(' — ')[1]}", c.id


def test_runbook_techniques_exist_in_attack() -> None:
    attack = catalogue()
    for c in load_runbooks(RUNBOOKS):
        for tid in c.techniques:
            assert attack.check(tid).status is TechniqueStatus.VALID, (c.id, tid)


def test_runbook_without_front_matter(tmp_path: Path) -> None:
    path = tmp_path / "plain.md"
    path.write_text("# Plain\n\nintro\n\n## Step one\n\ndo this\n\n## Empty\n\n## Two\nthat\n")
    chunks = load_runbook(path)
    assert [c.id for c in chunks] == ["runbook:plain#step-one", "runbook:plain#two"]
    assert chunks[0].source.endswith(":5-8")
    assert chunks[0].techniques == ()


def test_attack_chunks_cover_active_techniques() -> None:
    chunks = {c.id: c for c in attack_chunks()}
    assert len(chunks) == 706
    masquerading = chunks["attack:T1036.005"]
    assert masquerading.title.startswith("T1036.005 Masquerading: Match Legitimate")
    assert masquerading.text.startswith("Tactics: Stealth.")
    assert "(Citation:" not in " ".join(c.text for c in chunks.values())


def test_bm25_prefers_rare_exact_terms() -> None:
    bm25 = BM25(["the cron job runs kworkerd", "the cron job runs backup", "nothing here"])
    scores = bm25.scores("kworkerd cron")
    assert scores[0] > scores[1] > scores[2] == 0


def test_render_is_bounded_and_cited() -> None:
    text = chunk("runbook:x#y", "word " * 400).render(100)
    assert text.startswith("[runbook:x#y] runbook:x#y\n")
    assert len(text) < 140


def test_hybrid_fusion_and_embedding_cache(tmp_path: Path) -> None:
    chunks = [
        chunk("runbook:a#1", "block the address at the firewall"),
        chunk("runbook:b#1", "rotate every secret the account could read"),
        chunk(
            "attack:T1", "adversaries may transfer tools into a compromised host", ChunkKind.ATTACK
        ),
    ]
    embedder = BagOfWords(["firewall", "secret", "tools", "block", "address"])
    cache = tmp_path / "kb.npz"

    assert KnowledgeBase.load(chunks, cache, embedder).mode == "bm25"  # nothing cached yet
    kb = KnowledgeBase.load(chunks, cache, embedder, build=True)
    assert kb.mode == "hybrid"
    assert cache.exists()

    calls = embedder.calls
    again = KnowledgeBase.load(chunks, cache, embedder)  # vectors reused, nothing embedded
    assert embedder.calls == calls
    [best, *_] = again.search("block address firewall", k=3)
    assert best.chunk.id == "runbook:a#1"
    assert best.bm25_rank == best.vector_rank == 1
    assert [h.chunk.id for h in again.search("tools", kind=ChunkKind.ATTACK)] == ["attack:T1"]
    assert again.get("runbook:b#1") is not None
    assert again.get("nope") is None

    changed = [*chunks[:2], chunk("attack:T1", "changed text", ChunkKind.ATTACK)]
    assert KnowledgeBase.load(changed, cache, embedder).mode == "bm25"  # stale cache detected


@pytest.mark.parametrize("mode", ["bm25", "vector", "hybrid"])
def test_modes_rank_independently(tmp_path: Path, mode: str) -> None:
    chunks = [chunk("runbook:a#1", "firewall"), chunk("runbook:b#1", "secret")]
    kb = KnowledgeBase.load(
        chunks, tmp_path / "kb.npz", BagOfWords(["firewall", "secret"]), build=True
    )
    [hit] = kb.search("firewall", k=1, mode=mode)  # type: ignore[arg-type]
    assert hit.chunk.id == "runbook:a#1"
    assert (hit.bm25_rank is None) == (mode == "vector")
    assert (hit.vector_rank is None) == (mode == "bm25")


def test_tokenize_drops_stop_words_and_keeps_ids() -> None:
    assert tokenize("The T1105 tool, from a host") == ["t1105", "tool", "host"]
    assert re.fullmatch(r"[a-z0-9 ]+", " ".join(tokenize("CRON[123]: (deploy) CMD")))
