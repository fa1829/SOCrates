"""Hybrid retrieval over playbooks and the ATT&CK catalog.

v1 used keyword overlap and its README recorded the consequence: alerts whose
vocabulary missed the knowledge base retrieved nothing, and those were the
alerts the model most often answered with malformed JSON. v2 fixes the
retrieval side in two layers:

1. **BM25** (Okapi, k1=1.5, b=0.75) over every knowledge chunk and every live
   ATT&CK technique -- name, description and MITRE's detection strategy. Pure
   Python, no dependencies, deterministic.
2. **Dense embeddings** (optional, ``pip install socrates[embeddings]``) with
   a sentence-transformers model, fused with BM25 by Reciprocal Rank Fusion
   (k=60). Fusion needs no score calibration between the two retrievers.

Source-provided technique hints (Sentinel/Defender already tag alerts) are
injected as guaranteed hits, so grounding never depends on lexical luck when
the product has already done the mapping.
"""
from __future__ import annotations

import math
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .attack import AttackCatalog

_WORD = re.compile(r"[a-z0-9]+(?:\.[0-9]+)?")
_STOP = frozenset(
    "a an and are as at be by for from has have in is it its of on or that the to was were will with "  # noqa: SIM905
    "this these those not no can may via".split()
)


def tokenize(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOP and len(w) > 1]


@dataclass(frozen=True)
class Chunk:
    id: str        # citation key, e.g. "attack:T1110.003" or "playbook:triage_playbook#Severity"
    title: str
    text: str


class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.docs = docs
        self.len = [len(d) for d in docs]
        self.avg = sum(self.len) / max(len(docs), 1)
        self.tf = [Counter(d) for d in docs]
        df: Counter[str] = Counter()
        for d in docs:
            df.update(set(d))
        n = len(docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def scores(self, query: list[str]) -> list[float]:
        out = []
        for i, tf in enumerate(self.tf):
            s = 0.0
            norm = self.k1 * (1 - self.b + self.b * self.len[i] / self.avg)
            for q in query:
                f = tf.get(q)
                if f:
                    s += self.idf[q] * f * (self.k1 + 1) / (f + norm)
            out.append(s)
        return out


def _rrf(rankings: list[list[int]], k: int = 60) -> list[int]:
    fused: dict[int, float] = defaultdict(float)
    for ranking in rankings:
        for rank, idx in enumerate(ranking):
            fused[idx] += 1.0 / (k + rank + 1)
    return sorted(fused, key=lambda i: -fused[i])


class Retriever:
    def __init__(self, chunks: list[Chunk], use_embeddings: bool | None = None):
        self.chunks = chunks
        self.bm25 = BM25([tokenize(f"{c.title} {c.title} {c.text}") for c in chunks])
        self._index = {c.id: i for i, c in enumerate(chunks)}
        self._encoder: Any = None
        self._matrix: Any = None
        want = use_embeddings if use_embeddings is not None else \
            os.environ.get("SOCRATES_EMBEDDINGS", "0") == "1"
        if want:
            self._init_dense()

    @property
    def mode(self) -> str:
        return "hybrid(bm25+dense,rrf)" if self._encoder is not None else "bm25"

    def _init_dense(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore
        except ImportError:  # optional extra not installed -> stay lexical
            return
        name = os.environ.get("SOCRATES_EMBED_MODEL", "BAAI/bge-small-en-v1.5")
        self._encoder = SentenceTransformer(name)
        self._matrix = self._encoder.encode(
            [f"{c.title}. {c.text}" for c in self.chunks], normalize_embeddings=True)

    @classmethod
    def build(cls, knowledge_dir: str | Path | None, catalog: AttackCatalog,
              use_embeddings: bool | None = None) -> Retriever:
        chunks: list[Chunk] = []
        if knowledge_dir and Path(knowledge_dir).is_dir():
            for f in sorted(Path(knowledge_dir).glob("*.md")):
                chunks.extend(_split_markdown(f))
        for t in catalog.all():
            chunks.append(Chunk(id=f"attack:{t.id}", title=t.label,
                                text=f"Tactics: {', '.join(t.tactics)}. {t.description} "
                                     f"Detection: {t.detection}"))
        return cls(chunks, use_embeddings)

    def retrieve(self, query: str, k: int = 5, must_include: list[str] | None = None,
                 knowledge_quota: int = 2) -> list[Chunk]:
        """Top-k chunks. ``must_include`` IDs (e.g. product technique hints) are
        always returned first; at least ``knowledge_quota`` slots go to playbook
        knowledge so the model sees *policy*, not only ATT&CK definitions."""
        q = tokenize(query)
        lex = self.bm25.scores(q)
        lex_rank = [i for i in sorted(range(len(lex)), key=lambda i: -lex[i]) if lex[i] > 0]
        rankings = [lex_rank[:50]]
        if self._encoder is not None and self._matrix is not None:
            qv = self._encoder.encode([query], normalize_embeddings=True)[0]
            sims = self._matrix @ qv
            rankings.append(list(sims.argsort()[::-1][:50]))
        order = _rrf(rankings) if len(rankings) > 1 else rankings[0]

        picked: list[int] = [self._index[m] for m in (must_include or []) if m in self._index]
        kb = [i for i in order if not self.chunks[i].id.startswith("attack:")]
        for i in kb[:knowledge_quota]:
            if i not in picked:
                picked.append(i)
        for i in order:
            if len(picked) >= k:
                break
            if i not in picked:
                picked.append(i)
        return [self.chunks[i] for i in picked[:max(k, len(must_include or []))]]


def _split_markdown(path: Path) -> list[Chunk]:
    """One chunk per heading (#, ##, ###)."""
    chunks: list[Chunk] = []
    title = path.stem
    buf: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#{1,3}\s+(.*)", line)
        if m:
            if "".join(buf).strip():
                chunks.append(Chunk(id=f"kb:{path.stem}#{title}", title=title, text=" ".join(buf).strip()))
            title, buf = m.group(1).strip(), []
        else:
            buf.append(line.strip())
    if "".join(buf).strip():
        chunks.append(Chunk(id=f"kb:{path.stem}#{title}", title=title, text=" ".join(buf).strip()))
    return chunks
