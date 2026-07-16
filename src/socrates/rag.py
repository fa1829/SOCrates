"""Lightweight retrieval over the local knowledge base (MITRE ATT&CK notes,
playbooks, detection-rule context).

Zero heavy dependencies by design: keyword-overlap scoring keeps the project
runnable anywhere. The interface is embedding-ready -- swap `KnowledgeBase.score`
for sentence-transformers + a vector store (see docs/ROADMAP in README) without
touching the agent.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is", "are",
    "with", "by", "this", "that", "it", "as", "at", "be", "from", "was",
}


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9\-\.]+", text.lower())
            if t not in _STOPWORDS and len(t) > 2}


@dataclass
class Chunk:
    source: str   # filename#section
    text: str


class KnowledgeBase:
    """Loads markdown files from knowledge/ and retrieves relevant chunks."""

    def __init__(self, knowledge_dir: str | Path):
        self.chunks: list[Chunk] = []
        kdir = Path(knowledge_dir)
        for md in sorted(kdir.glob("*.md")):
            self._chunk_file(md)

    def _chunk_file(self, path: Path) -> None:
        current_title = path.stem
        buf: list[str] = []
        for line in path.read_text().splitlines():
            if line.startswith("#"):
                self._flush(path.name, current_title, buf)
                current_title = line.lstrip("# ").strip()
                buf = []
            else:
                buf.append(line)
        self._flush(path.name, current_title, buf)

    def _flush(self, fname: str, title: str, buf: list[str]) -> None:
        text = "\n".join(buf).strip()
        if text:
            self.chunks.append(Chunk(source=f"{fname}#{title}", text=text))

    def retrieve(self, query: str, k: int = 3) -> list[Chunk]:
        q = _tokens(query)
        scored = []
        for c in self.chunks:
            overlap = len(q & _tokens(c.source + " " + c.text))
            if overlap:
                scored.append((overlap, c))
        scored.sort(key=lambda x: -x[0])
        return [c for _, c in scored[:k]]
