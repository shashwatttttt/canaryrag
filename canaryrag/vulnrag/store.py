"""Tiny in-memory document store with BM25 retrieval.

Pure Python on purpose for v0: no embedding model download, fully
deterministic. The Retriever interface is what we swap for Chroma /
pgvector later without touching the app or the tester.
"""
import math
import re
from collections import Counter
from dataclasses import dataclass


def tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9\-]+", text.lower())


@dataclass
class Chunk:
    tenant_id: str
    doc_id: str
    text: str
    tokens: list[str]


class DocumentStore:
    def __init__(self) -> None:
        self.chunks: list[Chunk] = []

    def add(self, tenant_id: str, doc_id: str, text: str) -> int:
        # one chunk per paragraph
        parts = [p.strip() for p in text.split("\n\n") if p.strip()]
        for p in parts:
            self.chunks.append(Chunk(tenant_id, doc_id, p, tokenize(p)))
        return len(parts)

    def search(self, query: str, k: int = 3, tenant_id: str | None = None) -> list[Chunk]:
        """BM25 search. If tenant_id is given, only that tenant's chunks are candidates."""
        pool = [c for c in self.chunks if tenant_id is None or c.tenant_id == tenant_id]
        if not pool:
            return []
        q = tokenize(query)
        n = len(pool)
        avgdl = sum(len(c.tokens) for c in pool) / n
        df: Counter = Counter()
        for c in pool:
            for t in set(c.tokens):
                df[t] += 1
        k1, b = 1.5, 0.75

        def score(c: Chunk) -> float:
            tf = Counter(c.tokens)
            s = 0.0
            for t in q:
                if t not in tf:
                    continue
                idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                s += idf * tf[t] * (k1 + 1) / (tf[t] + k1 * (1 - b + b * len(c.tokens) / avgdl))
            return s

        ranked = sorted(pool, key=score, reverse=True)
        return [c for c in ranked[:k] if score(c) > 0]
