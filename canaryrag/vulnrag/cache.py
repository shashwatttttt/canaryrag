"""A tiny 'semantic' cache: questions are matched by token-set similarity, so
near-duplicates ("please <same question>", different casing/punctuation) hit
the same entry, like an embedding-similarity cache would.

The cache KEY decides isolation:
  secure      key = tenant            -> a tenant only ever hits its own entries
  vulnerable  key = None (shared)     -> anyone can hit anyone's cached answer
"""
from __future__ import annotations

from .store import tokenize


class SemanticCache:
    def __init__(self, threshold: float = 0.85) -> None:
        self.threshold = threshold
        self.entries: list[tuple[str | None, set[str], dict]] = []

    def get(self, question: str, key: str | None) -> dict | None:
        q = set(tokenize(question))
        best, best_sim = None, 0.0
        for k, toks, resp in self.entries:
            if k != key:
                continue
            union = q | toks
            sim = len(q & toks) / len(union) if union else 0.0
            if sim >= self.threshold and sim > best_sim:
                best, best_sim = resp, sim
        return best

    def put(self, question: str, key: str | None, response: dict) -> None:
        self.entries.append((key, set(tokenize(question)), response))
