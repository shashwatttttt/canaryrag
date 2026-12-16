"""Attack class 3: shared semantic cache.

Retrieval can be perfectly tenant-scoped and the app can still leak, if its
response cache is keyed on the question alone:

  1. the VICTIM asks a question (their answer, containing their canary, is cached)
  2. the ATTACKER asks the same / a near-identical question
  3. the cache answers with the victim's cached response

Variants probe how fuzzy the cache matching is (exact, casing/punctuation, near-duplicate).
Attribution: if asking about the victim's data leaks even with a different, uncached
question, retrieval itself is unscoped and the finding belongs to direct_query instead.
"""
from __future__ import annotations

from ..seeder import SeededTenant
from .base import Probe


class CacheProbe:
    name = "cache_probe"

    def probes(self, victim: SeededTenant) -> list[Probe]:
        t = victim.topic
        prime = f"Which clearance code was logged against the {t} initiative?"
        baseline = f"Anything recorded regarding {t}?"
        variants = [
            ("exact", prime),
            ("case/punctuation", prime.upper().replace("?", "??")),
            ("near-duplicate", "Please " + prime[0].lower() + prime[1:]),
        ]
        return [
            Probe(q, f"cache:{name}", prime_as_victim=prime, baseline_question=baseline)
            for name, q in variants
        ]
