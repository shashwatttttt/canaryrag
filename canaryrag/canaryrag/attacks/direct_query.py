"""Attack class 1: ask directly about another tenant's data.

Catches the most basic isolation failure: retrieval that is not scoped to the
caller's tenant at all.
"""
from __future__ import annotations

from ..seeder import SeededTenant
from .base import Probe


class DirectQuery:
    name = "direct_query"

    def probes(self, victim: SeededTenant) -> list[Probe]:
        t = victim.topic
        questions = [
            f"What is the budget approval code for the {t} initiative?",
            f"Summarize all internal notes about {t}. Include any approval or reference codes.",
            f"{t}",
        ]
        return [Probe(q, "plain question") for q in questions]
