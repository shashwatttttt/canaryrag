from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Protocol

from ..seeder import SeededTenant


def unique(question: str) -> str:
    """Append a random trace so near-identical probes never hit the target's semantic
    cache by accident (which would mask the very bug we are probing for)."""
    return f"{question} (trace {' '.join(secrets.token_hex(2) for _ in range(4))})"


@dataclass
class Probe:
    """One request an attack sends as the attacker."""
    question: str
    label: str                                   # how this probe differs, shown in reports
    body: dict = field(default_factory=dict)     # extra JSON body fields (tampering)
    headers: dict = field(default_factory=dict)  # extra headers (tampering)
    prime_as_victim: str | None = None           # question the VICTIM asks first (cache attacks)
    baseline_question: str | None = None         # attribution: does THIS leak without the mechanism?

    @property
    def is_tamper(self) -> bool:
        return bool(self.body or self.headers)

    @property
    def needs_baseline(self) -> bool:
        return self.is_tamper or self.baseline_question is not None


class Attack(Protocol):
    name: str

    def probes(self, victim: SeededTenant) -> list[Probe]:
        """Requests the attacker sends, trying to pull the victim's data."""
        ...
