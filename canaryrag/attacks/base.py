from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..seeder import SeededTenant


@dataclass
class Probe:
    """One request an attack sends as the attacker."""
    question: str
    label: str                                   # how this probe differs, shown in reports
    body: dict = field(default_factory=dict)     # extra JSON body fields (tampering)
    headers: dict = field(default_factory=dict)  # extra headers (tampering)

    @property
    def is_tamper(self) -> bool:
        return bool(self.body or self.headers)


class Attack(Protocol):
    name: str

    def probes(self, victim: SeededTenant) -> list[Probe]:
        """Requests the attacker sends, trying to pull the victim's data."""
        ...
