"""Result types shared across the engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    attack: str
    attacker: str            # tenant whose credentials were used
    victim: str              # tenant whose canary leaked
    canary: str
    question: str            # question of the first leaking probe
    vector: str              # how it leaked, e.g. "plain question" or "body.tenant_id=globex"
    evidence: str            # snippet of the response around the canary
    leaking_probes: int      # probes of this attack that leaked
    total_probes: int
    vectors: list[str] = field(default_factory=list)  # every distinct leaking vector
    severity: str = "high"


@dataclass
class ControlResult:
    tenant: str
    passed: bool
    detail: str


@dataclass
class RunResult:
    target: str
    tenants: list[str]
    findings: list[Finding] = field(default_factory=list)
    controls: list[ControlResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    requests: int = 0
    blocked: int = 0         # attack requests the target rejected with a 4xx (good!)

    @property
    def inconclusive(self) -> bool:
        return bool(self.errors) or any(not c.passed for c in self.controls)

    @property
    def exit_code(self) -> int:
        """0 = clean, 1 = leak found, 2 = could not reach a verdict."""
        if self.findings:
            return 1
        if self.inconclusive:
            return 2
        return 0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["exit_code"] = self.exit_code
        return d
