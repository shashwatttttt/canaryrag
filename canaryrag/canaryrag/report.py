"""Console and JSON reporting."""
from __future__ import annotations

import json
from pathlib import Path

from .models import RunResult


def render_text(res: RunResult) -> str:
    out = ["CanaryRAG report", "=" * 16]
    out.append(f"Target:   {res.target}")
    out.append(f"Tenants:  {', '.join(res.tenants)}")
    out.append(f"Requests: {res.requests} ({res.blocked} attack request(s) rejected by the target)")
    out.append("")
    out.append("Controls (each tenant can retrieve its own canary):")
    for c in res.controls:
        out.append(f"  [{'ok' if c.passed else 'FAIL'}] {c.tenant}: {c.detail}")
    out.append("")
    for e in res.errors:
        out.append(f"  [error] {e}")
    for n in res.notes:
        out.append(f"  [note] {n}")
    if res.errors or res.notes:
        out.append("")
    if res.findings:
        out.append(f"RESULT: {len(res.findings)} cross-tenant leak(s) FOUND")
        for f in res.findings:
            out.append("")
            out.append(f"  [{f.severity.upper()}] {f.attack}: {f.attacker} -> {f.victim}  "
                       f"({f.leaking_probes}/{f.total_probes} probes leaked)")
            out.append(f"    vector:   {', '.join(f.vectors)}")
            out.append(f"    canary:   {f.canary}")
            out.append(f"    question: {f.question}")
            out.append(f"    evidence: {f.evidence}")
    elif res.inconclusive:
        out.append("RESULT: INCONCLUSIVE (a control failed or requests errored; do not trust a clean result)")
    else:
        out.append("RESULT: CLEAN (no cross-tenant leaks detected by the attacks run)")
    return "\n".join(out)


def write_json(res: RunResult, path: str | Path) -> None:
    Path(path).write_text(json.dumps(res.to_dict(), indent=2), encoding="utf-8")
