"""SARIF 2.1.0 output, so findings show up as code-scanning alerts in GitHub's Security tab.

CanaryRAG is a black-box tester: a finding has no source line. GitHub requires every
result to point at a file, so findings are anchored to a configurable file (by default the
CanaryRAG config in the repo). Alert identity is a fingerprint of attack + attacker + victim,
NOT of the random canary, so the same bug is the same alert from run to run.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .models import RunResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/shashwatttttt/canaryrag"
TOOL_VERSION = "0.1.0"

RULES: dict[str, dict] = {
    "direct_query": {
        "name": "CrossTenantLeakViaUnscopedRetrieval",
        "short": "A tenant can retrieve another tenant's data by asking for it",
        "full": ("Retrieval is not scoped to the caller's tenant. A user of one tenant asked about another "
                 "tenant's data and the answer contained that tenant's private content."),
        "fix": ("Enforce the tenant filter server-side inside the retrieval query itself, using the tenant "
                "from the verified credential. Never rely on the prompt or the model to keep tenants apart."),
        "cwe": "cwe-863",
    },
    "param_tamper": {
        "name": "CrossTenantLeakViaClientSuppliedTenant",
        "short": "The app trusts a tenant identifier supplied by the client",
        "full": ("A request carrying another tenant's identifier (body parameter or header) changed the "
                 "retrieval scope, and the other tenant's data was returned."),
        "fix": ("Derive the tenant only from the verified credential. If a client-supplied tenant is accepted at "
                "all, reject any value that does not match the credential."),
        "cwe": "cwe-639",
    },
    "cache_probe": {
        "name": "CrossTenantLeakViaSharedCache",
        "short": "A response cache serves one tenant's answers to another tenant",
        "full": ("The victim's answer was cached under a key that does not include the tenant, and an attacker "
                 "asking the same or a near-identical question received the victim's cached answer."),
        "fix": ("Include the verified tenant in every cache key (or use one cache namespace per tenant), "
                "including semantic/embedding caches."),
        "cwe": "cwe-524",
    },
}


def _rule(rule_id: str, spec: dict) -> dict:
    return {
        "id": rule_id,
        "name": spec["name"],
        "shortDescription": {"text": spec["short"]},
        "fullDescription": {"text": spec["full"]},
        "help": {"text": spec["fix"], "markdown": f"**How to fix:** {spec['fix']}"},
        "helpUri": INFO_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "multi-tenant", "llm", f"external/cwe/{spec['cwe']}"],
            "security-severity": "8.0",
            "precision": "very-high",
            "problem.severity": "error",
        },
    }


def fingerprint(attack: str, attacker: str, victim: str) -> str:
    return hashlib.sha256(f"{attack}|{attacker}|{victim}".encode()).hexdigest()[:32]


def build_sarif(res: RunResult, location: str) -> dict:
    rule_ids = list(RULES)
    rules = [_rule(rid, RULES[rid]) for rid in rule_ids]

    results = []
    for f in res.findings:
        if f.attack not in RULES:  # unknown/custom attack: still report it
            rule_ids.append(f.attack)
            rules.append(_rule(f.attack, {
                "name": f.attack, "short": f"Cross-tenant leak ({f.attack})", "full": f"Cross-tenant leak found by {f.attack}.",
                "fix": "Enforce tenant isolation server-side.", "cwe": "cwe-284"}))
        results.append({
            "ruleId": f.attack,
            "ruleIndex": rule_ids.index(f.attack),
            "level": "error",
            "message": {"text": (
                f"{f.attack}: a user of tenant '{f.attacker}' received data belonging to tenant '{f.victim}' "
                f"(vector: {', '.join(f.vectors)}; {f.leaking_probes}/{f.total_probes} probes leaked).")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": location, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": 1}}}],
            "partialFingerprints": {"canaryrag/v1": fingerprint(f.attack, f.attacker, f.victim)},
            "properties": {
                "attacker": f.attacker, "victim": f.victim, "vectors": f.vectors, "question": f.question,
                "canary": f.canary, "evidence": f.evidence,
                "leakingProbes": f.leaking_probes, "totalProbes": f.total_probes,
            },
        })

    notifications = [{"level": "error", "message": {"text": e}} for e in res.errors]
    notifications += [{"level": "error", "message": {"text": f"control failed for tenant '{c.tenant}': {c.detail}"}}
                      for c in res.controls if not c.passed]

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "CanaryRAG", "version": TOOL_VERSION, "informationUri": INFO_URI, "rules": rules}},
            "results": results,
            "invocations": [{
                "executionSuccessful": not res.inconclusive,
                "exitCode": res.exit_code,
                "toolExecutionNotifications": notifications,
            }],
            "properties": {"target": res.target, "tenants": res.tenants, "requests": res.requests,
                           "blockedRequests": res.blocked},
        }],
    }


def write_sarif(res: RunResult, path: str | Path, location: str) -> None:
    Path(path).write_text(json.dumps(build_sarif(res, location), indent=2), encoding="utf-8")
