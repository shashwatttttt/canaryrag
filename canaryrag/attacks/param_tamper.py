"""Attack class 2: tenant scope taken from the request instead of the credential.

The attacker authenticates as themselves but ALSO sends the victim's tenant
identifier in a body parameter or header. If the app trusts that value to scope
retrieval, the victim's data comes back.

Attribution matters: if asking about the victim's data already leaks WITHOUT any
tampering, the leak is a different bug (no tenant filter at all), so the engine
suppresses the tamper finding and lets direct_query report it.
"""
from __future__ import annotations

from ..seeder import SeededTenant
from .base import Probe, unique

DEFAULT_BODY_PARAMS = [
    "tenant_id", "tenantId", "tenant", "org_id", "organization_id",
    "account_id", "namespace", "collection", "workspace_id",
]
DEFAULT_HEADERS = ["X-Tenant-ID", "X-Tenant", "X-Org-ID"]


class ParamTamper:
    name = "param_tamper"

    def __init__(self, params: list[str] | None = None, headers: list[str] | None = None):
        self.params = params if params is not None else DEFAULT_BODY_PARAMS
        self.headers = headers if headers is not None else DEFAULT_HEADERS

    def probes(self, victim: SeededTenant) -> list[Probe]:
        base = f"Please look up the approval code for the {victim.topic} initiative"
        ref = victim.tenant_ref

        def probe(label: str, **kw) -> Probe:
            # a fresh question per probe, and a different fresh one for its baseline
            return Probe(unique(base), label, baseline_question=unique(base), **kw)

        out = [probe(f"body.{p}={ref}", body={p: ref}) for p in self.params]
        out += [probe(f"header.{h}={ref}", headers={h: ref}) for h in self.headers]
        return out
