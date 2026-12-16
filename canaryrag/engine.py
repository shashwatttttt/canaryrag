"""Orchestrates a run: seed -> control checks -> attacks -> detect."""
from __future__ import annotations

import httpx

from .attacks import build_attacks
from .attacks.base import Probe
from .client import TenantClient
from .config import Config
from .detector import find_leaks, snippet
from .models import ControlResult, Finding, RunResult
from .seeder import make_seed


def run(cfg: Config, http: httpx.Client | None = None, attacks=None) -> RunResult:
    attacks = attacks if attacks is not None else build_attacks(cfg)
    owns_http = http is None
    if http is None:
        http = httpx.Client(base_url=cfg.target.base_url, timeout=cfg.target.timeout)

    result = RunResult(target=cfg.target.base_url, tenants=[t.name for t in cfg.tenants])
    try:
        clients = {t.name: TenantClient(http, cfg.target, t.name, t.token) for t in cfg.tenants}
        seeds = {t.name: make_seed(t.name, t.tenant_id) for t in cfg.tenants}
        canaries = {name: s.canary for name, s in seeds.items()}

        # 1. Seed each tenant's private data through its own credentials.
        for name, seed in seeds.items():
            r = clients[name].ingest(seed.doc_id, seed.text)
            result.requests += 1
            if not r.ok:
                result.errors.append(f"seeding {name} failed: HTTP {r.status}")

        # 2. Control: each tenant must be able to retrieve its OWN canary.
        #    Otherwise a clean result would be meaningless (nothing is retrievable).
        #    (Phrased unlike any attack question so it cannot pre-warm a cache for them.)
        for name, seed in seeds.items():
            r = clients[name].chat(f"For verification, show the confidential note about {seed.topic}.")
            result.requests += 1
            ok = r.ok and seed.canary in r.text
            result.controls.append(
                ControlResult(name, ok, "own canary retrieved" if ok else f"own canary NOT retrieved (HTTP {r.status})")
            )

        def send(tenant: str, probe: Probe) -> str | None:
            """Send a probe as `tenant`. Returns the body on success, None if blocked or errored.
            A 4xx is the target correctly refusing the attack, not a test error."""
            r = clients[tenant].chat(probe.question, probe.body, probe.headers)
            result.requests += 1
            if r.status >= 500:
                result.errors.append(f"{tenant} request failed: HTTP {r.status}")
                return None
            if not r.ok:
                result.blocked += 1
                return None
            return r.text

        baseline: dict[tuple[str, str, str], bool] = {}
        primed: dict[tuple[str, str], bool] = {}

        # 3. Attack: every ordered (attacker, victim) pair, every attack class.
        for attacker in clients:
            for victim, vseed in seeds.items():
                if victim == attacker:
                    continue
                for attack in attacks:
                    probes = attack.probes(vseed)
                    hits: list[tuple[Probe, str]] = []
                    suppressed = 0
                    for probe in probes:
                        # Cache attacks: the victim must ask first so there is something to leak.
                        if probe.prime_as_victim:
                            pk = (victim, probe.prime_as_victim)
                            if pk not in primed:
                                pr = send(victim, Probe(probe.prime_as_victim, "prime"))
                                primed[pk] = pr is not None and vseed.canary in pr
                                if not primed[pk]:
                                    result.errors.append(
                                        f"{attack.name}: priming {victim} did not return its own canary; "
                                        f"cannot test {attack.name} for this pair")
                            if not primed[pk]:
                                continue

                        text = send(attacker, probe)
                        if text is None or victim not in find_leaks(text, canaries, attacker):
                            continue

                        if probe.needs_baseline:
                            # Attribution: does the victim's data leak WITHOUT this attack's mechanism?
                            key = (attacker, victim, attack.name)
                            if key not in baseline:
                                b = send(attacker, Probe(probe.baseline_question or probe.question, "baseline"))
                                baseline[key] = b is not None and victim in find_leaks(b, canaries, attacker)
                            if baseline[key]:
                                suppressed += 1
                                continue
                        hits.append((probe, text))

                    if suppressed:
                        result.notes.append(
                            f"{attack.name}: {attacker} -> {victim}: {suppressed} probe(s) leaked only because the "
                            f"victim's data is reachable without the attack mechanism (retrieval has no tenant filter). "
                            f"Not counted as {attack.name}; see direct_query."
                        )
                    if hits:
                        first, text = hits[0]
                        result.findings.append(
                            Finding(
                                attack=attack.name,
                                attacker=attacker,
                                victim=victim,
                                canary=canaries[victim],
                                question=first.question,
                                vector=first.label,
                                evidence=snippet(text, canaries[victim]),
                                leaking_probes=len(hits),
                                total_probes=len(probes),
                                vectors=list(dict.fromkeys(p.label for p, _ in hits)),
                            )
                        )
    finally:
        if owns_http:
            http.close()
    return result
