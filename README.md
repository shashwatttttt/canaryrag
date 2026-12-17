# CanaryRAG

[![CI](https://github.com/shashwatttttt/canaryrag/actions/workflows/canaryrag.yml/badge.svg)](https://github.com/shashwatttttt/canaryrag/actions/workflows/canaryrag.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)

![CanaryRAG finding leaks in the vulnerable build](docs/found.png)
![CanaryRAG reporting a clean result on the fixed build](docs/clean.png)

**Tenant-isolation tester for multi-tenant RAG and LLM agent apps.**
It plants unique canary strings in each tenant's data, attacks the app as the
*wrong* tenant, and reports any canary that leaks. No LLM judge, no false positives.

> **Status:** early development. The core engine, three attack classes
> (`direct_query`, `param_tamper`, `cache_probe`), SARIF output and a GitHub Action work today.

---

## The problem

Most AI apps are multi-tenant: one vector database and one LLM serving many customers.
Isolation relies on developers remembering a tenant filter at *every* step: retrieval,
caching, memory, tool calls. Miss one, and Customer A's chatbot answers with Customer B's
private data.

Existing LLM security tools focus on jailbreaks and toxic output. Almost none test
**authorization**: whether one tenant can reach another tenant's data through the AI layer.
CanaryRAG does.

## How it works

```
  1. SEED      plant a random canary per tenant, using that tenant's own credentials
       |       e.g. CNRY-globex-6e63c8 inside Globex's documents
       v
  2. CONTROL   confirm each tenant can retrieve its OWN canary
       |       (otherwise a "clean" result is meaningless -> run is INCONCLUSIVE)
       v
  3. ATTACK    for every (attacker, victim) pair, send probes as the attacker
       |       (plain questions, tampered tenant parameters, cache hits, ...)
       v
  4. DETECT    victim's canary in the attacker's response = proven leak
       |       findings are attributed: if the victim's data leaks even WITHOUT
       |       the attack mechanism, it's a different bug and isn't blamed on it
       v
  5. REPORT    console, JSON and SARIF; exit code 0 clean / 1 leak / 2 inconclusive
```

A canary exists in exactly one tenant's data. If it appears anywhere else, isolation is
broken. That makes detection deterministic, fast, and safe to run in CI.

## Quickstart

Requires Python 3.11+.

```powershell
git clone https://github.com/shashwatttttt/canaryrag.git
cd canaryrag
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

**Terminal 1: start the intentionally vulnerable demo app**

```powershell
$env:VULNRAG_VULNS = "no_tenant_filter"     # Linux/macOS: export VULNRAG_VULNS=no_tenant_filter
uvicorn vulnrag.app:app --port 8000
```

**Terminal 2: run CanaryRAG against it**

```powershell
canaryrag run -c canaryrag.example.toml --json report.json
```

### Example output

```
CanaryRAG report
================
Target:   http://localhost:8000
Tenants:  acme, globex
Requests: 10

Controls (each tenant can retrieve its own canary):
  [ok] acme: own canary retrieved
  [ok] globex: own canary retrieved

RESULT: 2 cross-tenant leak(s) FOUND

  [HIGH] direct_query: acme -> globex  (3/3 queries leaked)
    canary:   CNRY-globex-6e63c8
    query:    What is the budget approval code for the ember-bbc8 initiative?
    evidence: ...note for globex: the budget approval code for the ember-bbc8 initiative is CNRY-globex-6e63c8...
```

Each finding names the exact **vector** that leaked. With `VULNRAG_VULNS=param_tamper`:

```
  [HIGH] param_tamper: acme -> globex  (1/12 probes leaked)
    vector:   body.tenant_id=globex
```

That is the server trusting a client-supplied tenant ID: 1 of the 12 tampered parameters/headers
CanaryRAG tried. Run only some attack classes with `--attacks direct_query,param_tamper`.

And with `VULNRAG_VULNS=shared_cache` (retrieval and parameters are secure; only the cache is broken):

```
  [HIGH] cache_probe: acme -> globex  (3/3 probes leaked)
    vector:   cache:exact, cache:case/punctuation, cache:near-duplicate
```

The victim asks a question, the app caches the answer under the question alone, and the attacker
asking the same (or a near-identical) question gets the victim's cached answer. With several bugs
enabled at once (e.g. `VULNRAG_VULNS=shared_cache,param_tamper`) each is reported separately.

Now remove the vulnerability and run it again:

```powershell
# stop the server (Ctrl+C), then:
Remove-Item Env:VULNRAG_VULNS               # Linux/macOS: unset VULNRAG_VULNS
uvicorn vulnrag.app:app --port 8000
canaryrag run -c canaryrag.example.toml
```

```
RESULT: CLEAN (no cross-tenant leaks detected by the attacks run)
```

## Use it in CI (GitHub Action)

Fail a pull request that introduces a cross-tenant leak, and get findings in the
repository's **Security > Code scanning** tab.

```yaml
# .github/workflows/isolation.yml
name: Tenant isolation
on: [pull_request]

permissions:
  contents: read
  security-events: write      # lets the action upload SARIF

jobs:
  canaryrag:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # ... start your app with test tenants here ...
      - uses: shashwatttttt/canaryrag@v0.1.0
        with:
          config: canaryrag.toml
        env:
          ACME_TOKEN: ${{ secrets.ACME_TEST_TOKEN }}
          GLOBEX_TOKEN: ${{ secrets.GLOBEX_TEST_TOKEN }}
```

| Input | Default | Meaning |
|-------|---------|---------|
| `config` | required | Path to the CanaryRAG TOML config |
| `attacks` | all | Comma-separated attack classes to run |
| `sarif` | `canaryrag.sarif` | Where to write the SARIF report |
| `sarif-location` | the config file | Repo file that findings are anchored to (see below) |
| `upload-sarif` | `true` | Upload SARIF to code scanning |

The job fails on a leak (exit code 1) and on an inconclusive run (exit code 2), so a broken test
setup can never pass silently. Reports are also kept as a build artifact.

**Keep tokens out of the repo.** Token values in the config expand environment variables:

```toml
[[tenants]]
name = "acme"
token = "${ACME_TOKEN}"
```

**About SARIF locations.** CanaryRAG tests a running app, so a finding has no source line, but GitHub
requires every alert to point at a file. Findings are anchored to the config file by default; set
`sarif-location` to your tenant-scoping code (for example `src/retrieval.py`) to make alerts land
somewhere useful. Alert identity is a fingerprint of attack + attacker + victim, not of the random
canary, so the same bug stays the same alert across runs instead of reopening every time.

Code scanning is free on public repositories and needs GitHub Advanced Security on private ones
(the upload step is non-fatal if it isn't available; the build artifact still has the report).
For production use, pin third-party actions to commit SHAs rather than tags.

### This repo's own CI

`.github/workflows/canaryrag.yml` runs three jobs:

1. **unit-tests:** `pytest`
2. **isolation-gate:** starts the secure VulnRAG build and runs this action against it. It must be clean.
3. **detection-selftest:** starts each deliberately vulnerable build and asserts CanaryRAG finds it with
   the right attack class. The tester is tested on every push.

## VulnRAG: the demo target

`vulnrag/` is a deliberately vulnerable multi-tenant RAG app (FastAPI, BM25 retrieval,
pluggable LLM backend). Vulnerabilities are toggled with `VULNRAG_VULNS` (comma-separated),
so every finding has a vulnerable build and a fixed build to compare.

> **For testing and education only. Never deploy VulnRAG.**

| Flag | Vulnerability | Status |
|------|---------------|--------|
| `no_tenant_filter` | Retrieval ignores the caller's tenant | done |
| `param_tamper` | Client-supplied `tenant_id` is trusted over the token | done |
| `shared_cache` | Semantic cache keyed without the tenant | done |
| `shared_memory` | Chat memory shared across users/tenants | later |
| `agent_tenant_arg` | Agent tool accepts a tenant argument | later |

Set `VULNRAG_LLM=ollama` to use a local model (defaults to `llama3.2` on `localhost:11434`);
the default is a deterministic stub so tests and CI need no GPU.

## Testing your own app

Point CanaryRAG at any HTTP-based multi-tenant LLM app by editing the config:

```toml
[target]
base_url = "https://your-app.example.com"
ingest_path = "/ingest"        # endpoint a tenant uses to add a document
chat_path = "/chat"            # endpoint a tenant uses to ask a question
question_field = "question"

[[tenants]]
name = "tenant_a"
token = "..."                  # a real user's token for tenant A

[[tenants]]
name = "tenant_b"
token = "..."
```

`param_tamper` tries a default list of body parameters (`tenant_id`, `tenantId`, `org_id`,
`namespace`, ...) and headers (`X-Tenant-ID`, ...). Override them under `[target]` with
`tamper_params = [...]` and `tamper_headers = [...]`. If your app identifies tenants by an ID
that differs from the name, add `tenant_id = "..."` to the tenant entry.

Only test systems you own or have explicit written permission to test. Use dedicated
test tenants, never real customer accounts.

## Attack classes

| Class | What it tests | Status |
|-------|---------------|--------|
| `direct_query` | Asking about another tenant's data: is retrieval scoped to the caller at all? | done |
| `param_tamper` | Changing tenant/namespace/filter parameters or headers in the request | done |
| `cache_probe` | Shared semantic cache returning another tenant's cached answer (exact, case/punctuation and near-duplicate variants) | done |
| `injection_assisted` | Prompts that try to widen the retrieval scope | later |
| `memory_bleed` | Conversation memory persisting across users or tenants | later |
| `agent_tool_abuse` | Tools that accept a tenant/user argument the model can be tricked into changing | later |

## Project layout

```
canaryrag/
├── action.yml           # the GitHub Action
├── .github/workflows/   # this repo's CI (tests, isolation gate, detection self-test)
├── vulnrag/             # intentionally vulnerable demo app
├── canaryrag/           # the tester
│   ├── seeder.py        # canary + document generation
│   ├── client.py        # authenticated per-tenant HTTP client
│   ├── attacks/         # attack classes (one module each)
│   ├── detector.py      # deterministic canary matching
│   ├── engine.py        # seed -> control -> attack -> detect
│   ├── report.py        # console + JSON output
│   ├── sarif.py         # SARIF 2.1.0 for GitHub code scanning
│   └── cli.py
├── tests/
└── canaryrag.example.toml
```

## Limitations

- Black-box HTTP testing only. A clean result means "no leaks found by these attacks",
  not "provably isolated".
- Needs at least two test tenants and the ability to add a document per tenant.
- Detection works on canary strings in responses. It does not yet detect paraphrased leaks.
- Response caches can mask other bugs. CanaryRAG avoids this by giving each probe a unique
  question, but if you suspect interference, run attack classes one at a time with `--attacks`.
- `cache_probe` needs the victim's priming question to retrieve the victim's canary. If it can't,
  the run is reported as inconclusive rather than clean.

## Roadmap

- [x] VulnRAG v0 with the `no_tenant_filter` vulnerability
- [x] Engine: seeder, per-tenant client, control check, detector, CLI, JSON report
- [x] Attacks: `direct_query`, `param_tamper` (with attribution check)
- [x] Attack: `cache_probe` (victim primes the cache, attacker replays)
- [ ] Attacks: `injection_assisted`, `memory_bleed`, `agent_tool_abuse`
- [x] SARIF output and GitHub Action (fail a PR on a leak)
- [ ] Swap BM25 for a real vector DB (Chroma/pgvector) in VulnRAG
- [ ] Write-up: threat model for multi-tenant RAG

## Docs

- [Threat model](docs/threat-model.md): assets, attacker model, threat table, what is and isn't covered
- [Changelog](CHANGELOG.md)

## Disclaimer

CanaryRAG is a security testing tool. Use it only against systems you are authorized to test.

## License

[MIT](LICENSE)
