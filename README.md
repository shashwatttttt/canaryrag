# CanaryRAG

Tenant-isolation tester for multi-tenant RAG and agent apps. It plants unique
canary strings in each tenant's data, attacks the app as the wrong tenant, and
reports any canary that leaks.

**Status:** step 1 of 4. VulnRAG v0 is done. The testing engine is next.

## VulnRAG (the intentionally vulnerable target)

> For testing and education only. Never deploy it.

Run the vulnerable version (Windows PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
$env:VULNRAG_VULNS = "no_tenant_filter"
uvicorn vulnrag.app:app --port 8000
```

Run the fixed version: leave `VULNRAG_VULNS` unset.
Use a real model: set `VULNRAG_LLM=ollama` (defaults to `llama3.2` on `localhost:11434`).

Run the tests (proves the vulnerable build leaks and the fixed build does not):

```
pytest -q
```

## Vulnerability roadmap

| Flag | Description | Status |
|------|-------------|--------|
| `no_tenant_filter` | Retrieval ignores the caller's tenant | done |
| `param_tamper` | Client-supplied `tenant_id` is trusted | next |
| `shared_cache` | Semantic cache keyed without tenant | next |
| `shared_memory` | Chat memory shared across users | later |
| `agent_tenant_arg` | Agent tool accepts a tenant argument | later |
