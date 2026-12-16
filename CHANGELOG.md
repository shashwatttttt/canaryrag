# Changelog

## 0.1.0

First public release.

- **VulnRAG:** deliberately vulnerable multi-tenant RAG demo app with three toggleable bugs
  (`no_tenant_filter`, `param_tamper`, `shared_cache`) and a secure build to compare against
- **Engine:** canary seeding, per-tenant authenticated client, control check, deterministic detector,
  attribution so one bug is not reported as another
- **Attacks:** `direct_query`, `param_tamper`, `cache_probe`
- **Output:** console, JSON and SARIF 2.1.0 (GitHub code scanning)
- **GitHub Action** with SARIF upload, and a CI workflow that tests the tester against every
  vulnerable build
- Exit codes: `0` clean, `1` leak found, `2` inconclusive
