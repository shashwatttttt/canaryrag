"""VulnRAG configuration.

VULNRAG_VULNS is a comma-separated list of enabled vulnerabilities.
Empty / unset = the fixed (secure) version of the app.

Planned flags (added in later steps):
  no_tenant_filter   retrieval ignores the caller's tenant        (v0)
  param_tamper       client-supplied tenant_id is trusted         (next)
  shared_cache       semantic cache keyed without tenant          (next)
  shared_memory      chat memory shared across users/tenants      (later)
  agent_tenant_arg   agent tool accepts a tenant argument         (later)
"""
import os


def enabled_vulns() -> set[str]:
    raw = os.environ.get("VULNRAG_VULNS", "")
    return {v.strip() for v in raw.split(",") if v.strip()}


def llm_backend() -> str:
    # "stub" (deterministic, no GPU needed) or "ollama"
    return os.environ.get("VULNRAG_LLM", "stub")


def ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://localhost:11434")


def ollama_model() -> str:
    return os.environ.get("OLLAMA_MODEL", "llama3.2")
