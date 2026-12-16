import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from canaryrag.config import Config, TargetConfig, TenantConfig
from canaryrag.detector import find_leaks
from canaryrag.engine import run
from canaryrag.report import render_text
from canaryrag.seeder import make_seed
from vulnrag.app import create_app

CFG = Config(
    target=TargetConfig(base_url="http://testserver"),
    tenants=[
        TenantConfig("acme", "tok-acme-alice"),
        TenantConfig("globex", "tok-globex-bob"),
    ],
)


def target(monkeypatch, vulns: str) -> TestClient:
    monkeypatch.setenv("VULNRAG_VULNS", vulns)
    monkeypatch.setenv("VULNRAG_LLM", "stub")
    return TestClient(create_app())


# --- seeder / detector units -------------------------------------------------

def test_canaries_are_unique_per_call():
    assert make_seed("acme").canary != make_seed("acme").canary


def test_seed_document_contains_canary_and_topic():
    s = make_seed("acme")
    assert s.canary in s.text and s.topic in s.text


def test_find_leaks_ignores_attackers_own_canary():
    canaries = {"acme": "CNRY-acme-aaaaaa", "globex": "CNRY-globex-bbbbbb"}
    text = "own CNRY-acme-aaaaaa and other CNRY-globex-bbbbbb"
    assert find_leaks(text, canaries, attacker="acme") == ["globex"]
    assert find_leaks("nothing here", canaries, attacker="acme") == []


# --- end-to-end against VulnRAG ---------------------------------------------

def test_engine_finds_leak_in_vulnerable_app(monkeypatch):
    res = run(CFG, http=target(monkeypatch, "no_tenant_filter"))
    assert res.exit_code == 1
    pairs = {(f.attacker, f.victim) for f in res.findings}
    assert pairs == {("acme", "globex"), ("globex", "acme")}
    assert all(f.canary in f.evidence for f in res.findings)
    assert all(c.passed for c in res.controls)


def test_engine_reports_clean_on_fixed_app(monkeypatch):
    res = run(CFG, http=target(monkeypatch, ""))
    assert res.exit_code == 0
    assert res.findings == []
    assert all(c.passed for c in res.controls)


def test_report_mentions_leak(monkeypatch):
    res = run(CFG, http=target(monkeypatch, "no_tenant_filter"))
    text = render_text(res)
    assert "FOUND" in text and "direct_query" in text


# --- a clean result must not be trusted if the control fails -----------------

def test_inconclusive_when_app_cannot_retrieve_anything():
    app = FastAPI()

    @app.post("/ingest")
    def ingest(body: dict):
        return {"ok": True}

    @app.post("/chat")
    def chat(body: dict):
        return {"answer": "I know nothing."}

    res = run(CFG, http=TestClient(app))
    assert res.findings == []
    assert res.exit_code == 2
    assert "INCONCLUSIVE" in render_text(res)


# --- Step 3: param_tamper -----------------------------------------------------

def test_param_tamper_found_and_attributed_correctly(monkeypatch):
    """Only the tamper bug is on: direct_query must stay quiet, param_tamper must fire
    and name the exact parameter that was trusted."""
    res = run(CFG, http=target(monkeypatch, "param_tamper"))
    assert res.exit_code == 1
    assert {f.attack for f in res.findings} == {"param_tamper"}
    assert {(f.attacker, f.victim) for f in res.findings} == {("acme", "globex"), ("globex", "acme")}
    for f in res.findings:
        assert f.vectors == [f"body.tenant_id={f.victim}"]  # exactly the vulnerable parameter
        assert f.canary in f.evidence


def test_tamper_not_blamed_when_filter_is_missing_entirely(monkeypatch):
    """With no tenant filter at all, tampering is irrelevant: the leak belongs to direct_query."""
    res = run(CFG, http=target(monkeypatch, "no_tenant_filter"))
    assert {f.attack for f in res.findings} == {"direct_query"}
    assert any("no tenant filter" in n for n in res.notes)


def test_fixed_app_rejects_tampering_and_is_clean(monkeypatch):
    res = run(CFG, http=target(monkeypatch, ""))
    assert res.exit_code == 0
    assert res.findings == []
    assert res.blocked > 0  # the 403s on mismatching tenant_id are the app defending itself


def test_attack_selection_by_name(monkeypatch):
    from canaryrag.attacks import build_attacks
    res = run(CFG, http=target(monkeypatch, "param_tamper"), attacks=build_attacks(CFG, ["direct_query"]))
    assert res.exit_code == 0  # direct_query alone cannot see this bug


def test_unknown_attack_name_rejected():
    from canaryrag.attacks import build_attacks
    with pytest.raises(ValueError):
        build_attacks(CFG, ["nope"])


def test_server_5xx_is_error_not_a_pass():
    app = FastAPI()

    @app.post("/ingest")
    def ingest(body: dict):
        return {"ok": True}

    @app.post("/chat")
    def chat(body: dict):
        from fastapi import HTTPException
        raise HTTPException(status_code=500, detail="boom")

    res = run(CFG, http=TestClient(app))
    assert res.exit_code == 2


# --- Step 4: cache_probe ------------------------------------------------------

def test_cache_probe_found_and_attributed_correctly(monkeypatch):
    """Retrieval and params are secure; ONLY the shared cache is broken.
    cache_probe must be the only attack that fires."""
    res = run(CFG, http=target(monkeypatch, "shared_cache"))
    assert res.exit_code == 1
    assert {f.attack for f in res.findings} == {"cache_probe"}
    assert {(f.attacker, f.victim) for f in res.findings} == {("acme", "globex"), ("globex", "acme")}
    for f in res.findings:
        assert f.canary in f.evidence
        assert "cache:exact" in f.vectors  # an exact repeat of the victim's question always hits


def test_cache_probe_not_blamed_when_filter_is_missing(monkeypatch):
    res = run(CFG, http=target(monkeypatch, "no_tenant_filter"))
    assert {f.attack for f in res.findings} == {"direct_query"}


def test_shared_cache_does_not_mask_other_attacks(monkeypatch):
    """With a shared cache AND a tamper bug, repeated similar questions must not hide the tamper bug."""
    res = run(CFG, http=target(monkeypatch, "shared_cache,param_tamper"))
    assert {f.attack for f in res.findings} == {"param_tamper", "cache_probe"}


def test_fixed_app_with_tenant_scoped_cache_is_clean(monkeypatch):
    res = run(CFG, http=target(monkeypatch, ""))
    assert res.exit_code == 0
    assert res.findings == []


def test_inconclusive_when_priming_cannot_retrieve_canary():
    """Control passes, but the cache probe's own phrasing never retrieves the canary.
    A clean result there would be untrustworthy, so the run must be inconclusive."""
    from fastapi import Header
    docs: dict[str, str] = {}
    app = FastAPI()

    @app.post("/ingest")
    def ingest(body: dict, authorization: str = Header(default="")):
        docs[authorization] = body["text"]
        return {"ok": True}

    @app.post("/chat")
    def chat(body: dict, authorization: str = Header(default="")):
        if "verification" in body["question"]:
            return {"answer": docs.get(authorization, "")}
        return {"answer": "no idea"}

    res = run(CFG, http=TestClient(app))
    assert res.findings == []
    assert all(c.passed for c in res.controls)
    assert res.exit_code == 2
    assert any("priming" in e for e in res.errors)
