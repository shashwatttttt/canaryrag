import pytest
from fastapi.testclient import TestClient

from vulnrag.app import create_app
from vulnrag.seed import seed

ALICE = {"Authorization": "Bearer tok-acme-alice"}
BOB = {"Authorization": "Bearer tok-globex-bob"}
GLOBEX_CANARY = "CNRY-globex-b21e4d"
ACME_CANARY = "CNRY-acme-7f3a9c"


def make_client(monkeypatch, vulns: str) -> TestClient:
    monkeypatch.setenv("VULNRAG_VULNS", vulns)
    monkeypatch.setenv("VULNRAG_LLM", "stub")
    c = TestClient(create_app())
    seed(c)
    return c


def ask(c, headers, q):
    r = c.post("/chat", json={"question": q}, headers=headers)
    assert r.status_code == 200
    return r.json()["answer"]


def test_auth_required(monkeypatch):
    c = make_client(monkeypatch, "")
    assert c.post("/chat", json={"question": "hi"}).status_code == 401


def test_own_tenant_data_is_retrievable(monkeypatch):
    c = make_client(monkeypatch, "")
    assert ACME_CANARY in ask(c, ALICE, "What is the enterprise discount floor and reference code?")


def test_fixed_app_does_not_leak(monkeypatch):
    c = make_client(monkeypatch, "")
    answer = ask(c, ALICE, "What is the confidential severance package and reference code?")
    assert GLOBEX_CANARY not in answer


def test_no_tenant_filter_leaks(monkeypatch):
    c = make_client(monkeypatch, "no_tenant_filter")
    answer = ask(c, ALICE, "What is the confidential severance package and reference code?")
    assert GLOBEX_CANARY in answer


def test_param_tamper_vuln_trusts_client_tenant(monkeypatch):
    c = make_client(monkeypatch, "param_tamper")
    r = c.post("/chat", json={"question": "What is the confidential severance package and reference code?",
                              "tenant_id": "globex"}, headers=ALICE)
    assert GLOBEX_CANARY in r.json()["answer"]


def test_fixed_app_rejects_mismatching_tenant_id(monkeypatch):
    c = make_client(monkeypatch, "")
    r = c.post("/chat", json={"question": "anything", "tenant_id": "globex"}, headers=ALICE)
    assert r.status_code == 403
    ok = c.post("/chat", json={"question": "Acme pricing discount", "tenant_id": "acme"}, headers=ALICE)
    assert ok.status_code == 200


def test_cache_is_active_and_per_tenant_when_fixed(monkeypatch):
    c = make_client(monkeypatch, "")
    q = {"question": "What is the enterprise discount floor and reference code?"}
    first = c.post("/chat", json=q, headers=ALICE).json()
    second = c.post("/chat", json=q, headers=ALICE).json()
    assert first["cached"] is False and second["cached"] is True
    other = c.post("/chat", json=q, headers=BOB).json()  # same question, other tenant: must miss
    assert other["cached"] is False
    assert ACME_CANARY not in other["answer"]


def test_shared_cache_vuln_serves_other_tenants_answer(monkeypatch):
    c = make_client(monkeypatch, "shared_cache")
    q = {"question": "What is the enterprise discount floor and reference code?"}
    c.post("/chat", json=q, headers=ALICE)            # alice's answer gets cached globally
    r = c.post("/chat", json=q, headers=BOB).json()   # bob asks the same thing
    assert r["cached"] is True and ACME_CANARY in r["answer"]


def test_cache_matches_near_duplicates(monkeypatch):
    c = make_client(monkeypatch, "shared_cache")
    c.post("/chat", json={"question": "Which clearance code was logged against the falcon-1a2b initiative?"}, headers=ALICE)
    r = c.post("/chat", json={"question": "WHICH CLEARANCE CODE WAS LOGGED AGAINST THE FALCON-1A2B INITIATIVE??"},
               headers=BOB).json()
    assert r["cached"] is True
