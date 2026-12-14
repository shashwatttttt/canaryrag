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
