import json

import pytest
from fastapi.testclient import TestClient

import canaryrag.cli as cli
from canaryrag.config import load_config
from canaryrag.engine import run
from canaryrag.sarif import build_sarif, fingerprint
from vulnrag.app import create_app

from .test_engine import CFG, target  # reuse fixtures/config


def sarif_for(monkeypatch, vulns, location="canaryrag.toml"):
    res = run(CFG, http=target(monkeypatch, vulns))
    return res, build_sarif(res, location)


def test_sarif_structure_and_location(monkeypatch):
    res, s = sarif_for(monkeypatch, "shared_cache", "infra/canaryrag.toml")
    assert s["version"] == "2.1.0"
    run0 = s["runs"][0]
    assert run0["tool"]["driver"]["name"] == "CanaryRAG"
    assert len(run0["results"]) == len(res.findings) == 2
    rule_ids = [r["id"] for r in run0["tool"]["driver"]["rules"]]
    for r in run0["results"]:
        assert rule_ids[r["ruleIndex"]] == r["ruleId"] == "cache_probe"
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "infra/canaryrag.toml"
        assert r["level"] == "error"
    assert run0["invocations"][0]["exitCode"] == 1


def test_every_rule_has_security_severity_and_fix(monkeypatch):
    _, s = sarif_for(monkeypatch, "")
    for rule in s["runs"][0]["tool"]["driver"]["rules"]:
        assert float(rule["properties"]["security-severity"]) >= 7.0  # GitHub shows it as High
        assert rule["help"]["text"]
        assert any(t.startswith("external/cwe/") for t in rule["properties"]["tags"])


def test_clean_run_has_no_results(monkeypatch):
    res, s = sarif_for(monkeypatch, "")
    assert s["runs"][0]["results"] == []
    assert s["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_fingerprints_are_stable_across_runs(monkeypatch):
    """Canaries are random per run; alert identity must not be, or GitHub would
    open a brand-new alert on every CI run."""
    fp = lambda s: {r["partialFingerprints"]["canaryrag/v1"] for r in s["runs"][0]["results"]}
    _, a = sarif_for(monkeypatch, "param_tamper")
    _, b = sarif_for(monkeypatch, "param_tamper")
    assert fp(a) == fp(b) and len(fp(a)) == 2
    assert fingerprint("x", "a", "b") != fingerprint("y", "a", "b")


def test_inconclusive_run_is_reported_in_invocation():
    from fastapi import FastAPI
    app = FastAPI()
    app.post("/ingest")(lambda body: {"ok": True})
    app.post("/chat")(lambda body: {"answer": "nope"})
    res = run(CFG, http=TestClient(app))
    inv = build_sarif(res, "canaryrag.toml")["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False and inv["exitCode"] == 2
    assert inv["toolExecutionNotifications"]


def test_cli_writes_sarif_and_json_and_exit_code(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNRAG_VULNS", "no_tenant_filter")
    monkeypatch.setenv("VULNRAG_LLM", "stub")
    http = TestClient(create_app())
    monkeypatch.setattr(cli, "run", lambda cfg, attacks=None: run(cfg, http=http, attacks=attacks))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "canaryrag.toml").write_text(
        '[target]\nbase_url = "http://testserver"\n'
        '[[tenants]]\nname = "acme"\ntoken = "tok-acme-alice"\n'
        '[[tenants]]\nname = "globex"\ntoken = "tok-globex-bob"\n')
    code = cli.main(["run", "-c", "canaryrag.toml", "--sarif", "out.sarif", "--json", "out.json"])
    assert code == 1
    s = json.loads((tmp_path / "out.sarif").read_text())
    assert s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "canaryrag.toml"
    assert json.loads((tmp_path / "out.json").read_text())["exit_code"] == 1


def test_token_env_expansion(monkeypatch, tmp_path):
    monkeypatch.setenv("ACME_TOKEN", "s3cret-a")
    monkeypatch.setenv("GLOBEX_TOKEN", "s3cret-b")
    f = tmp_path / "c.toml"
    f.write_text('[[tenants]]\nname = "acme"\ntoken = "${ACME_TOKEN}"\n'
                 '[[tenants]]\nname = "globex"\ntoken = "$GLOBEX_TOKEN"\n')
    cfg = load_config(f)
    assert [t.token for t in cfg.tenants] == ["s3cret-a", "s3cret-b"]
