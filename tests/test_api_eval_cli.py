from __future__ import annotations

import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from conftest import ROOT
from socrates.api import create_app
from socrates.cli import main
from socrates.evaluation.dataset import TEST_TEMPLATES, generate
from socrates.evaluation.harness import run_eval
from socrates.evaluation.metrics import ece
from socrates.finetune.dataset import build_sft_dataset
from socrates.models import LLMTriage
from socrates.tenancy import TenantConfig, TenantRegistry

KEY_A, KEY_B = "key-alpha-123", "key-bravo-456"


@pytest.fixture
def client(tmp_path):
    sha = lambda k: hashlib.sha256(k.encode()).hexdigest()  # noqa: E731
    reg = TenantRegistry({
        "alpha": TenantConfig(id="alpha", name="Alpha", api_key_sha256=sha(KEY_A),
                              allowed_actions=["open_ticket", "notify_soc", "isolate_host"]),
        "bravo": TenantConfig(id="bravo", name="Bravo", api_key_sha256=sha(KEY_B)),
    }, tmp_path / "state")
    return TestClient(create_app(reg, engine="heuristic"))


def _records():
    return [json.loads(x) for x in (ROOT / "data/sample_eve.json").read_text().splitlines() if x.strip()]


def test_auth_is_required_and_tenants_are_isolated(client):
    assert client.get("/v1/verdicts").status_code == 401
    assert client.get("/v1/verdicts", headers={"X-API-Key": "nope"}).status_code == 401
    r = client.post("/v1/alerts", json={"records": _records()}, headers={"X-API-Key": KEY_A})
    assert r.status_code == 200 and r.json()["tenant"] == "alpha"
    assert len(client.get("/v1/verdicts", headers={"X-API-Key": KEY_A}).json()) == 7
    assert client.get("/v1/verdicts", headers={"X-API-Key": KEY_B}).json() == []


def test_approvals_need_a_named_human(client):
    rec = json.loads((ROOT / "data/sample_defender.json").read_text())[1]
    client.post("/v1/alerts", json={"format": "defender", "records": [rec]}, headers={"X-API-Key": KEY_A})
    pending = client.get("/v1/approvals", headers={"X-API-Key": KEY_A}).json()
    assert pending, "heuristic containment must queue for approval"
    aid = pending[0]["id"]
    assert client.post(f"/v1/approvals/{aid}", json={"approve": True},
                       headers={"X-API-Key": KEY_A}).status_code == 400
    assert client.post(f"/v1/approvals/{aid}", json={"approve": True},
                       headers={"X-API-Key": KEY_B, "X-Analyst": "eve"}).status_code == 404
    ok = client.post(f"/v1/approvals/{aid}", json={"approve": True},
                     headers={"X-API-Key": KEY_A, "X-Analyst": "alice"})
    assert ok.status_code == 200 and ok.json()["status"] == "simulated"
    assert client.get("/v1/audit/verify", headers={"X-API-Key": KEY_A}).json()["valid"]


def test_metrics_never_contain_entity_values(client):
    client.post("/v1/alerts", json={"records": _records()}, headers={"X-API-Key": KEY_A})
    text = client.get("/metrics").text
    assert "socrates_verdicts_total" in text
    assert "203.0.113" not in text and "10.0.0" not in text


def test_console_is_served_and_escapes_untrusted_text(client):
    html = client.get("/").text
    code = "\n".join(x for x in html.split("<script>")[1].splitlines() if not x.strip().startswith("//"))
    assert "textContent" in code and "innerHTML" not in code


def test_eval_harness_baseline(tmp_path):
    rep = run_eval("heuristic", out_dir=tmp_path, split="test")
    m = rep["metrics"]
    assert m["n"] == len([x for x in generate() if x.split == "test"])
    assert m["unsafe_auto_containment"] == 0 and m["fallback_rate"] == 0
    assert (tmp_path / "heuristic_test.json").exists()


def test_ece():
    assert ece([0.9, 0.9], [True, True]) == pytest.approx(0.1)
    assert ece([], []) == 0.0


def test_split_is_by_template():
    items = generate()
    assert {x.template for x in items if x.split == "test"} == set(TEST_TEMPLATES)


def test_sft_dataset_excludes_test_templates_and_is_valid(tmp_path):
    stats = build_sft_dataset(tmp_path, per_template=2)
    assert not set(stats["templates"]) & TEST_TEMPLATES
    for line in (tmp_path / "train.jsonl").read_text().splitlines():
        ex = json.loads(line)
        roles = [m["role"] for m in ex["messages"]]
        assert roles == ["system", "user", "assistant"]
        LLMTriage.model_validate_json(ex["messages"][2]["content"])


def test_cli_v1_compatible_triage(tmp_path, capsys):
    rc = main(["triage", str(ROOT / "data/sample_eve.json"), "--engine", "heuristic",
               "--state", str(tmp_path), "--report", str(tmp_path / "r.md"), "--json", str(tmp_path / "v.json")])
    assert rc == 0
    assert "Audit chain: VALID" in capsys.readouterr().out
    assert main(["verify-audit", "--state", str(tmp_path)]) == 0
    assert len(json.loads((tmp_path / "v.json").read_text())) == 7


def test_workbench_scenarios_and_analyst_products(client):
    page = client.get("/")
    assert "default-src 'self'" in page.headers["content-security-policy"]
    scen = client.get("/v1/scenarios").json()["scenarios"]
    assert {s["id"] for s in scen} == {"identity", "endpoint", "injection", "noise"}
    by_id = {s["id"]: s for s in scen}

    inj = client.post("/v1/alerts", json={"records": by_id["injection"]["records"]},
                      headers={"X-API-Key": KEY_A}).json()["results"][0]
    assert any("addressed to an AI" in w for w in inj["products"]["warnings"])
    assert all(a["status"] != "simulated" or a["action"] != "isolate_host" for a in inj["actions"])

    ep = client.post("/v1/alerts", json={"records": by_id["endpoint"]["records"]},
                     headers={"X-API-Key": KEY_A}).json()["results"]
    first = ep[0]
    seen = " ".join(first["verdict"]["model_facts"].values())
    assert "WS-JDOE-01" not in seen.upper() and "jdoe@contoso.com" not in seen
    prod = first["products"]
    assert prod["client_brief"].startswith("Subject: [")
    assert prod["hunt"]["hunts"][0]["technique"] == "T1059.001"
    assert "DeviceProcessEvents" in prod["hunt"]["hunts"][0]["kql"]
    lsass = ep[1]["products"]["iocs"]
    assert any(i["type"] == "sha256" for i in lsass["indicators"])


def test_ioc_package_withholds_internal_addresses():
    from socrates.products import ioc_package
    res = {"alert": {"title": "t", "entities": [{"kind": "ip", "value": "10.0.0.5"},
                                                {"kind": "ip", "value": "198.51.100.7"}]},
           "verdict": {"disposition": "true_positive", "severity": "high", "confidence": 0.9,
                       "mitre_techniques": []}}
    pkg = ioc_package(res, "Client")
    assert [i["value"] for i in pkg["indicators"]] == ["198.51.100.7"]
    assert pkg["withheld_internal"] == ["10.0.0.5"]
