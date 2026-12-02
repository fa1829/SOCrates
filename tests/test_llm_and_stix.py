from __future__ import annotations

import json

import httpx
import pytest

from socrates.attack import AttackCatalog
from socrates.llm import LLMError, OllamaProvider, OpenAICompatProvider
from socrates.prompts import schema


class _Resp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=None, response=None)


def test_ollama_sends_schema_temperature_zero_and_seed(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout):
        sent.update(url=url, body=json)
        return _Resp({"message": {"content": '{"ok": true}'}})

    monkeypatch.setattr(httpx, "post", fake_post)
    p = OllamaProvider(model="llama3.1:8b", base_url="http://localhost:11434")
    assert p.complete("sys", "usr", schema(), seed=7) == '{"ok": true}'
    assert sent["url"].endswith("/api/chat")
    assert sent["body"]["format"]["title"] == "LLMTriage"
    assert sent["body"]["options"] == {"temperature": 0.0, "seed": 7, "num_ctx": 8192}


def test_ollama_availability_requires_the_exact_model(monkeypatch):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _Resp({"models": [{"name": "llama3:latest"}]}))
    assert not OllamaProvider(model="llama3.1:8b", base_url="http://localhost:11434").available()
    assert OllamaProvider(model="llama3", base_url="http://localhost:11434").available()


def test_openai_compat_uses_json_schema_response_format(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout, headers):
        sent.update(url=url, body=json)
        return _Resp({"choices": [{"message": {"content": "{}"}}]})

    monkeypatch.setattr(httpx, "post", fake_post)
    OpenAICompatProvider("m", base_url="http://127.0.0.1:8000/v1").complete("s", "u", schema())
    assert sent["url"] == "http://127.0.0.1:8000/v1/chat/completions"
    assert sent["body"]["response_format"]["type"] == "json_schema"


def test_remote_llm_endpoints_are_refused_by_default(monkeypatch):
    monkeypatch.delenv("SOCRATES_ALLOW_REMOTE_LLM", raising=False)
    with pytest.raises(LLMError):
        OllamaProvider(base_url="https://api.example.com")
    monkeypatch.setenv("SOCRATES_ALLOW_REMOTE_LLM", "1")
    OllamaProvider(base_url="https://api.example.com")


def test_provider_errors_become_llm_errors(monkeypatch):
    def boom(*a, **k):
        raise httpx.ConnectError("down")
    monkeypatch.setattr(httpx, "post", boom)
    with pytest.raises(LLMError):
        OllamaProvider(base_url="http://localhost:11434").complete("s", "u", {})


def test_catalog_from_minimal_stix_bundle(tmp_path):
    def ap(ext, name, revoked=False, desc="Adversaries do X. (Citation: Foo)"):
        return {"type": "attack-pattern", "id": f"attack-pattern--{ext}", "name": name, "revoked": revoked,
                "description": desc, "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                                            "phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": ext}],
                "modified": "2026-01-02T00:00:00Z"}
    det = {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1", "name": "Watch X",
           "x_mitre_analytic_refs": ["x-mitre-analytic--1"]}
    an = {"type": "x-mitre-analytic", "id": "x-mitre-analytic--1", "description": "Alert on X",
          "x_mitre_platforms": ["Windows"]}
    rel = {"type": "relationship", "relationship_type": "detects", "source_ref": det["id"],
           "target_ref": "attack-pattern--T1000", "id": "relationship--1"}
    bundle = {"type": "bundle", "objects": [ap("T1000", "Live"), ap("T1001", "Old", revoked=True), det, an, rel]}
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    cat = AttackCatalog.from_stix(path)
    assert cat.status("T1000") == "valid" and cat.status("T1001") == "retired"
    t = cat.get("T1000")
    assert "Citation" not in t.description and "[Windows] Alert on X" in t.detection
    out = tmp_path / "c.json.gz"
    cat.save(out)
    assert AttackCatalog.load(out).get("T1000").name == "Live"
