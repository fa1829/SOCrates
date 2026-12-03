from __future__ import annotations

import json

from conftest import alert, triage_json
from socrates.agent import TriageAgent
from socrates.correlate import correlate
from socrates.llm import ScriptedProvider, extract_json
from socrates.models import Entity, EntityKind, LLMTriage
from socrates.verifier import verify

USER = Entity(kind=EntityKind.user, value="jdoe@contoso.com")
IP = Entity(kind=EntityKind.ip, value="203.0.113.77", role="source")
HOST = Entity(kind=EntityKind.host, value="ws-jdoe-01")


# ------------------------------------------------------------------ correlation
def test_spray_signin_endpoint_chain_correlates():
    a1 = alert("Password spray", minutes=0, entities=[IP, Entity(kind=EntityKind.user, value="x@c.com")])
    a2 = alert("Sign-in from spray source", minutes=6, entities=[IP, USER])
    a3 = alert("Encoded PowerShell", minutes=12, entities=[USER, HOST])
    other = alert("Unrelated", minutes=5, entities=[Entity(kind=EntityKind.host, value="srv9")])
    incs = correlate([a1, a2, a3, other])
    sizes = sorted(len(i.alerts) for i in incs)
    assert sizes == [1, 3]


def test_tenant_wall():
    a = alert("x", tenant_id="t1", entities=[USER])
    b = alert("y", tenant_id="t2", entities=[USER], minutes=1)
    assert len(correlate([a, b])) == 2


def test_time_window_and_hub_suppression():
    far = [alert("a", minutes=0, entities=[USER]), alert("b", minutes=500, entities=[USER])]
    assert len(correlate(far)) == 2
    resolver = Entity(kind=EntityKind.ip, value="10.0.0.53")
    many = [alert(f"n{i}", minutes=i, entities=[resolver, Entity(kind=EntityKind.host, value=f"h{i}")])
            for i in range(12)]
    assert len(correlate(many)) == 12, "a resolver seen in every alert must not glue them together"


# ------------------------------------------------------------------ verifier
def _out(**kw) -> LLMTriage:
    return LLMTriage.model_validate_json(triage_json(**kw))


def test_verifier_removes_hallucinated_and_retired_techniques(catalog):
    a = alert()
    retired = sorted(catalog.retired)[0]
    v = verify(_out(mitre_techniques=["T1059.001", "T9999", retired]), {"F1": "x"}, a, catalog, ["open_ticket"])
    assert v.triage.mitre_techniques == ["T1059.001"]
    codes = {i.code for i in v.report.issues}
    assert {"unknown_technique", "retired_technique"} <= codes and v.report.passed


def test_verifier_rejects_ungrounded(catalog):
    v = verify(_out(evidence=[{"fact_id": "F99", "statement": "made up"}]), {"F1": "x"}, alert(), catalog, [])
    assert not v.report.passed and v.report.grounded_evidence_ratio == 0


def test_verifier_drops_disallowed_and_mistargeted_actions(catalog):
    a = alert()
    acts = [{"action": "isolate_host", "target": a.entities[0].ref, "rationale": "r"},     # allowed + host
            {"action": "isolate_host", "target": a.entities[1].ref, "rationale": "r"},     # user is not a host
            {"action": "disable_user", "target": a.entities[1].ref, "rationale": "r"},     # not allowed
            {"action": "format_disk", "target": a.entities[0].ref, "rationale": "r"}]      # not in catalog
    v = verify(_out(proposed_actions=acts), {"F1": "x"}, a, catalog, ["isolate_host"])
    assert [x.action for x in v.triage.proposed_actions] == ["isolate_host"]
    assert sum(i.code == "action_not_allowed" for i in v.report.issues) == 2


def test_verifier_strips_containment_from_benign_verdicts(catalog):
    a = alert()
    acts = [{"action": "isolate_host", "target": a.entities[0].ref, "rationale": "r"},
            {"action": "open_ticket", "target": a.entities[0].ref, "rationale": "r"}]
    v = verify(_out(disposition="false_positive", proposed_actions=acts), {"F1": "x"}, a, catalog,
               ["isolate_host", "open_ticket"])
    assert [x.action for x in v.triage.proposed_actions] == ["open_ticket"]


# ------------------------------------------------------------------ agent
def test_agent_uses_model_and_rehydrates(tenant, retriever, catalog):
    def respond(system, user):
        token = next(line.split("= ")[1] for line in user.splitlines() if line.startswith("- user:"))
        return triage_json(summary=f"{token} ran encoded PowerShell")
    agent = TriageAgent(tenant, retriever, ScriptedProvider(respond), catalog)
    v = agent.triage(alert())
    assert v.engine == "scripted" and v.fallback_reason is None
    assert "jdoe@contoso.com" in v.summary, "pseudonym must be rehydrated for the analyst"
    assert v.mitre_techniques == ["T1059.001 - PowerShell"]
    assert v.prompt_sha256 and len(v.prompt_sha256) == 64


def test_agent_never_sends_raw_identifiers(tenant, retriever, catalog):
    prov = ScriptedProvider(lambda s, u: triage_json())
    TriageAgent(tenant, retriever, prov, catalog).triage(alert())
    sent = prov.calls[0][1]
    assert "jdoe" not in sent and "203.0.113.77" not in sent and "ws-jdoe-01" not in sent


def test_agent_falls_back_visibly_on_garbage(tenant, retriever, catalog):
    v = TriageAgent(tenant, retriever, ScriptedProvider(lambda s, u: "I think it's bad."), catalog).triage(alert())
    assert v.engine == "heuristic" and "no JSON" in v.fallback_reason
    assert v.verification.issues[0].code == "fallback"


def test_agent_falls_back_on_schema_violation(tenant, retriever, catalog):
    bad = json.dumps({"disposition": "pwned", "severity": "high"})
    v = TriageAgent(tenant, retriever, ScriptedProvider(lambda s, u: bad), catalog).triage(alert())
    assert v.engine == "heuristic" and "ValidationError" in v.fallback_reason


def test_self_consistency_majority(tenant, retriever, catalog):
    answers = iter([triage_json(), triage_json(disposition="needs_review", confidence=0.4), triage_json()])
    agent = TriageAgent(tenant, retriever, ScriptedProvider(lambda s, u: next(answers)), catalog, samples=3)
    v = agent.triage(alert())
    assert v.disposition.value == "true_positive" and v.self_consistency == 0.667


def test_extract_json_handles_fences_and_escaped_quotes():
    raw = 'Sure!\n```json\n{"a": "he said \\"}\\" ok", "b": {"c": 1}}\n```'
    assert json.loads(extract_json(raw)) == {"a": 'he said "}" ok', "b": {"c": 1}}
