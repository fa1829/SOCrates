from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from conftest import ROOT, alert, make_tenant
from socrates.audit import AuditLog
from socrates.models import (
    Disposition,
    Entity,
    EntityKind,
    Evidence,
    ProposedAction,
    Severity,
    Verdict,
    VerificationReport,
)
from socrates.soar.connectors import (
    DefenderConnector,
    GraphConnector,
    MockConnector,
    WebhookConnector,
    build_connectors,
)
from socrates.soar.engine import SoarEngine
from socrates.soar.playbooks import load_playbooks
from socrates.soar.policy import Decision, evaluate

HOST = Entity(kind=EntityKind.host, value="ws-jdoe-01.contoso.com", attributes={"mde_device_id": "abc123"})
DC = Entity(kind=EntityKind.host, value="dc01.contoso.com", attributes={"mde_device_id": "dc"})
USER = Entity(kind=EntityKind.user, value="jdoe@contoso.com")
ADMIN = Entity(kind=EntityKind.user, value="it-admin@contoso.com")
EXT = Entity(kind=EntityKind.ip, value="203.0.113.77", role="source")
INT = Entity(kind=EntityKind.ip, value="10.0.0.5", role="source")


def verdict(a, disposition="true_positive", severity="high", confidence=0.9, engine="ollama:x",
            techniques=("T1059.001 - PowerShell",), actions=(), agreement=None, fallback=None) -> Verdict:
    return Verdict(alert_id=a.alert_id, tenant_id=a.tenant_id, disposition=Disposition(disposition),
                   severity=Severity(severity), confidence=confidence, summary="s",
                   evidence=[Evidence(fact_id="F1", fact="f", statement="s")], mitre_techniques=list(techniques),
                   proposed_actions=list(actions), reasoning="r", engine=engine,
                   verification=VerificationReport(passed=True), self_consistency=agreement,
                   fallback_reason=fallback)


# ------------------------------------------------------------------ policy
@pytest.mark.parametrize("case,expect,code", [
    ({"action": "isolate_host", "allowed": ["open_ticket"]}, Decision.deny, "D1"),
    ({"action": "isolate_host", "target": USER}, Decision.deny, "D2"),
    ({"action": "isolate_host", "disposition": "benign_positive"}, Decision.deny, "D3"),
    ({"action": "isolate_host", "origin": "model"}, Decision.require_approval, "A1"),
    ({"action": "isolate_host", "engine": "heuristic"}, Decision.require_approval, "A2"),
    ({"action": "isolate_host", "target": DC}, Decision.require_approval, "A3"),
    ({"action": "revoke_user_sessions", "target": ADMIN}, Decision.require_approval, "A3"),
    ({"action": "block_ip", "target": INT}, Decision.require_approval, "A4"),
    ({"action": "isolate_host", "agreement": 0.5}, Decision.require_approval, "A5"),
    ({"action": "isolate_host", "product": Severity.low}, Decision.require_approval, "A6"),
    ({"action": "disable_user", "target": USER}, Decision.require_approval, "A7"),
    ({"action": "isolate_host", "confidence": 0.6}, Decision.require_approval, "A7"),
    ({"action": "isolate_host"}, Decision.auto, ""),
    ({"action": "open_ticket", "disposition": "false_positive", "target": USER}, Decision.auto, ""),
])
def test_policy_rules(tmp_path, case, expect, code):
    over = {"allowed_actions": case["allowed"], "auto_approve": {}} if "allowed" in case else {}
    cfg = make_tenant(tmp_path, **over).config
    a = alert(severity=case.get("product", Severity.high))
    v = verdict(a, disposition=case.get("disposition", "true_positive"), engine=case.get("engine", "ollama:x"),
                confidence=case.get("confidence", 0.9), agreement=case.get("agreement"))
    r = evaluate(case["action"], case.get("target", HOST), case.get("origin", "playbook"), v, a, cfg, [])
    assert r.decision == expect, r.reasons
    if code:
        assert any(x.startswith(code) for x in r.reasons), r.reasons


def test_circuit_breaker(tmp_path):
    cfg = make_tenant(tmp_path).config
    a = alert()
    now = datetime.now(UTC)
    recent = [now - timedelta(minutes=i) for i in range(5)]
    r = evaluate("isolate_host", HOST, "playbook", verdict(a), a, cfg, recent, now)
    assert r.decision == Decision.require_approval and r.reasons[0].startswith("A8")


# ------------------------------------------------------------------ engine
def engine(tmp_path, **over) -> SoarEngine:
    return SoarEngine(make_tenant(tmp_path, **over), load_playbooks(ROOT / "playbooks"))


def test_playbook_auto_runs_simulated_and_logs(tmp_path):
    eng = engine(tmp_path)
    a = alert(entities=[HOST, USER, EXT])
    recs = eng.process(verdict(a, techniques=("T1059.001 - PowerShell",), confidence=0.9), a)
    iso = next(r for r in recs if r.action == "isolate_host")
    assert iso.origin == "playbook" and iso.decision == "auto" and iso.status == "simulated"
    assert iso.request["mock"] == "isolate_host"
    assert MockConnector(eng.tenant.path("mock_infra.json")).state() == {}, "simulate mode must not change state"
    assert eng.audit.verify()[0]


def test_live_mode_changes_state_and_ttl_rollback(tmp_path):
    eng = engine(tmp_path, execution_mode="live")
    a = alert(title="Successful sign-in from password spray source", entities=[USER, EXT])
    eng.process(verdict(a, techniques=("T1110.003 - Password Spraying",)), a)
    mock = MockConnector(eng.tenant.path("mock_infra.json"))
    assert "203.0.113.77" in mock.state()["blocked_ips"]
    assert eng.expire(datetime.now(UTC) + timedelta(hours=1)) == []
    done = eng.expire(datetime.now(UTC) + timedelta(hours=25))
    assert [d["rollback"] for d in done] == ["unblock_ip"]
    assert "203.0.113.77" not in mock.state()["blocked_ips"]


def test_model_actions_wait_for_a_human_then_execute(tmp_path):
    eng = engine(tmp_path, execution_mode="live")
    a = alert(entities=[HOST, USER])
    pa = ProposedAction(action="disable_user", target_ref=USER.ref, rationale="r", origin="model")
    recs = eng.process(verdict(a, techniques=(), actions=[pa]), a)
    rec = next(r for r in recs if r.action == "disable_user")
    assert rec.status == "pending"
    with pytest.raises(PermissionError):
        eng.decide(rec.id, "socrates", True)       # the system cannot approve itself
    row = eng.decide(rec.id, "alice", True)
    assert row["status"] == "executed"
    assert USER.value in MockConnector(eng.tenant.path("mock_infra.json")).state()["disabled_users"]
    assert any(e["actor"] == "alice" for e in eng.audit.entries("human_decision"))


def test_two_person_rule_for_high_risk(tmp_path):
    eng = engine(tmp_path, two_person_rule=True, execution_mode="live")
    a = alert(entities=[DC])
    recs = eng.process(verdict(a, techniques=("T1003.001 - LSASS Memory",)), a)
    rec = next(r for r in recs if r.action == "isolate_host")
    assert rec.status == "pending" and any("critical asset" in x for x in rec.reasons)
    assert eng.decide(rec.id, "alice", True)["status"] == "pending"
    with pytest.raises(PermissionError):
        eng.decide(rec.id, "alice", True)
    assert eng.decide(rec.id, "bob", True)["status"] == "executed"


def test_reject_and_expiry(tmp_path):
    eng = engine(tmp_path, approval_ttl_minutes=0)
    a = alert(entities=[DC])
    rec = next(r for r in eng.process(verdict(a, techniques=("T1003.001 - LSASS Memory",)), a)
               if r.action == "isolate_host")
    with pytest.raises((TimeoutError, KeyError)):
        eng.decide(rec.id, "alice", True)
    assert eng.pending() == []


def test_duplicate_containment_is_collapsed(tmp_path):
    eng = engine(tmp_path)
    a1, a2 = alert(entities=[DC], alert_id="x1"), alert(entities=[DC], alert_id="x2", minutes=2)
    eng.process(verdict(a1, techniques=("T1003.001 - LSASS Memory",)), a1)
    recs = eng.process(verdict(a2, techniques=("T1003.001 - LSASS Memory",)), a2)
    assert next(r for r in recs if r.action == "isolate_host").status == "duplicate"
    assert len([p for p in eng.pending() if p["action"] == "isolate_host"]) == 1


# ------------------------------------------------------------------ connectors
def test_defender_dry_run_request_shapes():
    d = DefenderConnector({})
    iso = d.execute("isolate_host", HOST, "c", dry_run=True)
    assert iso.request["method"] == "POST"
    assert iso.request["url"] == "https://api.security.microsoft.com/api/machines/abc123/isolate"
    assert iso.request["body"]["IsolationType"] == "Selective"
    ind = d.execute("block_ip", EXT, "c", dry_run=True, ttl_minutes=60)
    assert ind.request["body"]["indicatorType"] == "IpAddress" and "expirationTime" in ind.request["body"]
    assert not d.execute("isolate_host", Entity(kind=EntityKind.host, value="nohostid"), "c", True).ok
    assert not d.execute("unblock_ip", EXT, "c", dry_run=True).ok, "rollback needs the indicator id"


def test_graph_escapes_user_principal_name():
    g = GraphConnector({})
    evil = Entity(kind=EntityKind.user, value="x/../../groups?$top=999")
    url = g.execute("revoke_user_sessions", evil, "c", dry_run=True).request["url"]
    assert "/../" not in url and "?" not in url and url.endswith("/revokeSignInSessions")


def test_webhook_refuses_unsigned_live_call():
    w = WebhookConnector({"url": "https://fw.example/hook"})
    assert w.execute("block_ip", EXT, "c", dry_run=True).ok
    assert not w.execute("block_ip", EXT, "c", dry_run=False).ok


def test_rollback_uses_same_connector_as_forward_action(tmp_path):
    conns = build_connectors({"isolate_host": "defender"}, {}, tmp_path / "m.json")
    assert conns["isolate_host"].name == conns["release_host"].name == "defender"
    assert conns["block_ip"].name == "mock"


# ------------------------------------------------------------------ audit
def test_audit_chain_detects_edit_delete_and_reorder(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(4):
        log.record("verdict", {"i": i})
    assert log.verify() == (True, None)
    lines = log.path.read_text().splitlines()

    edited = json.loads(lines[1])
    edited["payload"]["i"] = 99
    log.path.write_text("\n".join([lines[0], json.dumps(edited), *lines[2:]]) + "\n")
    assert log.verify() == (False, 1)

    log.path.write_text("\n".join([lines[0], lines[2], lines[3]]) + "\n")
    assert log.verify()[0] is False

    log.path.write_text("\n".join([lines[1], lines[0], *lines[2:]]) + "\n")
    assert log.verify() == (False, 0)
