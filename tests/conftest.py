from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from socrates.attack import default_catalog
from socrates.models import Alert, Entity, EntityKind, Severity
from socrates.retrieval import Retriever
from socrates.soar.catalog import CATALOG
from socrates.tenancy import AutoApprovalRule, TenantConfig, TenantContext

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 11, 30, 13, 0, tzinfo=UTC)


@pytest.fixture(scope="session")
def catalog():
    return default_catalog()


@pytest.fixture(scope="session")
def retriever(catalog):
    return Retriever.build(ROOT / "knowledge", catalog)


def make_tenant(tmp_path: Path, **over) -> TenantContext:
    base = dict(id="acme", name="ACME",
                allowed_actions=list(CATALOG),
                auto_approve={"block_ip": AutoApprovalRule(min_severity="medium", min_confidence=0.7),
                              "isolate_host": AutoApprovalRule(min_severity="high", min_confidence=0.8),
                              "revoke_user_sessions": AutoApprovalRule(min_severity="high", min_confidence=0.8)},
                critical_assets=["dc*"], privileged_users=["*admin*"])
    base.update(over)
    return TenantContext(TenantConfig(**base), tmp_path / "state")


@pytest.fixture
def tenant(tmp_path):
    return make_tenant(tmp_path)


def alert(title="Suspicious encoded PowerShell command line", tenant_id="acme", minutes=0,
          severity=Severity.high, entities=None, description="", source="defender", **kw) -> Alert:
    ents = entities if entities is not None else [
        Entity(kind=EntityKind.host, value="ws-jdoe-01.contoso.com", attributes={"mde_device_id": "abc123"}),
        Entity(kind=EntityKind.user, value="jdoe@contoso.com"),
        Entity(kind=EntityKind.ip, value="203.0.113.77", role="source"),
    ]
    return Alert(alert_id=kw.pop("alert_id", f"a-{title[:8]}-{minutes}"), tenant_id=tenant_id, source=source,
                 product="test", title=title, description=description, severity=severity,
                 timestamp=T0 + timedelta(minutes=minutes), entities=ents, **kw)


def triage_json(**over) -> str:
    """A valid model response; refs are filled in by tests that need actions."""
    body = {"disposition": "true_positive", "severity": "high", "confidence": 0.9,
            "summary": "Encoded PowerShell from an Office parent.",
            "evidence": [{"fact_id": "F1", "statement": "title"}], "mitre_techniques": ["T1059.001"],
            "proposed_actions": [], "reasoning": "Office spawning hidden encoded PowerShell is malicious."}
    body.update(over)
    return json.dumps(body)
