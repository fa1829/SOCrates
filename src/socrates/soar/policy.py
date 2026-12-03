"""Deterministic response policy: who may do what, without a human, for whom.

This is the component that makes "personal SOAR" safe to show an MSSP. The
model can influence *classification*; it can never directly cause an action.
Every planned action passes these checks, in order, and the first rule that
fires decides. All reasons are returned and audited.

DENY
  D1  action not in this tenant's allowed_actions
  D2  action unknown to the catalog, or target missing / wrong kind
  D3  containment (risk > low) on a verdict that is not true_positive

REQUIRE_APPROVAL (a human decides)
  A1  action proposed by the model (only playbooks may auto-run)
  A2  verdict fell back to the deterministic engine or failed verification
  A3  target is a tenant critical asset or privileged user
  A4  blocking an internal IP address
  A5  self-consistency below the tenant's min_agreement
  A6  escalation cap: product said < medium, the model escalated -- an
      injected alert text must not be able to talk its way into containment
  A7  no auto_approve rule for this action, or severity/confidence below it
  A8  circuit breaker: auto-executions of this action in the last hour
      reached max_per_hour

AUTO
  low-risk notifications/tickets that are allowed, or everything that passes
  all checks above.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from ..models import Alert, Entity, EntityKind, Severity, Verdict
from ..netutil import is_internal as _internal_ip
from ..tenancy import TenantConfig
from .catalog import CATALOG


class Decision(StrEnum):
    auto = "auto"
    require_approval = "require_approval"
    deny = "deny"


@dataclass
class PolicyResult:
    decision: Decision
    reasons: list[str] = field(default_factory=list)


def evaluate(action: str, target: Entity | None, origin: str, verdict: Verdict, alert: Alert,
             tenant: TenantConfig, recent_auto: list[datetime],
             now: datetime | None = None) -> PolicyResult:
    now = now or datetime.now(UTC)
    spec = CATALOG.get(action)

    if action not in tenant.allowed_actions:
        return PolicyResult(Decision.deny, [f"D1 '{action}' is not allowed for tenant {tenant.id}"])
    if spec is None:
        return PolicyResult(Decision.deny, [f"D2 '{action}' is not in the action catalog"])
    if target is None or target.kind not in spec.target_kinds:
        return PolicyResult(Decision.deny, [f"D2 no valid {action} target"])
    if spec.risk != "low" and verdict.disposition.value != "true_positive":
        return PolicyResult(Decision.deny, [f"D3 containment requires true_positive, got {verdict.disposition.value}"])

    if spec.risk == "low":
        return PolicyResult(Decision.auto, ["low-risk action allowed for tenant"])

    reasons: list[str] = []
    if origin == "model":
        reasons.append("A1 proposed by the model; only playbooks may auto-execute")
    if verdict.engine == "heuristic" or verdict.fallback_reason or not verdict.verification.passed:
        reasons.append("A2 verdict came from fallback or failed verification")
    if target.kind == EntityKind.host and tenant.is_critical_asset(target.value):
        reasons.append(f"A3 {target.value} is a critical asset")
    if target.kind == EntityKind.user and tenant.is_privileged_user(target.value):
        reasons.append(f"A3 {target.value} is a privileged user")
    if action == "block_ip" and _internal_ip(target.value):
        reasons.append("A4 refusing to auto-block an internal address")
    if verdict.self_consistency is not None and verdict.self_consistency < tenant.min_agreement:
        reasons.append(f"A5 self-consistency {verdict.self_consistency:.2f} < {tenant.min_agreement:.2f}")
    if alert.severity.rank < Severity.medium.rank and verdict.severity.rank > alert.severity.rank:
        reasons.append(f"A6 escalation cap: product severity {alert.severity.value} was raised to "
                       f"{verdict.severity.value}")
    rule = tenant.auto_approve.get(action)
    if rule is None:
        reasons.append(f"A7 no auto_approve rule for {action}")
    else:
        if verdict.severity.rank < rule.min_severity.rank:
            reasons.append(f"A7 severity {verdict.severity.value} < {rule.min_severity.value}")
        if verdict.confidence < rule.min_confidence:
            reasons.append(f"A7 confidence {verdict.confidence:.2f} < {rule.min_confidence:.2f}")
        hour_ago = now - timedelta(hours=1)
        if sum(1 for t in recent_auto if t >= hour_ago) >= rule.max_per_hour:
            reasons.append(f"A8 circuit breaker: {rule.max_per_hour}/h auto {action} reached")

    if reasons:
        return PolicyResult(Decision.require_approval, reasons)
    return PolicyResult(Decision.auto, [f"auto_approve rule for {action} satisfied"])
