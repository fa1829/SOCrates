"""Post-generation verification: the second trust boundary.

Constrained decoding guarantees the model's output *parses*. It says nothing
about whether the content is true. The verifier checks every claim that can be
checked mechanically and repairs or rejects:

| Check                         | On failure                                   |
|-------------------------------|----------------------------------------------|
| technique ID exists in ATT&CK | drop it, record ``unknown_technique``         |
| technique not revoked/deprecated | drop it, record ``retired_technique``      |
| evidence cites a real fact ID | drop the item, record ``bad_fact_ref``        |
| >= 1 grounded evidence item   | **reject** the verdict (fall back)            |
| action is in tenant's catalog | drop it, record ``action_not_allowed``        |
| action target is a real entity of an allowed kind | drop, ``bad_action_target`` |
| confidence consistent with disposition | flag ``overconfident_review``        |

Hallucinated technique IDs are a measurable failure (reported as
``hallucinated_technique_rate`` by the evaluation harness) rather than a silent
one.
"""
from __future__ import annotations

from dataclasses import dataclass

from .attack import AttackCatalog
from .models import Alert, Disposition, LLMAction, LLMEvidence, LLMTriage, VerificationIssue, VerificationReport
from .soar.catalog import CATALOG


@dataclass
class VerifiedOutput:
    triage: LLMTriage
    report: VerificationReport


def verify(out: LLMTriage, facts: dict[str, str], alert: Alert,
           catalog: AttackCatalog, allowed_actions: list[str]) -> VerifiedOutput:
    issues: list[VerificationIssue] = []

    techniques: list[str] = []
    for tid in out.mitre_techniques:
        status = catalog.status(tid)
        if status == "valid":
            if tid not in techniques:
                techniques.append(tid)
        else:
            issues.append(VerificationIssue(code=f"{status}_technique", detail=tid))

    evidence: list[LLMEvidence] = []
    for ev in out.evidence:
        if ev.fact_id in facts:
            evidence.append(ev)
        else:
            issues.append(VerificationIssue(code="bad_fact_ref", detail=ev.fact_id))
    ratio = len(evidence) / len(out.evidence) if out.evidence else 0.0
    if not evidence:
        issues.append(VerificationIssue(code="ungrounded", blocking=True,
                                        detail="no evidence item cites a provided fact"))

    actions: list[LLMAction] = []
    allowed = set(allowed_actions)
    for act in out.proposed_actions:
        spec = CATALOG.get(act.action)
        if spec is None or act.action not in allowed:
            issues.append(VerificationIssue(code="action_not_allowed", detail=act.action))
            continue
        ent = alert.entity_by_ref(act.target)
        if ent is None or ent.kind not in spec.target_kinds:
            issues.append(VerificationIssue(code="bad_action_target",
                                            detail=f"{act.action} -> {act.target}"))
            continue
        actions.append(act)

    if out.disposition == Disposition.needs_review and out.confidence > 0.8:
        issues.append(VerificationIssue(code="overconfident_review",
                                        detail=f"needs_review with confidence {out.confidence:.2f}"))
    if out.disposition in (Disposition.false_positive, Disposition.benign_positive) and actions:
        # Containment on a verdict that says "not malicious" is incoherent.
        issues.append(VerificationIssue(code="incoherent_actions",
                                        detail="containment proposed for a non-malicious disposition"))
        actions = [a for a in actions if CATALOG[a.action].risk == "low"]

    cleaned = out.model_copy(update={"mitre_techniques": techniques, "evidence": evidence,
                                     "proposed_actions": actions})
    report = VerificationReport(passed=not any(i.blocking for i in issues), issues=issues,
                                grounded_evidence_ratio=round(ratio, 3))
    return VerifiedOutput(cleaned, report)
