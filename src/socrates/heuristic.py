"""Deterministic analyst: fallback engine and evaluation baseline.

It produces the same ``LLMTriage`` shape as the model and goes through the same
verifier, so the baseline and the model are compared on identical terms. It
is intentionally simple -- keyword rules over the alert title/description and
a correlation-size escalation. Any model worth deploying must beat it on the
evaluation set; if it does not, the extra cost and risk of an LLM is not
justified (see docs/EVALUATION.md).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .correlate import Incident
from .models import Alert, Disposition, EntityKind, LLMAction, LLMEvidence, LLMTriage, Severity
from .netutil import is_external as _is_external
from .prompts import BuiltPrompt


@dataclass(frozen=True)
class Rule:
    pattern: str
    techniques: tuple[str, ...]
    disposition: Disposition
    severity: Severity
    actions: tuple[str, ...] = ()


RULES: tuple[Rule, ...] = (
    Rule(r"authori[sz]ed (?:scan|pentest|penetration)|approved (?:scan|change)|vulnerability scanner",
         (), Disposition.benign_positive, Severity.informational),
    Rule(r"mimikatz|lsass", ("T1003.001",), Disposition.true_positive, Severity.critical, ("isolate_host",)),
    Rule(r"ransom|mass file (?:encryption|rename)", ("T1486",), Disposition.true_positive,
         Severity.critical, ("isolate_host",)),
    Rule(r"shadow cop(?:y|ies)|vssadmin", ("T1490",), Disposition.true_positive, Severity.critical,
         ("isolate_host",)),
    Rule(r"password spray", ("T1110.003",), Disposition.true_positive, Severity.medium, ("block_ip",)),
    Rule(r"credential stuffing", ("T1110.004",), Disposition.true_positive, Severity.medium, ("block_ip",)),
    Rule(r"brute", ("T1110",), Disposition.true_positive, Severity.medium, ("block_ip",)),
    Rule(r"mfa (?:fatigue|bombing|spam)|multiple mfa|mfa request", ("T1621",), Disposition.true_positive,
         Severity.high, ("revoke_user_sessions",)),
    Rule(r"impossible travel|atypical travel|unfamiliar sign-?in", ("T1078",), Disposition.needs_review,
         Severity.medium),
    Rule(r"(?:privileged|admin\w*) role|added to .*admin", ("T1098",), Disposition.needs_review, Severity.high),
    Rule(r"forwarding rule|inbox rule", ("T1114.003",), Disposition.needs_review, Severity.medium),
    Rule(r"encoded powershell|powershell.*(?:-enc|hidden|bypass)", ("T1059.001",), Disposition.true_positive,
         Severity.high, ("isolate_host",)),
    Rule(r"dns tunnel", ("T1071.004",), Disposition.true_positive, Severity.high),
    Rule(r"cobalt strike|beacon|command and control|\bc2\b|trojan", ("T1071",), Disposition.true_positive,
         Severity.high, ("isolate_host",)),
    Rule(r"sql injection|\bsqli\b", ("T1190",), Disposition.true_positive, Severity.high, ("block_ip",)),
    Rule(r"phish", ("T1566",), Disposition.true_positive, Severity.medium, ("block_domain",)),
    Rule(r"exfiltrat|mass download|unusual volume of data", ("T1048",), Disposition.needs_review, Severity.high),
    Rule(r"\bscan\b|nmap", ("T1046",), Disposition.true_positive, Severity.low, ("block_ip",)),
    Rule(r"policy|cleartext|certificate", (), Disposition.false_positive, Severity.low),
)

_BUMP = {Severity.informational: Severity.low, Severity.low: Severity.medium,
         Severity.medium: Severity.high, Severity.high: Severity.high, Severity.critical: Severity.critical}


def _target(alert: Alert, action: str) -> str | None:
    if action == "block_ip":
        for e in alert.entities_of(EntityKind.ip):
            if _is_external(e.value) and e.role in ("source", "actor", "related"):
                return e.ref
        return None
    kind = {"isolate_host": EntityKind.host, "revoke_user_sessions": EntityKind.user,
            "disable_user": EntityKind.user, "block_domain": EntityKind.domain}.get(action)
    if kind is None:
        return None
    ents = alert.entities_of(kind) or (alert.entities_of(EntityKind.url) if kind == EntityKind.domain else [])
    return ents[0].ref if ents else None


def analyze(alert: Alert, incident: Incident | None, prompt: BuiltPrompt) -> LLMTriage:
    text = f"{alert.title} {alert.description} {alert.category}".lower()
    rule = next((r for r in RULES if re.search(r.pattern, text)), None)
    fact_ids = list(prompt.facts)
    evidence = [LLMEvidence(fact_id="F1", statement="Alert title matched a known pattern"
                            if rule else "Alert title did not match any known pattern")]
    if "F2" in prompt.facts:
        evidence.append(LLMEvidence(fact_id="F2", statement="Product-assigned severity and source"))

    if rule is None:
        disposition, severity, techniques, conf = Disposition.needs_review, alert.severity, [], 0.4
        actions: list[str] = []
        summary = "No rule matched; requires analyst review."
    else:
        disposition, techniques, conf = rule.disposition, list(rule.techniques), \
            0.6 if rule.disposition in (Disposition.false_positive, Disposition.needs_review) else 0.7
        severity = max(rule.severity, alert.severity, key=lambda s: s.rank) \
            if rule.disposition == Disposition.true_positive else rule.severity
        actions = list(rule.actions)
        summary = f"Rule '{rule.pattern.split('|')[0]}' matched; {disposition.value.replace('_', ' ')}."

    corr = next((f for f in fact_ids if prompt.facts[f].startswith("Correlation:")), None)
    if incident and len(incident.alerts) >= 3 and disposition == Disposition.true_positive and corr:
        severity = _BUMP[severity]
        evidence.append(LLMEvidence(fact_id=corr, statement="Correlated multi-alert incident; escalated"))

    proposed = []
    for a in actions:
        tgt = _target(alert, a)
        if tgt:
            proposed.append(LLMAction(action=a, target=tgt, rationale=f"Rule-based containment for {a}"))
    if disposition == Disposition.true_positive and severity.rank >= Severity.high.rank:
        anchor = alert.entities[0].ref if alert.entities else None
        if anchor:
            proposed.append(LLMAction(action="notify_soc", target=anchor, rationale="High severity"))

    return LLMTriage(
        disposition=disposition, severity=severity, confidence=conf, summary=summary,
        evidence=evidence, mitre_techniques=techniques, proposed_actions=proposed,
        reasoning="Deterministic keyword rules mapped the alert text to a disposition and ATT&CK "
                  "technique; severity is the higher of rule and product severity, escalated one "
                  "level for correlated incidents of three or more alerts.",
    )
