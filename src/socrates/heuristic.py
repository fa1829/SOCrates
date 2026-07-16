"""Deterministic fallback analyst.

If no LLM is reachable, SOCrates still produces auditable verdicts using
transparent rules. This is (a) a reliability feature and (b) a baseline to
compare LLM verdicts against -- useful for the evaluation story.
"""
from __future__ import annotations

from .models import Alert, Verdict

_SEVERITY_MAP = {1: "high", 2: "medium", 3: "low", 4: "informational"}

# signature keyword -> (MITRE technique, action hint)
_PATTERNS = {
    "scan": ("T1046 - Network Service Discovery",
             "Block or rate-limit source IP at perimeter firewall"),
    "nmap": ("T1046 - Network Service Discovery",
             "Block or rate-limit source IP at perimeter firewall"),
    "sql injection": ("T1190 - Exploit Public-Facing Application",
                      "Inspect WAF logs; virtual-patch the endpoint"),
    "sqli": ("T1190 - Exploit Public-Facing Application",
             "Inspect WAF logs; virtual-patch the endpoint"),
    "brute": ("T1110 - Brute Force",
              "Enforce lockout/MFA; block source IP"),
    "dns tunnel": ("T1071.004 - Application Layer Protocol: DNS",
                   "Sinkhole domain; isolate the internal host"),
    "trojan": ("T1071 - Application Layer Protocol (C2)",
               "Isolate host; capture memory; open incident"),
    "ddos": ("T1498 - Network Denial of Service",
             "Engage upstream mitigation / rate limiting"),
    "flood": ("T1498 - Network Denial of Service",
              "Engage upstream mitigation / rate limiting"),
    "policy": ("", "Review against acceptable-use policy"),
}


def analyze(alert: Alert, related_count: int) -> Verdict:
    sig = alert.signature.lower()
    techniques: list[str] = []
    actions: list[str] = []
    evidence = [alert.summary_line(),
                f"{related_count} alert(s) from source {alert.src_ip} in this batch"]

    for kw, (tech, action) in _PATTERNS.items():
        if kw in sig:
            if tech and tech not in techniques:
                techniques.append(tech)
            if action not in actions:
                actions.append(action)

    severity = _SEVERITY_MAP.get(alert.severity, "low")
    if related_count >= 3 and severity in ("low", "medium"):
        severity = "high"
        evidence.append("Escalated: repeated activity from same source suggests a campaign")

    if "policy" in alert.category.lower() and not techniques:
        verdict, confidence = "false_positive", 0.6
        summary = "Policy-category alert with no attack indicators; likely benign or noise."
    elif techniques:
        verdict, confidence = "true_positive", 0.7
        summary = f"Signature and context match known technique(s): {', '.join(t.split(' - ')[0] for t in techniques)}."
    else:
        verdict, confidence = "needs_review", 0.4
        summary = "No confident pattern match; requires human review."

    return Verdict(
        alert_id=alert.alert_id,
        verdict=verdict,
        severity=severity,
        confidence=confidence,
        summary=summary,
        evidence=evidence,
        mitre_techniques=techniques,
        recommended_actions=actions or ["Escalate to Tier 2 analyst"],
        reasoning="Deterministic rule-based analysis (LLM unavailable or verification mode): "
                  "signature keywords mapped to MITRE techniques; severity taken from "
                  "Suricata priority and escalated on correlated volume.",
        engine="heuristic",
    )
