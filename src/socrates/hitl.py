"""Human-in-the-loop action gate.

SOCrates NEVER executes containment autonomously. It proposes actions with the
full verdict as justification; a human approves or rejects each one. Approved
actions are only *simulated* here (printed as the command that would run) --
wiring real enforcement (e.g., a firewall API) is deliberately left as a
clearly-marked integration point.
"""
from __future__ import annotations

from .audit import AuditLog
from .models import Verdict


def review_actions(verdict: Verdict, audit: AuditLog,
                   interactive: bool = True) -> list[dict]:
    decisions = []
    for action in verdict.recommended_actions:
        audit.record("action_proposed", {
            "alert_id": verdict.alert_id, "action": action,
            "justification": verdict.summary, "confidence": verdict.confidence,
        })
        if interactive:
            ans = input(f"  APPROVE action for {verdict.alert_id}? "
                        f"\"{action}\" [y/N]: ").strip().lower()
            approved = ans == "y"
        else:
            approved = False  # non-interactive runs never approve (safe default)
        decisions.append({"action": action, "approved": approved})
        audit.record("human_decision", {
            "alert_id": verdict.alert_id, "action": action,
            "approved": approved,
        })
        if approved:
            print(f"  [SIMULATED] Executing: {action}  "
                  f"(integration point: see hitl.py)")
    return decisions
