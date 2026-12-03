"""Analyst-facing Markdown report, one section per incident."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from .correlate import Incident
from .pipeline import TriageResult

_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "informational": "⬜"}


def write_report(results: list[TriageResult], incidents: list[Incident], path: str | Path,
                 tenant_name: str) -> Path:
    by_alert = {r.alert.alert_id: r for r in results}
    disp = Counter(r.verdict.disposition.value for r in results)
    acts = Counter(a.status for r in results for a in r.actions)
    lines = [f"# SOCrates triage report — {tenant_name}", "",
             f"**{len(results)} alerts** in **{len(incidents)} incidents** · "
             + " · ".join(f"{k}: {v}" for k, v in sorted(disp.items())), "",
             "Actions: " + (" · ".join(f"{k}: {v}" for k, v in sorted(acts.items())) or "none"), ""]
    breaches = [r for r in results if r.sla.get("ack_breached")]
    if breaches:
        lines += [f"> ⚠️ **{len(breaches)} alert(s) past their acknowledgement SLA.**", ""]

    for inc in incidents:
        rs = [by_alert[a.alert_id] for a in inc.alerts if a.alert_id in by_alert]
        if not rs:
            continue
        top = max(rs, key=lambda r: r.verdict.severity.rank)
        lines += [f"## {_ICON[top.verdict.severity.value]} {inc.incident_id} — {top.alert.title}",
                  f"{len(rs)} alert(s), {inc.first_seen:%Y-%m-%d %H:%M} → {inc.last_seen:%H:%M} UTC", ""]
        for r in rs:
            v = r.verdict
            lines += [f"### {v.severity.value.upper()} · {v.disposition.value} · "
                      f"{v.confidence:.0%} · `{v.engine}`",
                      f"**{r.alert.title}** ({r.alert.source}, `{v.alert_id}`)", "",
                      f"{v.summary}", ""]
            if v.mitre_techniques:
                lines.append("ATT&CK: " + ", ".join(v.mitre_techniques))
            lines.append("")
            lines.append("**Evidence**")
            lines += [f"- `{e.fact_id}` {e.statement} — _{e.fact}_" for e in v.evidence]
            if r.actions:
                lines += ["", "| Action | Target | Origin | Decision | Status |", "|---|---|---|---|---|"]
                lines += [f"| {a.action} | {a.target_display} | {a.origin} | {a.decision} | {a.status} |"
                          for a in r.actions]
            issues = [i for i in v.verification.issues if i.code != "fallback"]
            if issues:
                lines += ["", "Verifier: " + "; ".join(f"{i.code} ({i.detail})" for i in issues)]
            if v.fallback_reason:
                lines += ["", f"⚠️ Fallback: {v.fallback_reason}"]
            lines += ["", f"SLA: acknowledge by {r.sla['acknowledge_by']}, respond by {r.sla['respond_by']}"
                      + (" — **breached**" if r.sla["ack_breached"] else ""), "",
                      "<details><summary>Reasoning</summary>", "", v.reasoning, "", "</details>", ""]
    p = Path(path)
    p.write_text("\n".join(lines), encoding="utf-8")
    return p
