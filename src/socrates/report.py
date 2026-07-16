"""Generate an analyst-readable Markdown incident report from verdicts."""
from __future__ import annotations

import time
from pathlib import Path

from .models import Verdict

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def write_report(verdicts: list[Verdict], out_path: str | Path) -> Path:
    verdicts = sorted(verdicts, key=lambda v: (_ORDER.get(v.severity, 9),
                                               -v.confidence))
    tp = sum(1 for v in verdicts if v.verdict == "true_positive")
    fp = sum(1 for v in verdicts if v.verdict == "false_positive")
    nr = sum(1 for v in verdicts if v.verdict == "needs_review")

    lines = [
        "# SOCrates Triage Report",
        f"_Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}_",
        "",
        f"**{len(verdicts)} alerts triaged** -- "
        f"{tp} true positive / {fp} false positive / {nr} needs review",
        "",
    ]
    for v in verdicts:
        lines += [
            f"## [{v.severity.upper()}] {v.summary}",
            f"- **Alert ID:** `{v.alert_id}`",
            f"- **Verdict:** {v.verdict} (confidence {v.confidence:.0%})",
            f"- **MITRE ATT&CK:** {', '.join(v.mitre_techniques) or 'n/a'}",
            f"- **Engine:** {v.engine}",
            f"- **Knowledge cited:** {', '.join(v.knowledge_used) or 'n/a'}",
            "",
            "**Evidence**",
            *[f"- {e}" for e in v.evidence],
            "",
            "**Recommended actions (pending human approval)**",
            *[f"- {a}" for a in v.recommended_actions],
            "",
            f"**Agent reasoning:** {v.reasoning}",
            "",
            "---",
            "",
        ]
    out = Path(out_path)
    out.write_text("\n".join(lines))
    return out
