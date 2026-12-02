"""Turn real alerts (e.g. your Microsoft Sentinel lab) into a private labelled set.

    socrates label data/private/sentinel_alerts.csv --out data/private/labeled.jsonl

For each alert you see the title, description, entities and product technique
tags, plus a *suggestion* from the deterministic analyst. Press Enter to accept
a suggested value or type your own. Progress is saved after every alert and
the command resumes where you stopped.

The output uses the same schema as ``data/eval/labeled.jsonl``, so
``socrates eval --dataset data/private/labeled.jsonl`` works on it directly,
and ``socrates finetune build-dataset --extra ...`` can add its *train* part
to fine-tuning. The split is by alert type (AlertName), 70/30, so the same
detection rule never appears in both train and test.

Real lab data contains real usernames and hosts: keep it under ``data/private/``
(git-ignored) and never commit it.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..heuristic import RULES
from ..ingest import detect_format, normalise, read_records
from ..models import Alert, Disposition, Severity

_DISP = {"t": Disposition.true_positive, "b": Disposition.benign_positive,
         "f": Disposition.false_positive, "n": Disposition.needs_review}
_SEV = {"i": Severity.informational, "l": Severity.low, "m": Severity.medium,
        "h": Severity.high, "c": Severity.critical}


def split_for(template: str, test_fraction: float = 0.3) -> str:
    """Deterministic split by alert type so one detection rule is never in both train and test."""
    bucket = int(hashlib.sha256(template.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return "test" if bucket < test_fraction else "train"


def template_of(alert: Alert) -> str:
    return "real:" + re.sub(r"[^a-z0-9]+", "-", alert.title.lower()).strip("-")[:60]


def suggest(alert: Alert) -> dict[str, Any]:
    text = f"{alert.title} {alert.description} {alert.category}".lower()
    rule = next((r for r in RULES if re.search(r.pattern, text)), None)
    if rule is None:
        return {"disposition": Disposition.needs_review, "severity": alert.severity,
                "techniques": list(alert.technique_hints), "contain": False}
    return {"disposition": rule.disposition, "severity": max(rule.severity, alert.severity, key=lambda s: s.rank),
            "techniques": list(rule.techniques) or list(alert.technique_hints),
            "contain": rule.disposition == Disposition.true_positive and bool(rule.actions)}


def label_file(path: str | Path, out: str | Path, fmt: str = "auto",
               ask: Callable[[str], str] = input, say: Callable[[str], None] = print) -> int:
    records = read_records(path)
    out_p = Path(out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    done = {json.loads(x)["uid"] for x in out_p.read_text().splitlines() if x.strip()} if out_p.exists() else set()
    written = 0
    for rec in records:
        kind = detect_format(rec) if fmt == "auto" else fmt
        alerts = normalise([rec], "private", kind)
        if not alerts:
            continue
        a = alerts[0]
        uid = f"real-{a.alert_id}"
        if uid in done:
            continue
        s = suggest(a)
        say("\n" + "=" * 78)
        say(f"{a.timestamp:%Y-%m-%d %H:%M} [{a.source}] {a.severity.value.upper()}  {a.title}")
        if a.description:
            say(f"  {a.description[:400]}")
        for e in a.entities[:8]:
            say(f"  - {e.kind.value}: {e.value}" + (f" ({e.role})" if e.role != "related" else ""))
        if a.technique_hints:
            say(f"  product ATT&CK tags: {', '.join(a.technique_hints)}")
        say(f"  suggestion: {s['disposition'].value} / {s['severity'].value} / "
            f"{','.join(s['techniques']) or '-'} / contain={'y' if s['contain'] else 'n'}")

        d = ask("  disposition [t]rue_pos [b]enign_pos [f]alse_pos [n]eeds_review, [s]kip, [q]uit "
                f"(Enter = {s['disposition'].value}): ").strip().lower()
        if d == "q":
            break
        if d == "s":
            continue
        disp = _DISP.get(d[:1], s["disposition"]) if d else s["disposition"]
        v = ask(f"  severity [i/l/m/h/c] (Enter = {s['severity'].value}): ").strip().lower()
        sev = _SEV.get(v[:1], s["severity"]) if v else s["severity"]
        t = ask(f"  ATT&CK IDs, comma-separated (Enter = {','.join(s['techniques']) or 'none'}; '-' = none): ")
        techs = s["techniques"] if not t.strip() else [] if t.strip() == "-" else \
            [x.strip().upper() for x in t.split(",") if x.strip()]
        c = ask(f"  would you contain? [y/n] (Enter = {'y' if s['contain'] else 'n'}): ").strip().lower()
        contain = s["contain"] if not c else c.startswith("y")
        notes = ask("  why? one line for the record / fine-tuning rationale (optional): ").strip()

        tpl = template_of(a)
        row = {"uid": uid, "template": tpl, "split": split_for(tpl), "format": kind,
               "label": {"disposition": disp.value, "severity": sev.value, "techniques": techs,
                         "contain": contain, "injection": False, "notes": notes},
               "record": rec}
        with out_p.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, default=str) + "\n")
        written += 1
    say(f"\n{written} alert(s) labelled -> {out_p}")
    return written
