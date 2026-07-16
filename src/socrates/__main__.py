"""CLI entry point.

Usage:
    python -m socrates triage data/sample_eve.json
    python -m socrates triage data/sample_eve.json --interactive
    python -m socrates verify-audit
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import TriageAgent
from .audit import AuditLog
from .hitl import review_actions
from .ingest import load_eve_alerts, correlate_by_source
from .report import write_report


def cmd_triage(args: argparse.Namespace) -> int:
    alerts = load_eve_alerts(args.eve_file)
    if not alerts:
        print("No alert events found in file.", file=sys.stderr)
        return 1
    groups = correlate_by_source(alerts)

    agent = TriageAgent(knowledge_dir=args.knowledge)
    mode = agent.llm.name if agent.llm_ready else "heuristic (Ollama not detected)"
    print(f"SOCrates starting -- {len(alerts)} alerts | engine: {mode}\n")

    audit = AuditLog(args.audit_log)
    verdicts = []
    for alert in alerts:
        v = agent.triage(alert, groups[alert.src_ip])
        verdicts.append(v)
        audit.record("verdict", v.to_dict())
        print(f"[{v.severity.upper():13}] {v.verdict:14} conf={v.confidence:.0%}  "
              f"{alert.signature}")
        if args.interactive:
            review_actions(v, audit, interactive=True)

    report = write_report(verdicts, args.report)
    print(f"\nReport written to {report}")
    print(f"Audit log: {args.audit_log} "
          f"(chain valid: {audit.verify_chain()})")
    if args.json:
        Path(args.json).write_text(
            json.dumps([v.to_dict() for v in verdicts], indent=2))
        print(f"Structured verdicts: {args.json}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    ok = AuditLog(args.audit_log).verify_chain()
    print("Audit chain VALID" if ok else "Audit chain BROKEN -- log was tampered with")
    return 0 if ok else 2


def main() -> int:
    p = argparse.ArgumentParser(prog="socrates",
                                description="Explainable autonomous SOC triage agent")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("triage", help="Triage a Suricata eve.json file")
    t.add_argument("eve_file")
    t.add_argument("--knowledge", default="knowledge")
    t.add_argument("--report", default="triage_report.md")
    t.add_argument("--json", default="verdicts.json")
    t.add_argument("--audit-log", default="audit_log.jsonl")
    t.add_argument("--interactive", action="store_true",
                   help="Prompt for human approval of each recommended action")
    t.set_defaults(func=cmd_triage)

    v = sub.add_parser("verify-audit", help="Verify audit log hash chain")
    v.add_argument("--audit-log", default="audit_log.jsonl")
    v.set_defaults(func=cmd_verify)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
