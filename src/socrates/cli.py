"""SOCrates command-line interface.

    socrates triage data/sample_eve.json                      # v1-compatible
    socrates triage data/sample_sentinel.json --tenant acme-finance --tenants tenants/
    socrates approvals list --tenant acme-finance --tenants tenants/
    socrates approvals approve ACT_ID --analyst alice --tenant acme-finance --tenants tenants/
    socrates expire --tenant acme-finance --tenants tenants/
    socrates verify-audit --tenant acme-finance
    socrates eval --engine heuristic
    socrates serve --tenants tenants/
    socrates attack build --stix enterprise-attack.json
    socrates finetune build-dataset --out finetune/data
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .ingest import load_alerts
from .llm import OllamaProvider, OpenAICompatProvider, Provider
from .tenancy import TenantRegistry


def _registry(args: argparse.Namespace) -> TenantRegistry:
    if getattr(args, "tenants", None):
        return TenantRegistry.from_dir(args.tenants, args.state)
    return TenantRegistry.single(args.tenant, args.state)


def _provider(args: argparse.Namespace, model: str | None) -> Provider | None:
    if args.engine == "heuristic":
        return None
    temp = 0.5 if args.samples > 1 else 0.0  # sampling needs diversity
    if args.provider == "openai":
        return OpenAICompatProvider(model or args.model or "local-model", temperature=temp)
    return OllamaProvider(model or args.model, temperature=temp)


def cmd_triage(args: argparse.Namespace) -> int:
    from .pipeline import Pipeline
    from .report import write_report

    reg = _registry(args)
    ctx = reg.context(args.tenant)
    alerts = load_alerts(args.file, tenant_id=ctx.id, fmt=args.format)
    if not alerts:
        print("No alerts found in file.", file=sys.stderr)
        return 1
    pipe = Pipeline(ctx, provider=_provider(args, ctx.config.model), samples=args.samples)
    print(f"SOCrates {__version__} · tenant {ctx.id} · {len(alerts)} alerts · engine "
          f"{pipe.agent.engine_name} · retrieval {pipe.retriever.mode if pipe.retriever else '-'} · "
          f"execution {ctx.config.execution_mode}\n")
    results, incidents = pipe.run(alerts)
    for r in results:
        v = r.verdict
        acts = ", ".join(f"{a.action}:{a.status}" for a in r.actions) or "-"
        print(f"[{v.severity.value.upper():13}] {v.disposition.value:15} {v.confidence:4.0%} "
              f"{r.alert.title[:60]:60} | {acts}")
    report = write_report(results, incidents, args.report, ctx.config.name)
    Path(args.json).write_text(json.dumps([r.to_dict() for r in results], indent=2, default=str))
    ok, _ = pipe.soar.audit.verify()
    pending = len(pipe.soar.pending())
    print(f"\n{len(incidents)} incident(s). Report: {report} · JSON: {args.json}")
    print(f"Audit chain: {'VALID' if ok else 'BROKEN'} ({pipe.soar.audit.path}) · "
          f"pending approvals: {pending}")
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    from .pipeline import Pipeline

    ctx = _registry(args).context(args.tenant)
    soar = Pipeline(ctx).soar
    if args.op == "list":
        rows = soar.pending()
        if not rows:
            print("No pending approvals.")
        for r in rows:
            print(f"{r['id']}  {r['action']:22} {r['target_display']:40} origin={r['origin']:9} "
                  f"approvals={len(r['approvals'])}  reasons: {' | '.join(r['reasons'])}")
        return 0
    try:
        row = soar.decide(args.action_id, args.analyst, approve=args.op == "approve")
    except (KeyError, PermissionError, TimeoutError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{row['id']} -> {row['status']}" + (f" ({row['request']})" if row.get("request") else ""))
    return 0


def cmd_expire(args: argparse.Namespace) -> int:
    from .pipeline import Pipeline

    done = Pipeline(_registry(args).context(args.tenant)).soar.expire()
    print(f"{len(done)} rollback(s) executed")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.audit_log) if args.audit_log else Path(args.state) / args.tenant / "audit_log.jsonl"
    ok, bad = AuditLog(path).verify()
    print("Audit chain VALID" if ok else f"Audit chain BROKEN at entry {bad} -- log was tampered with")
    return 0 if ok else 2


def cmd_eval(args: argparse.Namespace) -> int:
    from .evaluation.harness import run_eval

    report = run_eval(engine=args.engine, provider=_provider(args, None), out_dir=Path(args.out),
                      split=args.split, samples=args.samples, limit=args.limit,
                      dataset=Path(args.dataset) if args.dataset else None)
    print(json.dumps(report["metrics"], indent=2))
    return 0


def cmd_label(args: argparse.Namespace) -> int:
    from .evaluation.labeling import label_file

    label_file(args.file, args.out, fmt=args.format)
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    from .evaluation.compare import compare_reports

    print(compare_reports([Path(r) for r in args.reports], n_boot=args.bootstrap))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api import create_app

    app = create_app(TenantRegistry.from_dir(args.tenants, args.state), engine=args.engine)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Interview / laptop demo: example tenants, fresh state, one-time keys in the URL fragment."""
    import secrets
    import tempfile
    import webbrowser

    import uvicorn

    from .api import create_app
    from .pipeline import _default_dir

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("demo binds to this machine only; use `socrates serve` with real keys for anything else")
        return 2
    tenants_dir = Path(args.tenants) if args.tenants else _default_dir("SOCRATES_TENANTS", "tenants")
    state = Path(tempfile.mkdtemp(prefix="socrates-demo-"))
    base = TenantRegistry.from_dir(tenants_dir, state)
    keys: dict[str, str] = {}
    configs = {}
    for tid in base.ids():
        key = secrets.token_urlsafe(18)
        keys[tid] = key
        configs[tid] = base.config(tid).model_copy(
            update={"api_key_sha256": hashlib.sha256(key.encode()).hexdigest(), "execution_mode": "simulate"})
    registry = TenantRegistry(configs, state)
    # Keys travel in the URL fragment, which browsers never send to the server or log.
    frag = "&".join(f"{t}={k}" for t, k in keys.items())
    url = f"http://{args.host}:{args.port}/#{frag}"
    print(f"SOCrates demo · tenants: {', '.join(keys)} · state: {state} (simulate mode, synthetic data)")
    print(f"Open: {url}")
    print("      (copy the whole address: the client keys are the part after '#')")
    if args.open:
        webbrowser.open(url)
    app = create_app(registry, engine=args.engine)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_attack(args: argparse.Namespace) -> int:
    from .attack import DEFAULT_CATALOG, AttackCatalog

    cat = AttackCatalog.from_stix(args.stix)
    out = Path(args.out or DEFAULT_CATALOG)
    cat.save(out)
    print(f"{len(cat)} techniques ({len(cat.retired)} retired IDs) · {cat.version} -> {out}")
    return 0


def cmd_finetune(args: argparse.Namespace) -> int:
    from .finetune.dataset import build_sft_dataset

    stats = build_sft_dataset(Path(args.out), seed=args.seed, extra=Path(args.extra) if args.extra else None)
    print(json.dumps(stats, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="socrates", description="Explainable local-LLM SOC triage and SOAR")
    p.add_argument("--version", action="version", version=f"socrates {__version__}")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    def tenant_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--tenant", default="default")
        sp.add_argument("--tenants", help="directory of tenant YAML files")
        sp.add_argument("--state", default="state", help="state root (per-tenant subdirectories)")

    def engine_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--engine", choices=["auto", "llm", "heuristic"], default="auto")
        sp.add_argument("--provider", choices=["ollama", "openai"], default="ollama")
        sp.add_argument("--model", default=None)
        sp.add_argument("--samples", type=int, default=1, help="self-consistency samples")

    t = sub.add_parser("triage", help="triage a file of alerts")
    t.add_argument("file")
    t.add_argument("--format", default="auto", choices=["auto", "suricata", "sentinel", "defender", "generic"])
    t.add_argument("--report", default="triage_report.md")
    t.add_argument("--json", default="verdicts.json")
    tenant_args(t)
    engine_args(t)
    t.set_defaults(func=cmd_triage)

    a = sub.add_parser("approvals", help="list / approve / reject pending actions")
    a.add_argument("op", choices=["list", "approve", "reject"])
    a.add_argument("action_id", nargs="?")
    a.add_argument("--analyst", default="")
    tenant_args(a)
    a.set_defaults(func=cmd_approvals)

    e = sub.add_parser("expire", help="run due time-boxed rollbacks")
    tenant_args(e)
    e.set_defaults(func=cmd_expire)

    v = sub.add_parser("verify-audit", help="verify a tenant's audit hash chain")
    v.add_argument("--audit-log", default=None)
    tenant_args(v)
    v.set_defaults(func=cmd_verify)

    ev = sub.add_parser("eval", help="run the evaluation harness")
    ev.add_argument("--split", default="test", choices=["train", "test", "all"])
    ev.add_argument("--out", default="reports/eval")
    ev.add_argument("--limit", type=int, default=None)
    ev.add_argument("--dataset", default=None, help="labelled JSONL (e.g. from `socrates label`)")
    engine_args(ev)
    ev.set_defaults(func=cmd_eval)

    lb = sub.add_parser("label", help="label real alerts (e.g. a Sentinel export) into a private eval set")
    lb.add_argument("file", help="JSON / JSONL / Sentinel CSV export")
    lb.add_argument("--out", default="data/private/labeled.jsonl")
    lb.add_argument("--format", default="auto", choices=["auto", "suricata", "sentinel", "defender", "generic"])
    lb.set_defaults(func=cmd_label)

    cp = sub.add_parser("compare", help="compare eval reports (paired bootstrap 95% CIs vs the first)")
    cp.add_argument("reports", nargs="+", help="reports/eval/<engine>_<split>.json files; first = reference")
    cp.add_argument("--bootstrap", type=int, default=2000)
    cp.set_defaults(func=cmd_compare)

    s = sub.add_parser("serve", help="run the HTTP API")
    s.add_argument("--tenants", required=True)
    s.add_argument("--state", default="state")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--engine", choices=["auto", "llm", "heuristic"], default="auto")
    s.set_defaults(func=cmd_serve)

    dm = sub.add_parser("demo", help="launch the triage workbench with example tenants (local only)")
    dm.add_argument("--port", type=int, default=8080)
    dm.add_argument("--host", default="127.0.0.1")
    dm.add_argument("--tenants", default=None, help="tenant YAML directory (default: bundled examples)")
    dm.add_argument("--engine", choices=["auto", "llm", "heuristic"], default="auto",
                    help="auto uses a local Ollama model if one is running, else the rule engine")
    dm.add_argument("--open", action="store_true", help="open the browser")
    dm.set_defaults(func=cmd_demo)

    at = sub.add_parser("attack", help="ATT&CK catalog tools")
    at_sub = at.add_subparsers(dest="attack_cmd", required=True)
    b = at_sub.add_parser("build", help="rebuild the catalog from MITRE's STIX bundle")
    b.add_argument("--stix", required=True)
    b.add_argument("--out", default=None)
    b.set_defaults(func=cmd_attack)

    ft = sub.add_parser("finetune", help="fine-tuning data tools")
    ft_sub = ft.add_subparsers(dest="ft_cmd", required=True)
    bd = ft_sub.add_parser("build-dataset", help="write SFT train/val JSONL from the labelled set")
    bd.add_argument("--out", default="finetune/data")
    bd.add_argument("--seed", type=int, default=7)
    bd.add_argument("--extra", default=None, help="your labelled real alerts; only their train split is used")
    bd.set_defaults(func=cmd_finetune)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    if getattr(args, "op", None) in ("approve", "reject") and not args.action_id:
        p.error("action_id is required")
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
