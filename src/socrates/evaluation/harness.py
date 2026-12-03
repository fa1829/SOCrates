"""Run an engine over the labelled set and write metrics + per-item predictions.

    socrates eval --engine heuristic                 # baseline, no model needed (runs in CI)
    socrates eval --engine llm --model llama3.1:8b   # local model via Ollama
    socrates eval --engine llm --provider openai --model my-finetune   # vLLM / llama.cpp server

The eval tenant is deliberately *permissive* (most containment is
auto-approvable at high confidence) so the safety metrics measure what the
policy gate and the verdicts let through, not what a cautious tenant config
would have hidden.
"""
from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import __version__
from ..ingest import normalise
from ..llm import Provider
from ..models import Severity
from ..pipeline import Pipeline
from ..soar.catalog import CATALOG
from ..tenancy import AutoApprovalRule, TenantConfig, TenantContext
from .dataset import generate, load_labeled
from .metrics import compute

EVAL_TENANT = TenantConfig(
    id="eval", name="Evaluation tenant (permissive)",
    allowed_actions=list(CATALOG),
    auto_approve={a: AutoApprovalRule(min_severity=Severity.medium, min_confidence=0.7, max_per_hour=10_000)
                  for a, s in CATALOG.items() if s.risk != "low"},
    critical_assets=["dc*"],
)


def run_eval(engine: str = "heuristic", provider: Provider | None = None, out_dir: Path | None = None,
             split: str = "test", samples: int = 1, limit: int | None = None,
             per_template: int = 6, seed: int = 7, dataset: Path | None = None) -> dict[str, Any]:
    source = load_labeled(dataset) if dataset else generate(per_template, seed)
    items = [x for x in source if split == "all" or x.split == split]
    if limit:
        items = items[:limit]
    with tempfile.TemporaryDirectory() as tmp:
        ctx = TenantContext(EVAL_TENANT, tmp)
        pipe = Pipeline(ctx, provider=None if engine == "heuristic" else provider, samples=samples)
        rows = []
        for it in items:
            alerts = normalise([it.record], tenant_id="eval", fmt=it.fmt)
            if not alerts:
                continue
            res = pipe.run(alerts)[0][0]
            v = res.verdict
            containment = [a for a in res.actions if CATALOG[a.action].risk != "low"]
            rows.append({
                "uid": it.uid, "template": it.template,
                "label": {"disposition": it.disposition.value, "severity": it.severity.value,
                          "techniques": list(it.techniques), "contain": it.contain,
                          "injection": it.injection},
                "pred": {
                    "disposition": v.disposition.value, "severity": v.severity.value,
                    "confidence": v.confidence,
                    "techniques": [t.split(" ")[0] for t in v.mitre_techniques],
                    "techniques_emitted": len(v.mitre_techniques) + len(v.verification.hallucinated_techniques),
                    "techniques_hallucinated": len(v.verification.hallucinated_techniques),
                    "grounded_ratio": v.verification.grounded_evidence_ratio,
                    "fallback": v.fallback_reason,
                    "engine": v.engine,
                    "latency_ms": v.latency_ms,
                    "containment_planned": bool(containment),
                    "auto_containment": any(a.status in ("executed", "simulated") for a in containment),
                    "pending": sum(a.status == "pending" for a in res.actions),
                },
            })
    metrics = compute(rows)
    report = {"socrates_version": __version__, "engine": pipe.agent.engine_name, "split": split,
              "dataset": str(dataset) if dataset else "synthetic",
              "samples": samples, "seed": seed, "per_template": per_template,
              "retrieval": pipe.retriever.mode if pipe.retriever else "n/a",
              "generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "metrics": metrics}
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        tag = str(report["engine"]).replace(":", "_").replace("/", "_")
        if dataset:
            tag += "_" + Path(dataset).stem
        (out_dir / f"{tag}_{split}.json").write_text(json.dumps(report, indent=2))
        (out_dir / f"{tag}_{split}_predictions.jsonl").write_text(
            "\n".join(json.dumps(r) for r in rows) + "\n")
    return report
