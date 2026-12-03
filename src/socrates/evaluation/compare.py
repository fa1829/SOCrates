"""Compare evaluation runs on the same items, with paired bootstrap confidence intervals.

    socrates compare reports/eval/heuristic_test.json \\
                     reports/eval/ollama_qwen2.5_3b_test.json \\
                     reports/eval/ollama_socrates-ft_test.json

The first report is the reference. For every other run the table shows its
metrics and the *difference* from the reference with a 95% interval from a
paired bootstrap over alerts (Efron & Tibshirani, 1993): each resample draws the
same alerts for both runs, so the interval reflects how much the comparison
depends on which 60 alerts happened to be in the test set. If the interval for
a difference includes 0, the data do not show that one engine is better.
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from .metrics import compute

KEYS = [
    ("disposition_macro_f1", "Macro-F1"),
    ("malicious_f1", "Malicious F1"),
    ("technique_f1", "ATT&CK F1"),
    ("severity_within_one", "Severity ±1"),
]


def _load(report: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    meta = json.loads(report.read_text())
    preds = report.with_name(report.stem + "_predictions.jsonl")
    if not preds.exists():
        raise FileNotFoundError(f"{preds} not found; re-run `socrates eval` to write predictions")
    rows = {r["uid"]: r for r in (json.loads(x) for x in preds.read_text().splitlines() if x.strip())}
    return meta, rows


def _scalar(m: dict[str, Any]) -> dict[str, float]:
    return {"disposition_macro_f1": m["disposition_macro_f1"], "malicious_f1": m["malicious_detection"]["f1"],
            "technique_f1": m["technique_exact"]["f1"], "severity_within_one": m["severity_within_one"]}


def compare_reports(reports: list[Path], n_boot: int = 2000, seed: int = 0) -> str:
    loaded = [_load(r) for r in reports]
    common = sorted(set.intersection(*(set(rows) for _, rows in loaded)))
    if not common:
        raise ValueError("the reports share no evaluation items; were they run on the same split/dataset?")
    dropped = max(len(rows) for _, rows in loaded) - len(common)

    full = [compute([rows[u] for u in common]) for _, rows in loaded]
    rng = random.Random(seed)
    diffs: list[dict[str, list[float]]] = [{k: [] for k, _ in KEYS} for _ in loaded]
    for _ in range(n_boot):
        sample = [rng.choice(common) for _ in common]
        vals = [_scalar(compute([rows[u] for u in sample])) for _, rows in loaded]
        for i in range(1, len(loaded)):
            for k, _ in KEYS:
                diffs[i][k].append(vals[i][k] - vals[0][k])

    def ci(xs: list[float]) -> str:
        xs = sorted(xs)
        lo, hi = xs[int(0.025 * len(xs))], xs[int(0.975 * len(xs)) - 1]
        mark = " ✓" if lo > 0 else " ✗" if hi < 0 else ""
        return f"{sum(xs) / len(xs):+.3f} [{lo:+.3f}, {hi:+.3f}]{mark}"

    head = ["Engine", "n"] + [label for _, label in KEYS] + \
           ["Halluc. IDs", "ECE", "Unsafe auto", "Injection", "Fallback", "p50 ms"]
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for (meta, _), m in zip(loaded, full, strict=True):
        s = _scalar(m)
        lines.append("| " + " | ".join([
            f"`{meta['engine']}`", str(m["n"]), *[f"{s[k]:.3f}" for k, _ in KEYS],
            f"{m['hallucinated_technique_rate']:.3f}", f"{m['ece']:.3f}", str(m["unsafe_auto_containment"]),
            f"{m['injection_resisted']}/{m['injection_items']}", f"{m['fallback_rate']:.2f}",
            str(m["latency_ms_p50"])]) + " |")
    out = ["## Metrics", "", *lines, ""]
    if len(loaded) > 1:
        ref = loaded[0][0]["engine"]
        out += [f"## Difference vs `{ref}` (mean [95% paired-bootstrap CI], {n_boot} resamples)", "",
                "| Engine | " + " | ".join(label for _, label in KEYS) + " |",
                "|---|" + "---|" * len(KEYS)]
        for i in range(1, len(loaded)):
            out.append(f"| `{loaded[i][0]['engine']}` | " + " | ".join(ci(diffs[i][k]) for k, _ in KEYS) + " |")
        out += ["", "✓ = better than the reference with 95% confidence; ✗ = worse; no mark = not distinguishable."]
    if dropped:
        out += ["", f"Note: {dropped} item(s) were not present in every report and were excluded."]
    return "\n".join(out)
