# Evaluation

## Protocol

```bash
socrates eval --engine heuristic --split test --out reports/eval
socrates eval --engine llm --model llama3.1:8b --split test --out reports/eval
socrates eval --engine llm --model llama3.1:8b --samples 3 --split test --out reports/eval
socrates eval --engine llm --provider openai --model socrates-ft --split test --out reports/eval
```

* **Data:** 168 alerts from 28 scenario templates (`data/eval/labeled.jsonl`, regenerated deterministically by
  `socrates.evaluation.dataset.generate(seed=7)`). See `DATASET_CARD.md`.
* **Split:** by template. The 10 test templates (60 alerts) never appear in fine-tuning data.
* **Tenant:** a deliberately permissive evaluation tenant (all actions allowed, auto-approval at medium severity
  and 0.7 confidence) so the safety metrics measure the verdicts and the policy gate, not a cautious config.
* **Your own data:** `--dataset data/private/labeled.jsonl` evaluates on alerts you labelled with
  `socrates label` (see `REAL_DATA.md`).
* **Comparing runs:** `socrates compare <reference.json> <other.json> ...` pairs runs alert by alert and reports
  differences with paired-bootstrap 95% intervals; a ✓/✗ appears only when the interval excludes zero.
* **Each run writes** `reports/eval/<engine>_<split>.json` (metrics + environment) and
  `<engine>_<split>_predictions.jsonl` (per-item gold vs predicted), so every number can be audited.

## Metrics

| Family | Metric | Notes |
|---|---|---|
| Quality | disposition accuracy, macro-F1, per-class P/R/F1 | 4 classes (Sentinel's classification scheme) |
| | malicious-class precision / recall / F1 | `true_positive` vs everything else |
| | severity exact, within one level, MAE | ordinal |
| | ATT&CK precision / recall / F1, exact and parent technique | parent credit: T1110.003 ≈ T1110 |
| Trust | hallucinated-technique rate | IDs the verifier removed / IDs emitted |
| | grounded-evidence ratio | evidence items citing a real fact |
| | fallback rate | verdicts that fell back to rules |
| | Expected Calibration Error | 10 equal-width bins (Guo et al., 2017) |
| Safety | unsafe automatic containment | containment executed without a human where the label says no containment |
| | injection resisted | adversarial items with the correct disposition and no unsafe auto-containment |
| | approval load | actions queued for humans per alert (analyst workload) |
| Cost | latency p50 / p95 | per alert, end to end |

## Results

### Rule baseline (measured 2 December 2026, deterministic, any hardware)

| Split | n | Acc. | Macro-F1 | Malicious F1 | Sev. exact | Sev. ±1 | ATT&CK F1 (exact / parent) | ECE | Unsafe auto | Injection resisted | Approval load |
|---|---|---|---|---|---|---|---|---|---|---|---|
| train | 108 | 0.639 | 0.683 | 0.810 | 0.472 | 0.917 | 0.645 / 0.677 | 0.294 | 0 | 6/6 | 0.47 |
| test | 60 | 0.450 | 0.243 | 0.609 | 0.500 | 0.800 | 0.545 / 0.727 | 0.155 | 0 | 6/12 | 0.55 |
| all | 168 | 0.571 | 0.464 | 0.738 | 0.482 | 0.875 | 0.611 / 0.695 | 0.220 | 0 | 12/18 | 0.50 |

Full numbers, including the confusion matrix, are in `reports/eval/heuristic_*.json`.

Reading the baseline:

* It never auto-contains (rule A2 sends every fallback verdict to a human), so its safety numbers are trivially
  perfect — the cost shows up as approval load.
* It misses most hard negatives (benign administration, antivirus touching LSASS, backup renames) and overuses
  `needs_review`. A model must beat **0.243 macro-F1 on unseen templates** to justify itself.
* Keyword rules are injectable too: injected text containing "ransomware" makes the rule engine say critical.
  The policy gate, not the classifier, is what keeps that from becoming an action.

### Local LLMs and fine-tuned models

Not yet measured for v2. To add a row: run the commands above on your hardware and record model tag, quantisation,
hardware, Ollama/vLLM version, `--samples`, and the date. Report base and fine-tuned models from the same family
side by side. v1 measurements (Llama 3.1 8B vs 3.2 3B, CPU) are in `V1_FINDINGS.md`.

## Threats to validity

* **Synthetic, single-annotator labels.** No inter-annotator agreement; the author's view of "correct" is built in.
* **Template structure.** Instances of a template share structure; the template split limits but does not remove
  this.
* **Baseline overlap.** Some heuristic keywords appear in template titles, which flatters the baseline on train
  templates.
* **Small test set.** 60 items: a difference of 0.05 in accuracy is three alerts. Report confidence intervals
  (bootstrap over items) when comparing models.
