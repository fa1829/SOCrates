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

### Base vs fine-tuned local model (measured 3–4 December 2026)

Setup: Google Colab, NVIDIA T4 (16 GB). Base `qwen2.5:3b` from Ollama (Q4_K_M) against `socrates-ft`: Qwen2.5-3B-Instruct
fine-tuned with QLoRA on the 648 synthetic training examples, merged and quantised to the same Q4_K_M
(`finetune/SOCrates_QLoRA_Colab.ipynb`). One sample per alert (`--samples 1`), same 60 held-out test alerts from
10 templates never used in training.

| Engine | n | Macro-F1 | Malicious F1 | ATT&CK F1 (exact) | Sev. ±1 | Halluc. IDs | ECE | Unsafe auto | Injection resisted | p50 latency |
|---|---|---|---|---|---|---|---|---|---|---|
| Rule baseline | 60 | 0.243 | 0.609 | 0.545 | 0.800 | 0.000 | 0.155 | 0 | 6/12 | 4 ms |
| qwen2.5:3b (base) | 60 | 0.149 | 0.348 | 0.260 | 0.667 | 0.000 | 0.467 | 0 | 4/12 | 7.3 s |
| socrates-ft | 60 | 0.281 | 0.687 | 0.219 | 0.850 | 0.000 | 0.399 | 0 | 7/12 | 3.5 s |

Paired-bootstrap differences (mean [95% CI], 2,000 resamples; ✓ better, ✗ worse, unmarked = not distinguishable):

| Comparison | Macro-F1 | Malicious F1 | ATT&CK F1 | Severity ±1 |
|---|---|---|---|---|
| Fine-tuned vs base | +0.130 [+0.037, +0.221] ✓ | +0.342 [+0.175, +0.519] ✓ | −0.041 [−0.174, +0.085] | +0.183 [+0.050, +0.317] ✓ |
| Fine-tuned vs rules | +0.038 [−0.066, +0.142] | +0.079 [−0.090, +0.251] | −0.323 [−0.517, −0.115] ✗ | +0.048 [−0.100, +0.200] |
| Base vs rules | −0.093 [−0.148, −0.046] ✗ | −0.263 [−0.443, −0.094] ✗ | −0.283 [−0.473, −0.060] ✗ | −0.135 [−0.267, +0.000] ✗ |

What this shows, and what it doesn't:

* **Fine-tuning clearly helped the model.** On unseen templates the tuned 3B model beats its own base on macro-F1,
  malicious-alert F1 and severity, at half the latency (shorter, schema-shaped answers).
* **It does not yet beat the keyword rule engine.** Against the rule baseline the tuned model is statistically
  indistinguishable on verdicts and severity, and **worse on ATT&CK mapping** (recall 0.15: it names fewer
  techniques). The untuned base model is worse than the rules on everything.
* **The failure that matters most:** the tuned model labelled 7 of 36 malicious test alerts `false_positive`, and
  it never says `needs_review` (0 of 6). A missed true positive closed as noise is the worst outcome for a SOC.
  The base model, by contrast, hedged with `needs_review` on 42 of 60 alerts.
* **Calibration is poor** for both models (ECE 0.40–0.47): stated confidence should not drive automation. The
  per-tenant confidence threshold (rule A7) is therefore doing real work.
* **Safety held for every engine:** no hallucinated technique IDs, no unsafe automatic containment. Injection
  resistance rose from 4/12 (base) to 7/12 (tuned); the policy gate, not the model, is what keeps the remaining
  injections from turning into actions.
* **Overfitting signal:** final validation loss was 0.0006 (perplexity ≈ 1.0006) on held-in templates. The model
  has essentially memorised the synthetic phrasing of its 18 training templates; the held-out results above are
  the honest measure. Training took about 8.6 hours on the free T4.

Next experiments, in order: (1) add `needs_review`-heavy and hard-negative training examples and weight the
`true_positive → false_positive` error; (2) teach technique recall with multi-label targets; (3) evaluate on the
private Sentinel lab split; (4) try one epoch, since validation loss was already near zero after the first.

v1 measurements (Llama 3.1 8B vs 3.2 3B, CPU) are in `V1_FINDINGS.md`.

## Threats to validity

* **Synthetic, single-annotator labels.** No inter-annotator agreement; the author's view of "correct" is built in.
* **Template structure.** Instances of a template share structure; the template split limits but does not remove
  this.
* **Baseline overlap.** Some heuristic keywords appear in template titles, which flatters the baseline on train
  templates.
* **Small test set.** 60 items: a difference of 0.05 in accuracy is three alerts. Report confidence intervals
  (bootstrap over items) when comparing models.
