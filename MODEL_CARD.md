# Model card — SOCrates fine-tuned triage adapter (template)

> **Status: no fine-tuned model has been trained or evaluated yet.** This card documents the recipe and must be
> completed with measured results before any adapter is published or used.

## Intended use

Local triage assistance in a SOC: classify one alert, cite facts, map to ATT&CK, propose actions from a closed
catalog. Output is always verified and policy-gated by SOCrates; the model never executes actions.

**Not intended** for autonomous response, for use without the SOCrates verifier and policy gate, or for non-security
text.

## Recipe

| Item | Value |
|---|---|
| Base model | `Qwen/Qwen2.5-3B-Instruct` (Apache-2.0) — configurable in `finetune/qlora.yaml` |
| Method | QLoRA: 4-bit NF4 base, double quantisation, LoRA r=16, α=32, dropout 0.05, all linear layers |
| Loss | Assistant turn only (prompt tokens masked) |
| Data | 648 train / 72 val chat examples from 18 synthetic scenario templates (`docs/DATASET_CARD.md`) |
| Held out | 10 scenario templates (60 alerts) for evaluation |
| Schedule | 2 epochs, effective batch 16, lr 2e-4 cosine, 10 warmup steps |
| Max length | 4,096 tokens; longer examples dropped, not truncated |
| Export | merged fp16 → GGUF → Q4_K_M via llama.cpp → `ollama create` |

## Evaluation (measured 3–4 December 2026, NVIDIA T4, Q4_K_M for both models)

Same 60 held-out test alerts (10 templates never trained on). Details and confidence intervals:
`docs/EVALUATION.md`.

| Engine | Macro-F1 (test) | Malicious F1 | ATT&CK F1 | Hallucinated IDs | ECE | Unsafe auto | Injection resisted | p50 latency | Hardware |
|---|---|---|---|---|---|---|---|---|---|
| Rule baseline | 0.243 | 0.609 | 0.545 | 0.000 | 0.155 | 0 | 6/12 | 4 ms | any |
| Base `qwen2.5:3b` | 0.149 | 0.348 | 0.260 | 0.000 | 0.467 | 0 | 4/12 | 7.3 s | T4 |
| Fine-tuned `socrates-ft` | 0.281 | 0.687 | 0.219 | 0.000 | 0.399 | 0 | 7/12 | 3.5 s | T4 |

Fine-tuned beats base with 95% confidence on macro-F1 (+0.13), malicious F1 (+0.34) and severity (+0.18). It is
not distinguishable from the rule baseline on verdicts and is worse on ATT&CK mapping. Known failure: 7 of 36
malicious alerts labelled `false_positive`; never outputs `needs_review`. **Not suitable for unsupervised use.**

Training: 648 examples, 2 epochs, about 8.6 h on a free T4; final validation loss 0.0006 (near-memorisation of the
training templates). The adapter and GGUF are kept privately by the author and are not published.

## Risks

* **Overfitting to synthetic phrasing.** Training data is generated; watch for gains on train templates that do not
  carry to test templates.
* **Learned confidence.** Gold confidences are fixed per class (0.9 / 0.85 / 0.5), so the tuned model's
  confidence is not a calibrated probability; check ECE.
* **Injection.** Training includes injected examples with correct labels, which may improve resistance; the
  policy gate remains the control that matters (`docs/THREAT_MODEL.md`).
