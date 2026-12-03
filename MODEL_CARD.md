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

## Evaluation (to be completed)

Run `socrates eval --split test` for: rule baseline, base model, fine-tuned model — same quantisation and hardware.

| Engine | Macro-F1 (test) | Malicious F1 | ATT&CK F1 | Hallucinated IDs | ECE | Unsafe auto | Injection resisted | p50 latency | Hardware |
|---|---|---|---|---|---|---|---|---|---|
| Rule baseline | 0.243 | 0.609 | 0.545 | 0.000 | 0.155 | 0 | 6/12 | 2 ms | any |
| Base model | — | — | — | — | — | — | — | — | — |
| Fine-tuned | — | — | — | — | — | — | — | — | — |

## Risks

* **Overfitting to synthetic phrasing.** Training data is generated; watch for gains on train templates that do not
  carry to test templates.
* **Learned confidence.** Gold confidences are fixed per class (0.9 / 0.85 / 0.5), so the tuned model's
  confidence is not a calibrated probability; check ECE.
* **Injection.** Training includes injected examples with correct labels, which may improve resistance; the
  policy gate remains the control that matters (`docs/THREAT_MODEL.md`).
