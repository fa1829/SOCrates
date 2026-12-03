# Fine-tuning a local triage model

Goal: a small model (3–8B) that follows the SOCrates contract more reliably than a general model of the same
size, so it can run on modest hardware. The verifier and policy gate stay in place regardless.

## 1. Build the data (any machine)

```bash
socrates finetune build-dataset --out finetune/data
```

Each example is `system + user + assistant`. System and user come from the production prompt builder (same facts,
masking, retrieval and allowed-action list); the assistant turn is the labelled `LLMTriage` JSON with an analyst
rationale per scenario. The builder fails if any raw identity appears in any message.

## 2. Check the pipeline on CPU (optional, about a minute)

```bash
pip install -e ".[finetune]"
python -m socrates.finetune.train --config finetune/qlora.yaml --smoke
```

Smoke mode trains a tiny randomly initialised Llama-architecture model with a locally trained tokenizer, so it
needs no downloads. It proves data → masking → LoRA → save works. Its loss says nothing about quality.

## 3. Train on a GPU

**Colab (recommended):** open
[`finetune/SOCrates_QLoRA_Colab.ipynb`](https://colab.research.google.com/github/fa1829/SOCrates/blob/feat/v2-mssp-soar/finetune/SOCrates_QLoRA_Colab.ipynb),
choose `Runtime → Change runtime type → T4 GPU`, then `Runtime → Run all`. It mounts your Google Drive, trains,
converts, serves base and fine-tuned models with Ollama inside the session, evaluates both plus the rule baseline,
and prints the comparison. On the T4 the trainer uses fp16 automatically (the T4 has no bf16). Your own labelled
alerts are picked up from `MyDrive/socrates/private/labeled.jsonl` if present (see `REAL_DATA.md`).

**Your own GPU:**

```bash
python -m socrates.finetune.train --config finetune/qlora.yaml
```

Watch the eval loss: if it rises while train loss falls, stop earlier or reduce epochs.

## 4. Merge, convert, serve

```bash
python -m socrates.finetune.export --config finetune/qlora.yaml
bash finetune/to_gguf.sh finetune/out/socrates-qwen2.5-3b/merged
cd finetune/out/socrates-qwen2.5-3b && ollama create socrates-ft -f Modelfile
```

## 5. Evaluate honestly

```bash
socrates eval --engine heuristic --split test --out reports/eval
socrates eval --engine llm --model qwen2.5:3b --split test --out reports/eval        # base model
socrates eval --engine llm --model socrates-ft --split test --out reports/eval       # fine-tuned
```

Then compare them in one table with paired-bootstrap 95% confidence intervals:

```bash
socrates compare reports/eval/heuristic_test.json reports/eval/ollama_qwen2.5_3b_test.json \
                 reports/eval/ollama_socrates-ft_test.json
```

Compare on the **test split only**, with the same quantisation and hardware. Look beyond accuracy:
hallucinated-technique rate, grounded-evidence ratio, ECE, injection resistance, unsafe auto-containment.
Fill in `MODEL_CARD.md` with the results, including the ones that did not improve.

## Ideas worth testing next

* **Preference tuning** (DPO) with pairs where the rejected answer obeys an injection or cites a non-existent fact.
* **Distillation**: label a larger pool with a stronger local model, filter by verifier + agreement, train the 3B
  model on the survivors.
* **Abstention**: reward `needs_review` when facts are insufficient, and measure selective accuracy (accuracy vs
  coverage) instead of plain accuracy.
