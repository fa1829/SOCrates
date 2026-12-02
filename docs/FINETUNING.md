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

Open `finetune/SOCrates_QLoRA_Colab.ipynb` in Colab or Kaggle (a T4 is enough for a 3B model in 4-bit), or:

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

Compare on the **test split only**, with the same quantisation and hardware. Look beyond accuracy:
hallucinated-technique rate, grounded-evidence ratio, ECE, injection resistance, unsafe auto-containment.
Fill in `MODEL_CARD.md` with the results, including the ones that did not improve.

## Ideas worth testing next

* **Preference tuning** (DPO) with pairs where the rejected answer obeys an injection or cites a non-existent fact.
* **Distillation**: label a larger pool with a stronger local model, filter by verifier + agreement, train the 3B
  model on the survivors.
* **Abstention**: reward `needs_review` when facts are insufficient, and measure selective accuracy (accuracy vs
  coverage) instead of plain accuracy.
