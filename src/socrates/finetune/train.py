"""QLoRA supervised fine-tuning for the SOCrates triage contract.

    pip install "socrates[finetune]"
    python -m socrates.finetune.train --config finetune/qlora.yaml            # GPU (Colab T4/L4/A100)
    python -m socrates.finetune.train --config finetune/qlora.yaml --smoke    # CPU pipeline check

Design choices
--------------
* **Loss on the assistant turn only.** System and user tokens are masked
  (label -100). The model learns to *produce* verdicts, not to reproduce
  prompts -- standard completion-only SFT, implemented here directly so the
  script does not depend on any one TRL version's API.
* **QLoRA** (4-bit NF4 base + LoRA adapters on all linear layers) when CUDA
  and bitsandbytes are present; plain LoRA in bf16/fp32 otherwise.
* **Same prompt format as inference** -- the dataset is built by
  ``socrates finetune build-dataset``, which calls the production prompt builder.
* **Smoke mode** builds a tiny randomly initialised Llama-architecture model and
  a locally trained BPE tokenizer, so the whole data -> masking -> LoRA ->
  save path is testable offline on CPU in about a minute. Smoke mode proves
  the pipeline runs; it says nothing about model quality.
"""
from __future__ import annotations

import argparse
import json
import math
import random
from pathlib import Path
from typing import Any

import yaml


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def encode_example(tok: Any, messages: list[dict[str, str]], max_len: int) -> dict[str, list[int]] | None:
    """Token ids + labels with everything before the assistant answer masked."""
    prompt_text = tok.apply_chat_template(messages[:-1], tokenize=False, add_generation_prompt=True)
    full_text = tok.apply_chat_template(messages, tokenize=False)
    if not full_text.startswith(prompt_text):
        raise ValueError("chat template is not prefix-stable; cannot locate the assistant turn")
    p_ids = tok(prompt_text, add_special_tokens=False)["input_ids"]
    a_ids = tok(full_text[len(prompt_text):], add_special_tokens=False)["input_ids"]
    if len(p_ids) + len(a_ids) > max_len:
        return None  # dropping is safer than truncating away the answer or the facts it cites
    return {"input_ids": p_ids + a_ids, "labels": [-100] * len(p_ids) + a_ids}


class _Collator:
    def __init__(self, pad_id: int):
        self.pad_id = pad_id

    def __call__(self, batch: list[dict[str, list[int]]]) -> dict[str, Any]:
        import torch

        n = max(len(b["input_ids"]) for b in batch)
        ids = [b["input_ids"] + [self.pad_id] * (n - len(b["input_ids"])) for b in batch]
        lab = [b["labels"] + [-100] * (n - len(b["labels"])) for b in batch]
        att = [[1] * len(b["input_ids"]) + [0] * (n - len(b["input_ids"])) for b in batch]
        return {"input_ids": torch.tensor(ids), "labels": torch.tensor(lab),
                "attention_mask": torch.tensor(att)}


def _smoke_model_and_tokenizer(texts: list[str]) -> tuple[Any, Any]:
    from tokenizers import Tokenizer, decoders, models, pre_tokenizers, trainers
    from transformers import LlamaConfig, LlamaForCausalLM, PreTrainedTokenizerFast

    bpe = Tokenizer(models.BPE(unk_token="<unk>"))
    bpe.pre_tokenizer = pre_tokenizers.ByteLevel(add_prefix_space=False)
    bpe.decoder = decoders.ByteLevel()
    bpe.train_from_iterator(texts, trainers.BpeTrainer(
        vocab_size=2000, special_tokens=["<unk>", "<s>", "</s>", "<pad>"],
        initial_alphabet=pre_tokenizers.ByteLevel.alphabet()))
    tok = PreTrainedTokenizerFast(tokenizer_object=bpe, unk_token="<unk>", bos_token="<s>",
                                  eos_token="</s>", pad_token="<pad>")
    tok.chat_template = ("{% for m in messages %}<s>{{ m['role'] }}\n{{ m['content'] }}</s>\n{% endfor %}"
                         "{% if add_generation_prompt %}<s>assistant\n{% endif %}")
    cfg = LlamaConfig(vocab_size=len(tok), hidden_size=64, intermediate_size=128, num_hidden_layers=2,
                      num_attention_heads=4, num_key_value_heads=2, max_position_embeddings=8192,
                      pad_token_id=tok.pad_token_id, bos_token_id=tok.bos_token_id,
                      eos_token_id=tok.eos_token_id)
    return LlamaForCausalLM(cfg), tok


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="QLoRA SFT for SOCrates")
    ap.add_argument("--config", default="finetune/qlora.yaml")
    ap.add_argument("--smoke", action="store_true", help="tiny random model on CPU; checks the pipeline only")
    args = ap.parse_args(argv)
    cfg = yaml.safe_load(Path(args.config).read_text())

    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import Trainer, TrainingArguments, set_seed

    set_seed(cfg.get("seed", 42))
    data_dir = Path(cfg["data_dir"])
    train_rows, val_rows = _load_jsonl(data_dir / "train.jsonl"), _load_jsonl(data_dir / "val.jsonl")
    out_dir = Path(cfg["output_dir"] + ("-smoke" if args.smoke else ""))

    if args.smoke:
        random.Random(0).shuffle(train_rows)
        train_rows, val_rows = train_rows[:24], val_rows[:6]
        model, tok = _smoke_model_and_tokenizer(
            [m["content"] for r in train_rows + val_rows for m in r["messages"]])
        target_modules: Any = ["q_proj", "k_proj", "v_proj", "o_proj"]
        quantised = False
    else:
        from transformers import AutoModelForCausalLM, AutoTokenizer

        tok = AutoTokenizer.from_pretrained(cfg["base_model"])
        if tok.pad_token is None:
            tok.pad_token = tok.eos_token
        quantised = torch.cuda.is_available() and cfg.get("load_in_4bit", True)
        # T4 / V100 (Colab free tier) have no bf16 support: use fp16 there, bf16 on Ampere and newer.
        half = torch.bfloat16 if (torch.cuda.is_available() and torch.cuda.is_bf16_supported()) else torch.float16
        kwargs: dict[str, Any] = {"dtype": half if torch.cuda.is_available() else torch.float32}
        if quantised:
            from transformers import BitsAndBytesConfig

            kwargs["quantization_config"] = BitsAndBytesConfig(
                load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=half)
            kwargs["device_map"] = "auto"
        model = AutoModelForCausalLM.from_pretrained(cfg["base_model"], **kwargs)
        if quantised:
            from peft import prepare_model_for_kbit_training

            model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
        target_modules = cfg.get("lora", {}).get("target_modules", "all-linear")

    lora = cfg.get("lora", {})
    model = get_peft_model(model, LoraConfig(
        r=lora.get("r", 16), lora_alpha=lora.get("alpha", 32), lora_dropout=lora.get("dropout", 0.05),
        target_modules=target_modules, bias="none", task_type="CAUSAL_LM"))

    max_len = cfg.get("max_seq_len", 4096)
    enc = lambda rows: [e for e in (encode_example(tok, r["messages"], max_len) for r in rows) if e]  # noqa: E731
    train_ds, val_ds = enc(train_rows), enc(val_rows)
    dropped = len(train_rows) + len(val_rows) - len(train_ds) - len(val_ds)
    trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
    total = sum(p.numel() for p in model.parameters())
    print(f"examples train={len(train_ds)} val={len(val_ds)} dropped(too long)={dropped} | "
          f"trainable params {trainable:,} / {total:,} ({100 * trainable / total:.2f}%) | 4-bit={quantised}")

    t = cfg.get("training", {})
    gpu = torch.cuda.is_available() and not args.smoke
    bf16 = gpu and torch.cuda.is_bf16_supported()
    targs = TrainingArguments(
        output_dir=str(out_dir),
        num_train_epochs=1 if args.smoke else t.get("epochs", 2),
        max_steps=6 if args.smoke else -1,
        per_device_train_batch_size=t.get("batch_size", 1),
        per_device_eval_batch_size=1,
        gradient_accumulation_steps=1 if args.smoke else t.get("grad_accum", 16),
        learning_rate=t.get("learning_rate", 2e-4),
        lr_scheduler_type=t.get("scheduler", "cosine"),
        warmup_steps=0 if args.smoke else t.get("warmup_steps", 10),
        logging_steps=1 if args.smoke else 10,
        eval_strategy="steps", eval_steps=3 if args.smoke else t.get("eval_steps", 50),
        save_strategy="no" if args.smoke else "steps", save_steps=t.get("eval_steps", 50),
        bf16=bf16, fp16=gpu and not bf16, gradient_checkpointing=quantised,
        report_to=[], seed=cfg.get("seed", 42), remove_unused_columns=False, use_cpu=args.smoke,
    )
    trainer = Trainer(model=model, args=targs, train_dataset=train_ds, eval_dataset=val_ds,
                      data_collator=_Collator(tok.pad_token_id))
    trainer.train()
    metrics = trainer.evaluate()
    out_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out_dir / "adapter")
    tok.save_pretrained(out_dir / "adapter")
    summary = {"base_model": "tiny-random-llama (smoke)" if args.smoke else cfg["base_model"],
               "train_examples": len(train_ds), "val_examples": len(val_ds), "dropped": dropped,
               "eval_loss": metrics.get("eval_loss"),
               "eval_perplexity": math.exp(metrics["eval_loss"]) if metrics.get("eval_loss") else None,
               "smoke": args.smoke}
    (out_dir / "train_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
