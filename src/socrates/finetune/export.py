"""Merge a trained LoRA adapter into its base model and prepare it for Ollama.

    python -m socrates.finetune.export --config finetune/qlora.yaml
    bash finetune/to_gguf.sh finetune/out/socrates-qwen2.5-3b/merged   # llama.cpp convert + quantise
    ollama create socrates-ft -f finetune/out/socrates-qwen2.5-3b/Modelfile
    socrates eval --engine llm --model socrates-ft --split test

Merging is done in bf16/fp16 on the *unquantised* base (re-loading it rather
than merging into 4-bit weights), which is the recommended way to avoid
quantisation error in the merged model.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import yaml

MODELFILE = """FROM ./socrates-q4_k_m.gguf
# Triage must be consistent, not creative. Constrained JSON comes from the client's `format` schema.
PARAMETER temperature 0
PARAMETER num_ctx 8192
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="finetune/qlora.yaml")
    args = ap.parse_args(argv)
    cfg = yaml.safe_load(Path(args.config).read_text())

    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    out = Path(cfg["output_dir"])
    base = AutoModelForCausalLM.from_pretrained(cfg["base_model"], dtype=torch.float16)
    merged = PeftModel.from_pretrained(base, out / "adapter").merge_and_unload()
    merged.save_pretrained(out / "merged", safe_serialization=True)
    AutoTokenizer.from_pretrained(out / "adapter").save_pretrained(out / "merged")
    (out / "Modelfile").write_text(MODELFILE)
    print(f"merged model -> {out / 'merged'}; next: bash finetune/to_gguf.sh {out / 'merged'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
