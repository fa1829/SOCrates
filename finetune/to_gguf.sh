#!/usr/bin/env bash
# Convert a merged HF model to GGUF and quantise to Q4_K_M with llama.cpp.
# Usage: bash finetune/to_gguf.sh finetune/out/socrates-qwen2.5-3b/merged
set -euo pipefail
MERGED="${1:?path to merged model}"
OUT="$(dirname "$MERGED")"
if [ ! -d llama.cpp ]; then
  git clone --depth 1 https://github.com/ggml-org/llama.cpp
  # Only the gguf writer: the full requirements file swaps Colab's CUDA torch for a CPU build.
  pip install -q ./llama.cpp/gguf-py sentencepiece
fi
if [ ! -x llama.cpp/build/bin/llama-quantize ]; then
  cmake -S llama.cpp -B llama.cpp/build -DGGML_CUDA=OFF -DLLAMA_CURL=OFF >/dev/null
  # Two jobs: an unbounded -j is OOM-killed on Colab's ~12 GB RAM.
  cmake --build llama.cpp/build --target llama-quantize -j 2
fi
python llama.cpp/convert_hf_to_gguf.py "$MERGED" --outtype f16 --outfile "$OUT/socrates-f16.gguf"
llama.cpp/build/bin/llama-quantize "$OUT/socrates-f16.gguf" "$OUT/socrates-q4_k_m.gguf" Q4_K_M
echo "GGUF ready: $OUT/socrates-q4_k_m.gguf  ->  (cd $OUT && ollama create socrates-ft -f Modelfile)"
