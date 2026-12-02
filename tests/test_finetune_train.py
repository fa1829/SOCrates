"""Loss-masking check for the SFT trainer. Needs the [finetune] extra; skipped otherwise."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("transformers")
pytest.importorskip("tokenizers")

from socrates.finetune.dataset import build_sft_dataset
from socrates.finetune.train import _smoke_model_and_tokenizer, encode_example

pytestmark = pytest.mark.finetune


def test_only_the_assistant_turn_is_trained(tmp_path):
    build_sft_dataset(tmp_path, per_template=1)
    ex = json.loads((tmp_path / "train.jsonl").read_text().splitlines()[0])
    _, tok = _smoke_model_and_tokenizer([m["content"] for m in ex["messages"]])
    enc = encode_example(tok, ex["messages"], max_len=100_000)
    trained = [t for t, lab in zip(enc["input_ids"], enc["labels"], strict=True) if lab != -100]
    assert 0 < len(trained) < len(enc["input_ids"])
    text = tok.decode(trained)
    assert '"disposition"' in text and "FACTS:" not in text, "loss must cover the verdict, not the prompt"
    assert encode_example(tok, ex["messages"], max_len=10) is None, "over-long examples are dropped"
