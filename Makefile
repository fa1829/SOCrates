.PHONY: install test lint type eval eval-llm demo serve dataset smoke-train
PY ?= python
install:      ## dev install
	$(PY) -m pip install -e ".[dev]"
test:
	$(PY) -m pytest --cov --cov-report=term-missing
lint:
	ruff check src tests && ruff format --check src tests || true
type:
	mypy src
eval:         ## rule baseline on held-out templates (no model needed)
	socrates eval --engine heuristic --split test --out reports/eval
eval-llm:     ## same harness with a local model: make eval-llm MODEL=llama3.1:8b
	socrates eval --engine llm --model $(MODEL) --split test --out reports/eval
demo:         ## the three sample sources through two MSSP tenants
	socrates triage data/sample_sentinel.json --tenant acme-finance --tenants tenants --report demo_acme.md
	socrates triage data/sample_defender.json --tenant northwind-retail --tenants tenants --report demo_northwind.md
	socrates approvals list --tenant northwind-retail --tenants tenants
serve:
	socrates serve --tenants tenants
dataset:
	socrates finetune build-dataset --out finetune/data
smoke-train: dataset  ## CPU pipeline check of the QLoRA trainer (needs .[finetune])
	$(PY) -m socrates.finetune.train --config finetune/qlora.yaml --smoke
