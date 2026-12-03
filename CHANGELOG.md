# Changelog

## 2.1.0 — 2026-12-03

- **Triage workbench** (`/`): scenario picker, KPIs, eight-stage pipeline view, raw-vs-model side-by-side,
  safety-gate decisions with rule explanations, approvals panel, strict CSP, all untrusted text via `textContent`.
- **`socrates demo`**: local-only launcher with the example tenants, fresh state, simulate mode and one-time keys
  passed in the URL fragment.
- **Analyst drafts** (`products.py`): client brief, hunt hypotheses with Sentinel/Defender KQL, TLP:AMBER IOC
  package that withholds internal addresses, and warnings when alert text addresses the AI. Template-based, not
  model-written.
- **Privacy fix:** short host names (`WS-JDOE-01`) and user local parts (`jdoe`) in free text are now masked as
  their entity's token. Found with the workbench's side-by-side view; regression test added.
- Verdicts record `model_facts`, the exact pseudonymised facts the model was given.

## 2.0.0 — 2026-12-02

MSSP edition: multi-source ingest, multi-tenancy, privacy gateway, verified grounding, personal SOAR, evaluation
harness and fine-tuning pipeline. See the "What changed since v1" table in the README.

- Ingest Microsoft Sentinel `SecurityAlert`, Defender XDR `alerts_v2` and Suricata into one entity model.
- Entity-graph correlation with time window, hub suppression and tenant wall.
- HMAC-SHA256 pseudonymisation per tenant, internal/external IP bit, secret redaction, rehydration.
- ATT&CK catalog built from MITRE's STIX bundle including detection strategies; retired IDs tracked.
- BM25 retrieval over playbooks + ATT&CK; optional dense retrieval with reciprocal rank fusion.
- JSON-Schema-constrained generation (Ollama, OpenAI-compatible servers); local-endpoint guard.
- Verifier for technique IDs, fact citations, actions and targets; labelled deterministic fallback.
- Self-consistency sampling with agreement-gated automation.
- SOAR: closed action catalog, YAML playbooks, policy rules D1–D3/A1–A8, simulate/live connectors (mock,
  Defender for Endpoint, Microsoft Graph, signed webhook), approvals with two-person rule, TTL rollback,
  duplicate suppression.
- Per-tenant hash-chained audit log; SLA clock; Prometheus metrics; FastAPI with per-tenant keys; analyst console.
- 168-item labelled set split by template; metrics for quality, trust and safety; committed rule baseline.
- Real-data workflow: Sentinel CSV export ingest, `socrates label` (resumable, split by alert type),
  `socrates eval --dataset`, `finetune build-dataset --extra` (train split only).
- `socrates compare`: paired-bootstrap 95% confidence intervals between evaluation runs.
- Colab notebook trains, converts, serves base and fine-tuned models with Ollama and prints the comparison;
  fp16 fallback for GPUs without bf16 (Colab T4).
- QLoRA SFT dataset builder, trainer (assistant-only loss, CPU smoke mode), export to GGUF/Ollama, Colab notebook.
- Fixed during development: prompt fence could be closed from alert text; retrieval query leaked unmasked category
  text; IETF documentation ranges were treated as internal addresses.

## 1.0.0 — 2026-07

Suricata-only explainable triage agent with keyword RAG, Ollama, rule fallback, human approval and audit chain.
