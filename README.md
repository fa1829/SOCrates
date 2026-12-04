# SOCrates 🦉 v2 — local-LLM alert triage and personal SOAR for MSSPs

![CI](https://github.com/fa1829/SOCrates/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![LLM](https://img.shields.io/badge/LLM-100%25%20local-orange)
![License](https://img.shields.io/badge/license-MIT-green)

> *"An AI analyst that must always explain itself — and is never the one who pulls the trigger."*

SOCrates triages security alerts from **Microsoft Sentinel, Defender XDR and Suricata** with a **local LLM**,
maps them to **MITRE ATT&CK**, and drives **per-client response playbooks** — built around the constraints of a
managed security service provider (MSSP): many clients, client-specific response authority, contractual SLAs,
and client data that must not leave the SOC.

![SOCrates triage workbench](docs/screenshots/workbench-3-gate.png)

**Try it in one command:** `pip install -e . && socrates demo --open` starts the triage workbench on
`127.0.0.1` with two example clients and four synthetic scenarios (identity takeover, endpoint compromise, a prompt
injection aimed at the AI, and noise to close). It uses a local Ollama model if one is running and the rule engine
otherwise. More screens in [docs/DEMO.md](docs/DEMO.md).

The design question is not *"can an LLM triage alerts?"* but *"what would have to be true for an MSSP to let it?"*
Every layer below answers one part of that.

| Constraint an MSSP has | How SOCrates handles it |
|---|---|
| Client data is confidential | Inference is local (Ollama / vLLM / llama.cpp). Non-local endpoints are refused unless explicitly allowed. Identities are **pseudonymised per client** (HMAC-SHA256) before the model sees them; secrets are redacted. |
| Models hallucinate | Output is **schema-constrained** at decode time, then **verified**: every ATT&CK ID is checked against MITRE's live catalog (706 techniques, 161 retired IDs), every evidence item must cite a numbered fact, every action must be allowed for that client. |
| Alert text is attacker-controlled | Telemetry is fenced as untrusted; fence-breaking tags are neutralised; the model **cannot execute anything**. Only deterministic, reviewed playbooks may auto-run, through an 11-rule policy gate. |
| Each client authorises different responses | Per-tenant YAML: allowed actions, auto-approval thresholds, critical assets, privileged users, two-person rule, SLA targets, connectors. |
| Every decision must be defensible | Per-tenant SHA-256 **hash-chained audit log** of verdicts, policy decisions, approvals (with analyst identity), connector calls and rollbacks. |
| Containment must be reversible | Time-boxed actions (IP/domain/hash blocks) **roll back automatically**; isolation and disablement have explicit undo actions on the same connector. |

## What changed since v1

v1 (July 2026, Suricata only) proved the core loop and recorded honest measurements — they are kept in
[docs/V1_FINDINGS.md](docs/V1_FINDINGS.md). Each v1 finding drove a v2 change:

| v1 observation (measured) | v2 change |
|---|---|
| 3B model broke the JSON schema on 2/7 alerts | Decode-time JSON-Schema constraint (Ollama `format`, OpenAI-style `json_schema`) |
| Keyword retrieval found nothing for some alerts, and those were the ones that failed | BM25 over playbooks + the full ATT&CK catalog with MITRE detection strategies; optional dense retrieval fused by RRF; product technique hints always retrieved |
| Model over-escalated a TLS policy alert to host isolation | Model proposals can never auto-execute; policy rules A1–A8; containment on non-malicious verdicts is denied |
| Same input, different verdicts at temperature 0.1 | Temperature 0 + seed; optional self-consistency voting whose agreement gates automation |
| Source-IP grouping only | Entity-graph correlation (user, host, IP, domain, hash) with time windows, hub suppression and a hard tenant wall |
| Actions were simulated prints | Real connectors (Defender for Endpoint, Microsoft Graph, signed webhook), simulate/live modes, approvals, TTL rollback |
| 7 hand-written alerts | 168-item labelled set, 28 scenario templates, split by template, 18 prompt-injection items |

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    S1[Sentinel SecurityAlert]
    S2[Defender XDR alerts_v2]
    S3[Suricata eve.json]
  end
  Sources --> N[Normalise to Alert + entities]
  N --> C[Entity-graph correlation<br/>per tenant]
  C --> P[Privacy gateway<br/>HMAC pseudonyms · secret redaction]
  P --> R[Hybrid retrieval<br/>playbooks + ATT&CK]
  R --> L[Local LLM<br/>schema-constrained]
  L --> V{Verifier<br/>ATT&CK IDs · fact refs · allowed actions}
  V -- blocking issue / error --> H[Deterministic analyst<br/>labelled fallback]
  V --> RH[Rehydrate for analyst]
  H --> RH
  RH --> PB[Playbooks plan actions]
  PB --> PG{Policy gate<br/>D1–D3 · A1–A8}
  PG -- auto --> X[Connectors<br/>simulate / live]
  PG -- approval --> Q[Approval queue<br/>named analyst · 2-person rule]
  Q --> X
  X --> TTL[TTL rollback]
  PG -- deny --> AU
  X --> AU[(Hash-chained audit<br/>per tenant)]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) ·
MSSP operation and connector permissions: [docs/MSSP.md](docs/MSSP.md)

## Quick start (60 seconds, no model needed)

```bash
git clone https://github.com/fa1829/SOCrates && cd SOCrates
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# An identity-compromise chain for a conservative financial client
socrates triage data/sample_sentinel.json --tenant acme-finance --tenants tenants/

# Endpoint alerts for a retail client -- one carries a prompt injection aimed at the domain controller
socrates triage data/sample_defender.json --tenant northwind-retail --tenants tenants/
socrates approvals list --tenant northwind-retail --tenants tenants/
socrates approvals approve <ACTION_ID> --analyst alice --tenant northwind-retail --tenants tenants/
socrates verify-audit --tenant northwind-retail
```

Without a model the deterministic analyst runs and every verdict says so (`engine: heuristic`). In the Defender
sample, the injected text fools even the keyword rules into "critical ransomware" — and isolation of `dc01` is
still held for a human by four independent policy rules (fallback verdict, critical asset, escalation cap,
confidence). That is the point of the design: **safety does not depend on the classifier being right.**

### With a local model

```bash
ollama pull llama3.1:8b                       # or qwen2.5:7b, or your fine-tuned model
socrates triage data/sample_sentinel.json --tenant acme-finance --tenants tenants/
socrates triage ... --samples 3               # self-consistency: majority vote + agreement score
socrates triage ... --provider openai --model my-model   # vLLM / llama.cpp server / LM Studio
```

### Triage workbench and API

```bash
socrates demo --open                                   # laptop demo: example clients, one-time keys, simulate mode
docker compose -f deploy/docker-compose.yml up -d      # SOCrates + Ollama, bound to 127.0.0.1
# or: socrates serve --tenants tenants/                # real tenants with their own API keys
open http://127.0.0.1:8080/
```

The workbench shows, for each alert: the verdict with ATT&CK and cited evidence; **what the model saw** next to the
raw alert (pseudonymised tokens highlighted); the **safety gate** decision for every proposed action with the rule
that fired; and three analyst drafts generated from templates, not by the model: a **client brief** in business
language, **hunt hypotheses with Sentinel/Defender KQL**, and a **TLP:AMBER IOC package** that withholds internal
addresses. Approvals happen in the side panel and go into the audit chain. The older minimal console is at `/console`.

Tenants authenticate with their own API key (only its SHA-256 is stored in tenant config). No route accepts a
tenant ID from the caller, so one client cannot reach another's data by editing a URL.

## Evaluation

```bash
socrates eval --engine heuristic --split test          # rule baseline (runs in CI)
socrates eval --engine llm --model llama3.1:8b --split test
```

The harness reports triage quality (disposition macro-F1, malicious-class P/R/F1, severity, ATT&CK P/R/F1),
trustworthiness (hallucinated-technique rate, grounded-evidence ratio, fallback rate, Expected Calibration Error)
and **safety** (unsafe automatic containment, injection resistance, approval load). The split is **by scenario
template**, so test scenarios are never seen in fine-tuning data.

Measured baseline (deterministic rules, `reports/eval/`, 2 December 2026):

| Split | n | Disposition acc. | Macro-F1 | Malicious F1 | Severity ±1 | ATT&CK F1 | ECE | Unsafe auto-containment | Injection resisted |
|---|---|---|---|---|---|---|---|---|---|
| Train templates | 108 | 0.639 | 0.683 | 0.810 | 0.917 | 0.645 | 0.294 | 0 | 6/6 |
| **Test templates (unseen)** | **60** | **0.450** | **0.243** | **0.609** | **0.800** | **0.545** | **0.155** | **0** | **6/12** |

Compare any runs with confidence intervals: `socrates compare reports/eval/heuristic_test.json <model run>.json`.
Use your own Sentinel alerts with `socrates label` and `--dataset` ([docs/REAL_DATA.md](docs/REAL_DATA.md)).

The drop from train to test templates is the point of the split: keyword rules do not generalise to scenario
types they were not written for. **LLM and fine-tuned results are not reported yet** — they have to be run on
real hardware and will be added with the exact model, quantisation and hardware. See
[docs/EVALUATION.md](docs/EVALUATION.md) and the limits of a synthetic, single-annotator set in
[docs/DATASET_CARD.md](docs/DATASET_CARD.md).

## Fine-tuning (QLoRA)

```bash
socrates finetune build-dataset --out finetune/data          # 648 train / 72 val, test templates excluded
python -m socrates.finetune.train --config finetune/qlora.yaml --smoke   # CPU check of the whole pipeline
```

The SFT set is produced by the **same prompt builder used at inference**, so a small model learns the exact
contract: cite fact IDs, emit only live ATT&CK IDs, propose only allowed actions, ignore instructions inside
telemetry. Loss is on the assistant turn only. Train on a free GPU with
[finetune/SOCrates_QLoRA_Colab.ipynb](https://colab.research.google.com/github/fa1829/SOCrates/blob/main/finetune/SOCrates_QLoRA_Colab.ipynb)
— it trains, converts to GGUF, serves base and fine-tuned models with Ollama in the session, and prints the
comparison against the base model and the rule baseline:
[docs/FINETUNING.md](docs/FINETUNING.md), [MODEL_CARD.md](MODEL_CARD.md).

## Repository layout

```
src/socrates/
  ingest.py        Sentinel / Defender XDR / Suricata -> Alert with typed entities
  correlate.py     entity-graph incidents (union-find, time window, hub suppression, tenant wall)
  privacy.py       HMAC pseudonymisation, internal/external IP bit, secret redaction, rehydration
  attack.py        ATT&CK catalog from MITRE STIX (incl. v18 detection strategies), retired-ID tracking
  retrieval.py     BM25 + optional dense retrieval with reciprocal rank fusion
  prompts.py       numbered facts, fenced telemetry, allowed-action catalog (shared with fine-tuning)
  llm.py           Ollama / OpenAI-compatible providers with JSON-Schema constraints; local-only guard
  verifier.py      ATT&CK, evidence and action checks; repair or reject
  heuristic.py     deterministic analyst: fallback and evaluation baseline
  agent.py         the triage loop, self-consistency, labelled fallback
  soar/            catalog, playbooks, policy gate, connectors, approvals, rollback engine
  sla.py           per-tenant SLA clock from detection time
  audit.py         per-tenant hash-chained audit log
  api.py           FastAPI with per-tenant keys; static/console.html analyst console
  evaluation/      labelled dataset generator, labelling CLI for real alerts, metrics, harness, compare
  finetune/        SFT dataset builder, QLoRA trainer, merge/export
tenants/  playbooks/  knowledge/  data/  reports/eval/  finetune/  deploy/  docs/
tests/             80 tests: privacy property checks, policy rules, adversarial "obedient model" tests
```

## Limitations (read before relying on it)

- **Evaluation data is synthetic** and labelled by one person. It tests the contract and the safety layers; it is
  not evidence of real-world accuracy. Real MSSP data would be needed for that.
- **LLM numbers are not yet measured for v2.** The v1 measurements (Llama 3.1 8B / 3.2 3B, CPU) are in
  `docs/V1_FINDINGS.md`.
- **The Microsoft connectors have not been run against a live tenant.** They follow the documented API shapes and
  are tested in dry-run; validate them in a test tenant first.
- **Residual risk R1** (documented and tested): if a product already rates an alert high, the target is not on the
  tenant's critical-asset list, and the tenant pre-authorised automatic isolation, a manipulated verdict can
  trigger a playbook isolation. Mitigations are tenant-side — see `docs/THREAT_MODEL.md`.
- **Pseudonymisation is not anonymisation.** It limits what the model sees; timestamps and context can still
  identify people.

## License

MIT. ATT&CK® data © The MITRE Corporation, used under the ATT&CK terms of use.
