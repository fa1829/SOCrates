# Architecture

## Pipeline for one tenant

1. **Normalise** (`ingest.py`). Each product's format becomes an `Alert` with typed `Entity` objects (user, host,
   IP, domain, URL, file hash, process, mailbox, cloud app). Product technique tags become `technique_hints`.
   The original record is kept in `Alert.raw` and never prompted.
2. **Correlate** (`correlate.py`). Alerts sharing a specific entity within 2 hours are linked; connected
   components become incidents. Entities present in more than half the batch (resolvers, proxies) are treated
   as hubs and not linked on. Tenants are never mixed.
3. **Pseudonymise** (`privacy.py`). Every entity value becomes `KIND_<8 hex>` via HMAC-SHA256 with the tenant's
   key; IPs keep `INT`/`EXT`; secrets are redacted; file hashes stay visible for threat-intel matching.
4. **Retrieve** (`retrieval.py`). BM25 over knowledge-base sections and every live ATT&CK technique (name,
   description, MITRE detection strategy). Two slots are reserved for playbook knowledge so the model sees policy,
   not only definitions. Product technique hints are always included. With `SOCRATES_EMBEDDINGS=1` and
   `sentence-transformers` installed, dense retrieval is fused with BM25 by reciprocal rank fusion (k = 60).
5. **Prompt** (`prompts.py`). Numbered facts inside a `<telemetry>` fence, entity refs for action targets, the
   tenant's allowed actions, retrieved knowledge. The same builder produces fine-tuning data.
6. **Generate** (`llm.py`). JSON-Schema-constrained decoding, temperature 0, fixed seed. Optional
   self-consistency: *n* samples at temperature 0.5, majority disposition, agreement recorded.
7. **Verify** (`verifier.py`). Repairs what can be repaired (drops invalid technique IDs, bad fact references,
   disallowed or mistargeted actions); rejects verdicts with no grounded evidence.
8. **Fall back** (`heuristic.py`). On any provider error, parse failure or blocking verification issue, the
   deterministic analyst produces the verdict, which goes through the same verifier and is labelled.
9. **Rehydrate**. Tokens in summary, evidence and reasoning are mapped back to real values for the analyst.
10. **Plan** (`soar/playbooks.py`). Matching YAML playbooks produce actions against selected entities; verified
    model proposals are added with `origin: model`.
11. **Decide** (`soar/policy.py`). Deny / require approval / auto, with reasons, per action.
12. **Act** (`soar/engine.py`, `soar/connectors.py`). Auto actions run through the tenant's connector (simulate
    by default); others wait in the approval queue. Time-boxed actions get a scheduled rollback.
13. **Record** (`audit.py`, `metrics.py`, `sla.py`). Audit chain, Prometheus counters, SLA deadlines from
    detection time.

## Why these choices

| Choice | Alternative considered | Reason |
|---|---|---|
| Facts with IDs, evidence must cite them | Free-text evidence | Citations can be checked mechanically; free text cannot |
| Closed action catalog | Let the model write commands | Bounded blast radius; each action has a known rollback |
| Deterministic policy after the model | Ask the model whether action is safe | The thing being protected against is the model being wrong or manipulated |
| BM25 default, dense optional | Embeddings only | Deterministic, dependency-free, strong on exact security vocabulary (technique names, error codes) |
| Pseudonymise before retrieval too | Mask only the prompt | Dense retrieval may one day call a separate service; keep the invariant everywhere |
| JSON files + hash chain for state | A database | Zero-ops for a single-node deployment; the interfaces (`_JsonStore`, `AuditLog`) are small enough to swap |
| One codebase for CLI, API, evaluation, fine-tuning data | Separate scripts | Evaluation and training must see exactly what production sees |

## Policy rules

| Rule | Decision | Condition |
|---|---|---|
| D1 | deny | action not in tenant `allowed_actions` |
| D2 | deny | unknown action or no target of the right kind |
| D3 | deny | containment on a verdict other than `true_positive` |
| A1 | approval | proposed by the model |
| A2 | approval | verdict from fallback or failed verification |
| A3 | approval | target is a critical asset or privileged user |
| A4 | approval | blocking an internal IP |
| A5 | approval | self-consistency below `min_agreement` |
| A6 | approval | product severity below medium but verdict escalated it |
| A7 | approval | no auto-approve rule, or severity / confidence below it |
| A8 | approval | circuit breaker: auto executions of this action in the last hour at `max_per_hour` |
| — | auto | low-risk notification/ticket actions, or all checks passed |

## Scaling notes

Triage is per alert and stateless apart from correlation, so it parallelises across tenants and alerts. On CPU an
8B model takes about 100 s per alert (v1 measurement); production volumes need GPU serving (vLLM, llama.cpp with
CUDA) or a smaller fine-tuned model. The rule engine can pre-filter obvious benign/noise alerts so the model only
sees the ambiguous middle — measure that trade-off with the harness before adopting it.
