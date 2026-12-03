# Threat model

SOCrates sits between attacker-influenced telemetry and response actions on client infrastructure. That makes it
both a security tool and an attack surface. This document lists what it defends against, how, what is tested,
and what remains.

## Assets

| Asset | Why it matters |
|---|---|
| Client environments (hosts, identities, network) | SOAR actions change them; a wrong isolation is an outage |
| Client telemetry and identities | Confidential; contractual and privacy obligations |
| Verdict and action history | Evidence for incident review, client reporting, disputes |
| Tenant configuration (response authority) | Defines what may happen without a human |

## Trust boundaries

1. **Telemetry → prompt.** Alert titles, descriptions, command lines and user-agents are attacker-controllable.
2. **Model → system.** Model output is untrusted until verified.
3. **System → client infrastructure.** Only the policy gate decides; connectors run with per-tenant credentials.
4. **Caller → API.** Tenants authenticate with their own key; analysts identify themselves for approvals.
5. **Tenant ↔ tenant.** No data, keys, state or correlation may cross.

## Threats and controls (STRIDE + OWASP LLM Top 10 2025)

| # | Threat | Category | Controls | Tested in |
|---|---|---|---|---|
| T1 | Prompt injection in alert text makes the model misclassify or propose harmful actions | OWASP LLM01 | Telemetry fenced and declared untrusted; fence tags neutralised; model cannot execute; model-proposed containment always needs a human (A1); escalation cap (A6); critical assets (A3) | `test_adversarial.py`, `test_fence_cannot_be_closed_from_alert_text` |
| T2 | Model output used without validation | LLM05 (improper output handling) | Decode-time JSON Schema; Pydantic validation; verifier checks ATT&CK IDs, fact references, action catalog and targets | `test_correlate_verify_agent.py` |
| T3 | Model takes or triggers excessive actions | LLM06 (excessive agency) | Closed action catalog; per-tenant allow-list; deterministic policy D1–D3/A1–A8; circuit breaker; simulate mode default; TTL rollback | `test_soar.py::test_policy_rules`, `test_circuit_breaker` |
| T4 | Client data sent to a third-party model | LLM02 (sensitive information disclosure) | Local inference; non-local endpoints refused unless `SOCRATES_ALLOW_REMOTE_LLM=1`; HMAC pseudonyms; secret redaction | `test_remote_llm_endpoints_are_refused_by_default`, `test_no_raw_identifier_reaches_any_prompt` (property check over all 168 items) |
| T5 | Hallucinated ATT&CK techniques mislead analysts or trigger playbooks | LLM09 (misinformation) | Every ID checked against MITRE's catalog; retired IDs flagged; metric `hallucinated_technique_rate` | `test_verifier_removes_hallucinated_and_retired_techniques` |
| T6 | Cross-tenant leakage | Information disclosure | Per-tenant keys, state directories, audit chains; correlation tenant wall; API routes never take a tenant ID | `test_tenant_wall`, `test_auth_is_required_and_tenants_are_isolated` |
| T7 | Approval forged or self-approved | Spoofing / elevation | Analyst identity required; system identity cannot approve; same analyst cannot approve twice; two-person rule for high-risk actions; approval TTL | `test_model_actions_wait_for_a_human_then_execute`, `test_two_person_rule_for_high_risk`, `test_reject_and_expiry` |
| T8 | Audit history altered | Tampering / repudiation | SHA-256 hash chain with sequence numbers; `verify` returns first bad entry | `test_audit_chain_detects_edit_delete_and_reorder` |
| T9 | Injection into connector requests (path / query smuggling via entity values) | Tampering | UPNs percent-encoded; indicator values sent as JSON fields, never in URLs | `test_graph_escapes_user_principal_name` |
| T10 | Stored XSS in the analyst console via alert text | Tampering | Console renders server data with `textContent` only | `test_console_is_served_and_escapes_untrusted_text` |
| T11 | Metrics endpoint leaks client data | Information disclosure | Labels carry tenant ID and categorical values only | `test_metrics_never_contain_entity_values` |
| T12 | Approval fatigue: dozens of identical requests until someone clicks yes | Social / process | Duplicate containment per target collapsed for 24 h | `test_duplicate_containment_is_collapsed` |
| T13 | Poisoned fine-tuning data teaches unsafe behaviour | LLM04 (data and model poisoning) | SFT built only from the committed generator; leak assertions; test templates excluded; tuned model still behind the same verifier and policy | `test_sft_dataset_excludes_test_templates_and_is_valid` |

## Residual risks

**R1 — Pre-authorised automation on a manipulated verdict.** If the *product* rates an alert high or critical,
the target is not a listed critical asset, the verdict passes verification, and the tenant pre-authorised
automatic isolation at that severity and confidence, then a model manipulated by injected text can trigger a
**playbook** isolation. This is tested (`test_residual_risk_is_documented_not_hidden`) so any change in behaviour
is visible. Mitigations are tenant-side: keep critical-asset and privileged-user lists complete, set high
auto-approval thresholds, keep circuit breakers low, start in `simulate` mode, and consider requiring
self-consistency (`--samples 3`, `min_agreement`) for tenants with automatic isolation.

**R2 — Hash chain without an external anchor.** Someone with write access to the state directory *and* the code
can rewrite the whole chain consistently. Publish `AuditLog.head()` to storage you do not control (WORM bucket,
SIEM, signed checkpoint) on a schedule.

**R3 — Pseudonyms are not anonymity.** Timing and context can identify people. The model is local; this layer
limits what the model and its logs contain, not what an insider with the vault could learn.

**R4 — Connector credentials.** Tenant YAML holds only *names* of environment variables; secrets live in the
process environment. Use a secrets manager and least-privilege app registrations (permissions in `MSSP.md`).

**R5 — Untested live connectors.** Defender and Graph connectors follow the documented API shapes but have not
been run against a live tenant by the author.

## Out of scope

Compromise of the host running SOCrates, the Ollama server, or the SIEM itself; denial of service against the
API (put it behind a reverse proxy with rate limits); model weights supply chain (pull models from sources you
trust and pin digests).
