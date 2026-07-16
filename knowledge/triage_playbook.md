# Severity calibration
- critical: confirmed compromise or active C2/exfiltration from an internal host.
- high: exploit attempts against exposed services, or campaign-level activity
  (3+ correlated alerts from one source).
- medium: single suspicious event with plausible malicious intent.
- low / informational: policy violations, known scanners, misconfig noise.

# False-positive heuristics
- "policy" category alerts (e.g., cleartext protocols, cert warnings) are
  usually compliance noise, not attacks -- verdict false_positive unless paired
  with attack-pattern alerts from the same source.
- Internal-to-internal vulnerability scanner traffic from known IPs is expected.

# Escalation rules
- Any true_positive with confidence >= 0.8 and severity high/critical: open an
  incident and notify Tier 2.
- needs_review verdicts must never be auto-closed.

# Action safety policy
- Recommended actions must be reversible and least-privilege (block one IP,
  not a subnet; isolate one host, not a VLAN).
- No action is executed without explicit human approval (OWASP LLM08:
  Excessive Agency mitigation).
