# Security policy

Please report vulnerabilities privately via GitHub's "Report a vulnerability" (Security tab) rather than a public
issue. Include steps to reproduce and the commit you tested.

In scope: anything that lets alert content, a model, or an API caller cause an action the tenant's policy should
have blocked; cross-tenant data access; audit-chain bypass; leakage of raw identities to a model or the metrics
endpoint. The design and known residual risks are in `docs/THREAT_MODEL.md`.

Never test connectors against a tenant you are not authorised to operate.
