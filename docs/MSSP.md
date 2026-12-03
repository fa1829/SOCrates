# Running SOCrates for multiple clients

## Onboarding a client

1. Copy `tenants/acme-finance.yaml` to `tenants/<client-id>.yaml` and agree its **response authority** with the
   client in writing (their runbook): `allowed_actions`, `auto_approve` thresholds, `critical_assets`,
   `privileged_users`, `two_person_rule`, SLA targets, contacts.
2. Generate a pseudonymisation key and an API key, and store them in your secrets manager:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"            # SOCRATES_KEY_<CLIENT>
   python -c "import secrets,hashlib; k=secrets.token_urlsafe(32); print(k); print(hashlib.sha256(k.encode()).hexdigest())"
   ```
   Put only the SHA-256 in `api_key_sha256`.
3. Start in `execution_mode: simulate`. Review a week of simulated actions with the client before switching to
   `live`, and switch one action type at a time.

## Connector permissions (least privilege)

Create one app registration **per client tenant**, granted only what that client authorised.

| Action | Connector | Microsoft permission (application) |
|---|---|---|
| `isolate_host`, `release_host` | `defender` | Defender for Endpoint API `Machine.Isolate` |
| `block_ip`, `block_domain`, `block_file_hash` and their rollbacks | `defender` | Defender for Endpoint API `Ti.ReadWrite` |
| `revoke_user_sessions` | `graph` | Microsoft Graph `User.RevokeSessions.All` |
| `disable_user`, `enable_user` | `graph` | Microsoft Graph `User.EnableDisableAccount.All` |

Tenant YAML references credentials by environment-variable **name** (`tenant_id_env`, `client_id_env`,
`client_secret_env`), so the file can live in git. Isolation needs the device's `mdeDeviceId`, which the Defender
XDR ingest captures from `deviceEvidence`.

> The Defender and Graph connectors follow Microsoft's documented request shapes and are covered by dry-run tests,
> but have not yet been executed against a live tenant. Validate in a test tenant, check permission names against
> current Microsoft documentation, and confirm rollback works before enabling `live`.

## Daily operation

```bash
socrates approvals list --tenant <id> --tenants tenants/
socrates approvals approve <ACTION_ID> --analyst <your-id> --tenant <id> --tenants tenants/
socrates expire --tenant <id> --tenants tenants/        # run from cron every 5 minutes (TTL rollbacks)
socrates verify-audit --tenant <id>                     # and ship AuditLog.head() off-host daily
```

## SLA reporting

Every verdict carries `acknowledge_by` / `respond_by` computed from the alert's own detection time and the
client's targets, plus `ack_breached`. Ingestion lag counts against the SLA, as the client would count it.

## What to tell a client about the AI

- Models run on infrastructure we control; their data is not sent to model vendors.
- The model classifies and explains; it never executes. Only playbooks the client approved can act automatically,
  within thresholds the client set, and every action is logged and reversible.
- Every verdict shows which facts it relied on, which ATT&CK techniques were verified, and whether it fell back to
  rules.
