"""Multi-tenant (MSSP) configuration and isolation.

An MSSP runs one platform for many clients. Each client ("tenant") gets:

* its own **pseudonymisation key**, so the same username in two clients maps to
  unrelated tokens and nothing can be linked across clients;
* its own **state directory** -- audit chain, approval queue, verdict store;
* its own **response authority** -- which actions exist at all, which may run
  without a human, and which assets are never touched automatically;
* its own **SLA clock** per severity.

Isolation is enforced structurally: every stateful object is constructed from a
``TenantContext`` and holds only that tenant's paths and keys. There is no
global store a bug could read across.
"""
from __future__ import annotations

import fnmatch
import os
import secrets
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from .models import Severity


class SlaTarget(BaseModel):
    acknowledge: int = Field(description="minutes from detection to analyst acknowledgement")
    respond: int = Field(description="minutes from detection to containment or client notification")


class AutoApprovalRule(BaseModel):
    min_severity: Severity = Severity.high
    min_confidence: float = Field(0.85, ge=0.0, le=1.0)
    max_per_hour: int = Field(5, ge=0)


class Contact(BaseModel):
    role: str
    channel: str


DEFAULT_SLA = {
    Severity.critical: SlaTarget(acknowledge=15, respond=60),
    Severity.high: SlaTarget(acknowledge=30, respond=240),
    Severity.medium: SlaTarget(acknowledge=120, respond=1440),
    Severity.low: SlaTarget(acknowledge=480, respond=4320),
    Severity.informational: SlaTarget(acknowledge=1440, respond=10080),
}


class TenantConfig(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str
    pseudonym_key_env: str | None = None
    api_key_sha256: str | None = None
    execution_mode: Literal["simulate", "live"] = "simulate"
    model: str | None = None
    sla: dict[Severity, SlaTarget] = Field(default_factory=lambda: dict(DEFAULT_SLA))
    allowed_actions: list[str] = Field(default_factory=lambda: ["open_ticket", "notify_soc"])
    auto_approve: dict[str, AutoApprovalRule] = Field(default_factory=dict)
    critical_assets: list[str] = Field(default_factory=list)
    privileged_users: list[str] = Field(default_factory=list)
    connectors: dict[str, str] = Field(default_factory=dict)
    # Names of environment variables holding connector credentials -- never the
    # secrets themselves, so tenant YAML can live in git.
    connector_settings: dict[str, dict[str, str]] = Field(default_factory=dict)
    min_agreement: float = Field(0.67, ge=0.0, le=1.0,
                                 description="self-consistency below this blocks auto-execution")
    two_person_rule: bool = Field(False, description="high-risk actions need two distinct approvers")
    approval_ttl_minutes: int = 240
    contacts: list[Contact] = Field(default_factory=list)

    @field_validator("auto_approve")
    @classmethod
    def _auto_subset(cls, v: dict[str, AutoApprovalRule], info) -> dict[str, AutoApprovalRule]:
        allowed = set(info.data.get("allowed_actions", []))
        stray = set(v) - allowed
        if stray:
            raise ValueError(f"auto_approve lists actions not in allowed_actions: {sorted(stray)}")
        return v

    def sla_for(self, severity: Severity) -> SlaTarget:
        return self.sla.get(severity, DEFAULT_SLA[severity])

    def is_critical_asset(self, host: str) -> bool:
        return any(fnmatch.fnmatch(host.lower(), p.lower()) for p in self.critical_assets)

    def is_privileged_user(self, user: str) -> bool:
        return any(fnmatch.fnmatch(user.lower(), p.lower()) for p in self.privileged_users)


class TenantContext:
    """Everything a component needs to act for exactly one tenant."""

    def __init__(self, config: TenantConfig, state_root: str | Path = "state"):
        self.config = config
        self.state_dir = Path(state_root) / config.id
        self.state_dir.mkdir(parents=True, exist_ok=True)

    @property
    def id(self) -> str:
        return self.config.id

    def path(self, name: str) -> Path:
        return self.state_dir / name

    def pseudonym_key(self) -> bytes:
        """Key from the env var named in config; else a generated per-tenant key
        kept in the tenant's state directory (mode 0600)."""
        if self.config.pseudonym_key_env:
            env = os.environ.get(self.config.pseudonym_key_env)
            if env:
                return env.encode()
        key_file = self.path(".pseudonym.key")
        if not key_file.exists():
            key_file.write_bytes(secrets.token_bytes(32))
            key_file.chmod(0o600)
        return key_file.read_bytes()


class TenantRegistry:
    def __init__(self, tenants: dict[str, TenantConfig], state_root: str | Path = "state"):
        self._tenants = tenants
        self.state_root = Path(state_root)

    @classmethod
    def from_dir(cls, directory: str | Path, state_root: str | Path = "state") -> TenantRegistry:
        tenants: dict[str, TenantConfig] = {}
        for f in sorted(Path(directory).glob("*.y*ml")):
            cfg = TenantConfig.model_validate(yaml.safe_load(f.read_text()))
            if cfg.id in tenants:
                raise ValueError(f"Duplicate tenant id {cfg.id} in {f}")
            tenants[cfg.id] = cfg
        return cls(tenants, state_root)

    @classmethod
    def single(cls, tenant_id: str = "default", state_root: str | Path = "state") -> TenantRegistry:
        return cls({tenant_id: TenantConfig(id=tenant_id, name=tenant_id)}, state_root)

    def ids(self) -> list[str]:
        return sorted(self._tenants)

    def config(self, tenant_id: str) -> TenantConfig:
        try:
            return self._tenants[tenant_id]
        except KeyError as exc:
            raise KeyError(f"Unknown tenant: {tenant_id}") from exc

    def context(self, tenant_id: str) -> TenantContext:
        return TenantContext(self.config(tenant_id), self.state_root)

    def by_api_key_hash(self, digest: str) -> TenantConfig | None:
        for cfg in self._tenants.values():
            if cfg.api_key_sha256 and secrets.compare_digest(cfg.api_key_sha256, digest):
                return cfg
        return None
