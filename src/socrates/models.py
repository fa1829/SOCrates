"""Core data models -- the explainability contract of SOCrates.

Everything that crosses a trust boundary is a Pydantic model:

* ``Alert``      -- a normalised detection from any source (Suricata, Microsoft
                    Sentinel, Defender XDR, ...). Field names follow the spirit of
                    OCSF's Detection Finding class so new sources map cleanly.
* ``LLMTriage``  -- the *only* shape a model is allowed to return. Its JSON
                    Schema is sent to the model as a constrained-decoding grammar.
* ``Verdict``    -- the validated, verified, rehydrated decision an analyst sees.

Dispositions mirror Microsoft Sentinel's incident classifications
(TruePositive / BenignPositive / FalsePositive / Undetermined) so verdicts
can be written back to a SIEM without translation.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(StrEnum):
    informational = "informational"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return _SEV_RANK[self]

    @classmethod
    def from_any(cls, value: Any, default: Severity | None = None) -> Severity:
        """Map vendor severities (Suricata 1-4, Sentinel strings, ...) to ours."""
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return {1: cls.high, 2: cls.medium, 3: cls.low, 4: cls.informational}.get(
                value, default or cls.low)
        v = str(value or "").strip().lower()
        aliases = {"info": "informational", "information": "informational",
                   "unknown": "low", "moderate": "medium", "sev1": "critical"}
        v = aliases.get(v, v)
        try:
            return cls(v)
        except ValueError:
            return default or cls.low


_SEV_RANK = {Severity.informational: 0, Severity.low: 1, Severity.medium: 2,
             Severity.high: 3, Severity.critical: 4}


class Disposition(StrEnum):
    true_positive = "true_positive"        # malicious activity
    benign_positive = "benign_positive"    # real activity, authorised (pentest, admin task)
    false_positive = "false_positive"      # detection logic wrong
    needs_review = "needs_review"          # not enough evidence -> human


class EntityKind(StrEnum):
    user = "user"
    host = "host"
    ip = "ip"
    domain = "domain"
    url = "url"
    file_hash = "file_hash"
    process = "process"
    mailbox = "mailbox"
    cloud_app = "cloud_app"


class Entity(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: EntityKind
    value: str
    role: Literal["actor", "target", "source", "destination", "related"] = "related"
    attributes: dict[str, str] = Field(default_factory=dict)

    @property
    def ref(self) -> str:
        """Stable reference used in prompts and SOAR targets (no raw value)."""
        digest = hashlib.sha256(f"{self.kind}:{self.value}".encode()).hexdigest()[:8]
        return f"{self.kind.value}:{digest}"


class Alert(BaseModel):
    """A normalised detection. ``raw`` is kept for forensics but never prompted."""

    alert_id: str
    tenant_id: str = "default"
    source: str                           # suricata | sentinel | defender | generic
    product: str = ""
    title: str
    description: str = ""
    category: str = ""
    severity: Severity = Severity.low
    timestamp: datetime
    entities: list[Entity] = Field(default_factory=list)
    technique_hints: list[str] = Field(default_factory=list)  # from the source product
    raw: dict[str, Any] = Field(default_factory=dict, exclude=True, repr=False)

    def entities_of(self, kind: EntityKind) -> list[Entity]:
        return [e for e in self.entities if e.kind == kind]

    def entity_by_ref(self, ref: str) -> Entity | None:
        return next((e for e in self.entities if e.ref == ref), None)

    def summary_line(self) -> str:
        ents = ", ".join(f"{e.kind.value}={e.value}" for e in self.entities[:4])
        return f"[{self.timestamp:%Y-%m-%dT%H:%M:%SZ}] {self.severity.value} {self.title} ({ents})"


# --------------------------------------------------------------------------
# What the model must return. Kept deliberately small: every extra free-text
# field is another place to hallucinate. References, not prose, carry facts.
# --------------------------------------------------------------------------
class LLMEvidence(BaseModel):
    fact_id: str = Field(description="ID of a fact from the FACTS list, e.g. F3")
    statement: str = Field(description="What this fact shows, one sentence")


class LLMAction(BaseModel):
    action: str = Field(description="One action type from the ALLOWED ACTIONS list")
    target: str = Field(description="An entity reference from the ENTITIES list")
    rationale: str


class LLMTriage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disposition: Disposition
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(max_length=400)
    evidence: list[LLMEvidence] = Field(min_length=1, max_length=8)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=6,
                                        description="ATT&CK IDs only, e.g. T1110.003")
    proposed_actions: list[LLMAction] = Field(default_factory=list, max_length=6)
    reasoning: str = Field(max_length=1500)

    @field_validator("mitre_techniques")
    @classmethod
    def _ids_only(cls, v: list[str]) -> list[str]:
        # Accept "T1110.003 - Password Spraying" but keep only the ID.
        return [s.strip().split(" ")[0].upper() for s in v if s and s.strip()]


# --------------------------------------------------------------------------
# What analysts, the SOAR engine and the audit log see.
# --------------------------------------------------------------------------
class VerificationIssue(BaseModel):
    code: str           # unknown_technique | retired_technique | bad_fact_ref | ...
    detail: str
    blocking: bool = False


class VerificationReport(BaseModel):
    passed: bool
    issues: list[VerificationIssue] = Field(default_factory=list)
    grounded_evidence_ratio: float = 1.0   # cited facts that exist / evidence items

    @property
    def hallucinated_techniques(self) -> list[str]:
        return [i.detail for i in self.issues if i.code in ("unknown_technique", "retired_technique")]


class Evidence(BaseModel):
    fact_id: str
    fact: str
    statement: str


class ProposedAction(BaseModel):
    action: str
    target_ref: str
    target_display: str = ""
    rationale: str
    origin: Literal["model", "playbook", "heuristic"] = "model"


class Verdict(BaseModel):
    alert_id: str
    tenant_id: str
    disposition: Disposition
    severity: Severity
    confidence: float
    summary: str
    evidence: list[Evidence]
    mitre_techniques: list[str]
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    reasoning: str
    engine: str
    knowledge_used: list[str] = Field(default_factory=list)
    # The pseudonymised facts the model was given, keyed by fact id. Kept for
    # explainability: a reviewer can see exactly what the model saw.
    model_facts: dict[str, str] = Field(default_factory=dict)
    verification: VerificationReport = Field(
        default_factory=lambda: VerificationReport(passed=True))
    self_consistency: float | None = None   # agreement across samples, if sampled
    fallback_reason: str | None = None
    latency_ms: int = 0
    prompt_sha256: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return json.loads(self.model_dump_json())
