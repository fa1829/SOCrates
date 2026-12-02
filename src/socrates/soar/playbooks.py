"""Declarative response playbooks (YAML).

A playbook says: *when* a verdict looks like this, *plan* these actions
against these entities. Playbooks are deterministic and reviewed like code;
they are the only source of actions that may ever run without a human (and
even then only if the tenant's policy allows it -- see policy.py).

Example::

    id: identity-compromise
    when:
      techniques_any: [T1110, T1078, T1621]
      dispositions: [true_positive]
      min_severity: high
    steps:
      - action: revoke_user_sessions
        target: {kind: user}
      - action: block_ip
        target: {kind: ip, external_only: true}
"""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from ..models import Alert, Disposition, Entity, EntityKind, Severity, Verdict
from ..netutil import is_external as _external


class TargetSelector(BaseModel):
    kind: EntityKind | None = None          # None -> first entity of any kind
    roles: list[str] = Field(default_factory=list)
    external_only: bool = False
    select: str = Field("first", pattern="^(first|all)$")

    def pick(self, alert: Alert) -> list[Entity]:
        ents = alert.entities_of(self.kind) if self.kind else list(alert.entities)
        if self.roles:
            ents = [e for e in ents if e.role in self.roles]
        if self.external_only:
            ents = [e for e in ents if _external(e.value)]
        return ents if self.select == "all" else ents[:1]


class Step(BaseModel):
    action: str
    target: TargetSelector = Field(default_factory=TargetSelector)


class Condition(BaseModel):
    techniques_any: list[str] = Field(default_factory=list)   # prefix match: T1110 matches T1110.003
    dispositions: list[Disposition] = Field(default_factory=lambda: [Disposition.true_positive])
    min_severity: Severity = Severity.medium
    min_confidence: float = 0.0
    sources: list[str] = Field(default_factory=list)


class Playbook(BaseModel):
    id: str
    description: str = ""
    when: Condition
    steps: list[Step]

    def matches(self, v: Verdict, alert: Alert) -> bool:
        w = self.when
        if v.disposition not in w.dispositions or v.severity.rank < w.min_severity.rank:
            return False
        if v.confidence < w.min_confidence:
            return False
        if w.sources and alert.source not in w.sources:
            return False
        if w.techniques_any:
            ids = [t.split(" ")[0] for t in v.mitre_techniques]
            if not any(i == p or i.startswith(p + ".") for i in ids for p in w.techniques_any):
                return False
        return True


def load_playbooks(directory: str | Path) -> list[Playbook]:
    books = []
    for f in sorted(Path(directory).glob("*.y*ml")):
        books.append(Playbook.model_validate(yaml.safe_load(f.read_text())))
    ids = [b.id for b in books]
    if len(ids) != len(set(ids)):
        raise ValueError(f"Duplicate playbook ids in {directory}")
    return books
