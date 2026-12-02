"""End-to-end orchestration for one tenant: ingest -> correlate -> triage -> SOAR.

Used by both the CLI and the API so the two can never drift apart.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .agent import TriageAgent
from .attack import AttackCatalog, default_catalog
from .correlate import Incident, correlate, incident_index
from .llm import Provider
from .metrics import METRICS
from .models import Alert, Verdict
from .retrieval import Retriever
from .sla import sla_status
from .soar import SoarEngine, load_playbooks
from .soar.engine import ActionRecord
from .tenancy import TenantContext

log = logging.getLogger("socrates.pipeline")

PKG_ROOT = Path(__file__).resolve().parents[2]


def _default_dir(env: str, name: str) -> Path:
    """Env override, else the repo checkout, else the copy bundled in the wheel."""
    if os.environ.get(env):
        return Path(os.environ[env])
    repo = PKG_ROOT / name
    return repo if repo.is_dir() else Path(__file__).parent / "_bundled" / name


@dataclass
class TriageResult:
    alert: Alert
    verdict: Verdict
    actions: list[ActionRecord]
    incident_id: str | None
    sla: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"alert": json.loads(self.alert.model_dump_json()), "verdict": self.verdict.to_dict(),
                "actions": [asdict(a) for a in self.actions], "incident_id": self.incident_id,
                "sla": self.sla}


@dataclass
class Pipeline:
    tenant: TenantContext
    provider: Provider | None = None
    knowledge_dir: Path = field(default_factory=lambda: _default_dir("SOCRATES_KNOWLEDGE", "knowledge"))
    playbook_dir: Path = field(default_factory=lambda: _default_dir("SOCRATES_PLAYBOOKS", "playbooks"))
    catalog: AttackCatalog = field(default_factory=default_catalog)
    samples: int = 1
    retriever: Retriever | None = None

    def __post_init__(self) -> None:
        self.retriever = self.retriever or Retriever.build(self.knowledge_dir, self.catalog)
        self.agent = TriageAgent(self.tenant, self.retriever, self.provider, self.catalog, self.samples)
        books = load_playbooks(self.playbook_dir) if self.playbook_dir.is_dir() else []
        self.soar = SoarEngine(self.tenant, books)

    def run(self, alerts: list[Alert]) -> tuple[list[TriageResult], list[Incident]]:
        foreign = {a.tenant_id for a in alerts} - {self.tenant.id}
        if foreign:
            raise PermissionError(f"tenant {self.tenant.id} pipeline received alerts for {sorted(foreign)}")
        incidents = correlate(alerts)
        idx = incident_index(incidents)
        results = []
        for alert in alerts:
            inc = idx.get(alert.alert_id)
            verdict = self.agent.triage(alert, inc)
            self.soar.audit.record("verdict", verdict.to_dict())
            actions = self.soar.process(verdict, alert)
            sla = sla_status(alert, verdict.severity, self.tenant.config).as_dict()
            res = TriageResult(alert, verdict, actions, inc.incident_id if inc else None, sla)
            self._store(res)
            METRICS.observe(self.tenant.id, verdict, actions)
            results.append(res)
        return results, incidents

    def _store(self, res: TriageResult) -> None:
        with self.tenant.path("verdicts.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(res.to_dict(), default=str) + "\n")

    def history(self, limit: int = 100) -> list[dict[str, Any]]:
        p = self.tenant.path("verdicts.jsonl")
        if not p.exists():
            return []
        lines = p.read_text(encoding="utf-8").splitlines()[-limit:]
        return [json.loads(x) for x in lines if x.strip()]
