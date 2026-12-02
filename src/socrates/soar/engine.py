"""The SOAR engine: plan -> decide -> execute / queue -> roll back.

For each verdict the engine

1. **plans** actions from matching playbooks (origin ``playbook``) plus the
   verified actions the model proposed (origin ``model``), deduplicated;
2. **decides** each with the deterministic policy (auto / approval / deny);
3. **executes** auto actions through the tenant's connector (simulated unless
   the tenant runs in ``live`` mode), or **queues** them for approval;
4. **schedules rollback** for time-boxed reversible actions (an IP block for
   24 h) and runs due rollbacks on ``expire()``.

Every step is written to the tenant's hash-chained audit log.
"""
from __future__ import annotations

import json
import secrets
import threading
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from ..audit import AuditLog
from ..models import Alert, Entity, Verdict
from ..tenancy import TenantContext
from .catalog import CATALOG
from .connectors import Connector, build_connectors
from .playbooks import Playbook
from .policy import Decision, evaluate


@dataclass
class PlannedAction:
    action: str
    target_ref: str
    origin: str
    rationale: str
    playbook: str | None = None


@dataclass
class ActionRecord:
    id: str
    alert_id: str
    action: str
    target_ref: str
    target_display: str
    origin: str
    decision: str
    reasons: list[str]
    status: str                       # executed | simulated | pending | denied | failed
    detail: str = ""
    request: dict[str, Any] = field(default_factory=dict)
    approvals: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))
    expires_at: str | None = None
    external_id: str | None = None
    playbook: str | None = None


class _JsonStore:
    """Tiny JSON-file store with a process-wide lock per file."""

    _locks: ClassVar[dict[str, threading.Lock]] = {}

    def __init__(self, path: Path):
        self.path = path
        self.lock = self._locks.setdefault(str(path.resolve()), threading.Lock())

    def load(self) -> list[dict[str, Any]]:
        return json.loads(self.path.read_text()) if self.path.exists() else []

    def save(self, rows: list[dict[str, Any]]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(rows, indent=2, default=str))
        tmp.replace(self.path)


class SoarEngine:
    def __init__(self, tenant: TenantContext, playbooks: list[Playbook],
                 connectors: dict[str, Connector] | None = None, audit: AuditLog | None = None):
        self.tenant = tenant
        self.cfg = tenant.config
        self.playbooks = playbooks
        self.audit = audit or AuditLog(tenant.path("audit_log.jsonl"))
        self.connectors = connectors or build_connectors(
            self.cfg.connectors, self.cfg.connector_settings, tenant.path("mock_infra.json"))
        self.approvals = _JsonStore(tenant.path("approvals.json"))
        self.rollbacks = _JsonStore(tenant.path("rollbacks.json"))
        self._alerts: dict[str, Alert] = {}

    @property
    def dry_run(self) -> bool:
        return self.cfg.execution_mode != "live"

    # ------------------------------------------------------------- planning
    def plan(self, verdict: Verdict, alert: Alert) -> list[PlannedAction]:
        planned: list[PlannedAction] = []
        seen: set[tuple[str, str]] = set()
        for pb in self.playbooks:
            if not pb.matches(verdict, alert):
                continue
            for step in pb.steps:
                for ent in step.target.pick(alert):
                    key = (step.action, ent.ref)
                    if key not in seen:
                        seen.add(key)
                        planned.append(PlannedAction(step.action, ent.ref, "playbook",
                                                     pb.description or pb.id, pb.id))
        for pa in verdict.proposed_actions:
            key = (pa.action, pa.target_ref)
            if key not in seen:
                seen.add(key)
                planned.append(PlannedAction(pa.action, pa.target_ref, pa.origin, pa.rationale))
        return planned

    # ------------------------------------------------------------- process
    def process(self, verdict: Verdict, alert: Alert, now: datetime | None = None) -> list[ActionRecord]:
        now = now or datetime.now(UTC)
        self._alerts[alert.alert_id] = alert
        records = []
        open_keys = self._open_keys(now)
        for p in self.plan(verdict, alert):
            target = alert.entity_by_ref(p.target_ref)
            if target is not None and CATALOG.get(p.action) and CATALOG[p.action].risk != "low" \
                    and (p.action, target.value.lower()) in open_keys:
                # Same containment already pending or done recently: one request per target,
                # not one per correlated alert (approval fatigue is a real SOC failure mode).
                rec = ActionRecord(id=f"act-{secrets.token_hex(5)}", alert_id=alert.alert_id,
                                   action=p.action, target_ref=p.target_ref,
                                   target_display=f"{target.kind.value}:{target.value}", origin=p.origin,
                                   decision="duplicate", reasons=["already pending or executed in the last 24h"],
                                   status="duplicate", playbook=p.playbook)
                self.audit.record("action_decision", asdict(rec))
                records.append(rec)
                continue
            result = evaluate(p.action, target, p.origin, verdict, alert, self.cfg,
                              self._recent_auto(p.action), now)
            rec = ActionRecord(
                id=f"act-{secrets.token_hex(5)}", alert_id=alert.alert_id, action=p.action,
                target_ref=p.target_ref,
                target_display=f"{target.kind.value}:{target.value}" if target else p.target_ref,
                origin=p.origin, decision=result.decision.value, reasons=result.reasons,
                status="denied", playbook=p.playbook)
            if result.decision == Decision.auto and target is not None:
                self._run(rec, target, verdict)
            elif result.decision == Decision.require_approval:
                rec.status = "pending"
                rec.expires_at = (now + timedelta(minutes=self.cfg.approval_ttl_minutes)).isoformat(timespec="seconds")
                rec.detail = json.dumps({"target": target.model_dump(mode="json") if target else None,
                                         "verdict_summary": verdict.summary,
                                         "severity": verdict.severity.value,
                                         "confidence": verdict.confidence})
                with self.approvals.lock:
                    rows = self.approvals.load()
                    rows.append(asdict(rec))
                    self.approvals.save(rows)
            self.audit.record("action_decision", asdict(rec))
            records.append(rec)
            if target is not None and rec.status in ("pending", "executed", "simulated"):
                open_keys.add((rec.action, target.value.lower()))
        return records

    def _open_keys(self, now: datetime) -> set[tuple[str, str]]:
        keys = set()
        for r in self.pending():
            disp = r["target_display"].split(":", 1)[-1].lower()
            keys.add((r["action"], disp))
        day_ago = now - timedelta(hours=24)
        for e in self.audit.entries("action_decision", limit=2000):
            p = e["payload"]
            if p.get("status") in ("executed", "simulated") and datetime.fromisoformat(e["ts"]) >= day_ago:
                keys.add((p["action"], p["target_display"].split(":", 1)[-1].lower()))
        return keys

    def _run(self, rec: ActionRecord, target: Entity, verdict: Verdict) -> None:
        spec = CATALOG[rec.action]
        conn = self.connectors[rec.action]
        res = conn.execute(rec.action, target, f"SOCrates {verdict.alert_id}: {verdict.summary}",
                           dry_run=self.dry_run, ttl_minutes=spec.default_ttl_minutes)
        rec.request, rec.external_id = res.request, res.external_id
        rec.detail = res.detail
        rec.status = ("simulated" if self.dry_run else "executed") if res.ok else "failed"
        self.audit.record("action_executed", {"id": rec.id, "action": rec.action, "connector": conn.name,
                                              "status": rec.status, "detail": res.detail,
                                              "request": res.request})
        if res.ok and spec.rollback and spec.default_ttl_minutes:
            due = datetime.now(UTC) + timedelta(minutes=spec.default_ttl_minutes)
            with self.rollbacks.lock:
                rows = self.rollbacks.load()
                rows.append({"action_id": rec.id, "rollback": spec.rollback,
                             "target": target.model_dump(mode="json"), "due": due.isoformat(),
                             "external_id": res.external_id, "done": False})
                self.rollbacks.save(rows)

    def _recent_auto(self, action: str) -> list[datetime]:
        out = []
        for e in self.audit.entries("action_executed", limit=2000):
            if e["payload"].get("action") == action and e["payload"].get("status") in ("executed", "simulated"):
                out.append(datetime.fromisoformat(e["ts"]))
        return out

    # ------------------------------------------------------------ approvals
    def pending(self) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        return [r for r in self.approvals.load() if r["status"] == "pending"
                and (not r.get("expires_at") or datetime.fromisoformat(r["expires_at"]) > now)]

    def decide(self, action_id: str, analyst: str, approve: bool) -> dict[str, Any]:
        if not analyst or analyst == "socrates":
            raise PermissionError("an identified human analyst is required")
        with self.approvals.lock:
            rows = self.approvals.load()
            row = next((r for r in rows if r["id"] == action_id), None)
            if row is None or row["status"] != "pending":
                raise KeyError(f"no pending action {action_id}")
            if row.get("expires_at") and datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC):
                row["status"] = "expired"
                self.approvals.save(rows)
                raise TimeoutError(f"approval window for {action_id} has expired")
            self.audit.record("human_decision", {"id": action_id, "approve": approve}, actor=analyst)
            if not approve:
                row["status"] = "rejected"
                self.approvals.save(rows)
                return row
            if analyst in row["approvals"]:
                raise PermissionError("the same analyst cannot approve twice")
            row["approvals"].append(analyst)
            needs_two = self.cfg.two_person_rule and CATALOG[row["action"]].risk == "high"
            if needs_two and len(row["approvals"]) < 2:
                self.approvals.save(rows)
                return row  # still pending: waiting for a second, different analyst
            target = Entity.model_validate(json.loads(row["detail"])["target"])
            rec = ActionRecord(**{k: v for k, v in row.items() if k in ActionRecord.__dataclass_fields__})
            stub = _VerdictStub(row["alert_id"], json.loads(row["detail"])["verdict_summary"])
            self._run(rec, target, stub)  # type: ignore[arg-type]
            row.update(status=rec.status, request=rec.request, external_id=rec.external_id,
                       detail=row["detail"])
            self.approvals.save(rows)
            return row

    # ------------------------------------------------------------ rollbacks
    def expire(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Run rollbacks whose time box has ended. Call from cron / a scheduler."""
        now = now or datetime.now(UTC)
        done = []
        with self.rollbacks.lock:
            rows = self.rollbacks.load()
            for r in rows:
                if r["done"] or datetime.fromisoformat(r["due"]) > now:
                    continue
                target = Entity.model_validate(r["target"])
                res = self.connectors[r["rollback"]].execute(
                    r["rollback"], target, f"SOCrates TTL rollback of {r['action_id']}",
                    dry_run=self.dry_run, external_id=r.get("external_id"))
                r["done"], r["result"] = res.ok, res.detail
                self.audit.record("rollback", {"action_id": r["action_id"], "rollback": r["rollback"],
                                               "ok": res.ok, "detail": res.detail})
                done.append(r)
            self.rollbacks.save(rows)
        return done


@dataclass
class _VerdictStub:
    alert_id: str
    summary: str
