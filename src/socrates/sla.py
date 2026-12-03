"""SLA clock: per-tenant, per-severity deadlines measured from detection time.

MSSP contracts are written in minutes-to-acknowledge and minutes-to-respond.
The clock starts at the alert's own timestamp (when the product detected it),
not when SOCrates happened to read it -- ingestion lag counts against the SLA,
exactly as a client would count it.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .models import Alert, Severity
from .tenancy import TenantConfig


@dataclass
class SlaStatus:
    severity: Severity
    acknowledge_by: datetime
    respond_by: datetime
    acknowledged_at: datetime
    ack_breached: bool
    minutes_to_respond: float

    def as_dict(self) -> dict[str, object]:
        return {"severity": self.severity.value,
                "acknowledge_by": self.acknowledge_by.isoformat(timespec="seconds"),
                "respond_by": self.respond_by.isoformat(timespec="seconds"),
                "ack_breached": self.ack_breached,
                "minutes_to_respond": round(self.minutes_to_respond, 1)}


def sla_status(alert: Alert, severity: Severity, tenant: TenantConfig,
               acknowledged_at: datetime | None = None) -> SlaStatus:
    target = tenant.sla_for(severity)
    ack_at = acknowledged_at or datetime.now(UTC)
    ack_by = alert.timestamp + timedelta(minutes=target.acknowledge)
    respond_by = alert.timestamp + timedelta(minutes=target.respond)
    return SlaStatus(severity, ack_by, respond_by, ack_at, ack_at > ack_by,
                     (respond_by - ack_at).total_seconds() / 60)
