"""Entity-graph correlation of alerts into incidents.

v1 grouped alerts by source IP only. v2 links two alerts when they share any
*specific* entity (user, host, IP, domain, file hash, ...) and occur within a
time window, then takes connected components (union-find). This is how a
password spray (IP -> many users) joins the later sign-in (user) and the
endpoint alert on that user's laptop (user -> host) into one incident.

Two guards keep the graph honest:

* **Tenant wall** -- alerts from different tenants are never compared.
* **Hub suppression** -- an entity shared by too many alerts in the batch
  (a DNS resolver, a proxy, a scanner) is treated as a hub and not used for
  linking; otherwise one resolver would glue every alert into one blob.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .models import Alert, Entity, EntityKind

# Entity kinds that carry identity; process command lines are too noisy to link on.
_LINKABLE = {EntityKind.user, EntityKind.host, EntityKind.ip, EntityKind.domain,
             EntityKind.file_hash, EntityKind.mailbox, EntityKind.url}


@dataclass
class Incident:
    incident_id: str
    tenant_id: str
    alerts: list[Alert] = field(default_factory=list)
    shared_entities: list[Entity] = field(default_factory=list)

    @property
    def first_seen(self):  # type: ignore[no-untyped-def]
        return min(a.timestamp for a in self.alerts)

    @property
    def last_seen(self):  # type: ignore[no-untyped-def]
        return max(a.timestamp for a in self.alerts)


class _DSU:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def correlate(alerts: list[Alert], window: timedelta = timedelta(hours=2),
              hub_fraction: float = 0.5, hub_min: int = 6) -> list[Incident]:
    incidents: list[Incident] = []
    by_tenant: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        by_tenant[a.tenant_id].append(a)

    for tenant_id, group in by_tenant.items():
        group = sorted(group, key=lambda a: a.timestamp)
        keys = [{(e.kind, e.value.lower()) for e in a.entities if e.kind in _LINKABLE}
                for a in group]
        freq = Counter(k for ks in keys for k in ks)
        hub_cut = max(hub_min, int(len(group) * hub_fraction))
        hubs = {k for k, c in freq.items() if c > hub_cut}

        dsu = _DSU(len(group))
        last_seen: dict[tuple, int] = {}
        for i, ks in enumerate(keys):
            for k in ks - hubs:
                j = last_seen.get(k)
                if j is not None and group[i].timestamp - group[j].timestamp <= window:
                    dsu.union(i, j)
                last_seen[k] = i

        comps: dict[int, list[int]] = defaultdict(list)
        for i in range(len(group)):
            comps[dsu.find(i)].append(i)
        for members in comps.values():
            mem_alerts = [group[i] for i in members]
            shared = [k for k, c in Counter(k for i in members for k in keys[i] - hubs).items()
                      if c > 1]
            ent_lookup = {(e.kind, e.value.lower()): e for a in mem_alerts for e in a.entities}
            iid = hashlib.sha256(
                (tenant_id + "|" + "|".join(sorted(a.alert_id for a in mem_alerts))).encode()
            ).hexdigest()[:10]
            incidents.append(Incident(
                incident_id=f"inc-{iid}", tenant_id=tenant_id, alerts=mem_alerts,
                shared_entities=[ent_lookup[k] for k in shared if k in ent_lookup]))
    return sorted(incidents, key=lambda inc: inc.first_seen)


def incident_index(incidents: list[Incident]) -> dict[str, Incident]:
    """alert_id -> its incident."""
    return {a.alert_id: inc for inc in incidents for a in inc.alerts}
