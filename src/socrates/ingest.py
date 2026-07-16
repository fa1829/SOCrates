"""Ingest Suricata eve.json alerts and normalize them."""
from __future__ import annotations

import json
import hashlib
from pathlib import Path

from .models import Alert


def _make_id(record: dict) -> str:
    basis = json.dumps(record, sort_keys=True, default=str)
    return hashlib.sha256(basis.encode()).hexdigest()[:12]


def load_eve_alerts(path: str | Path) -> list[Alert]:
    """Parse an eve.json (JSON-lines) file, keeping only alert events."""
    alerts: list[Alert] = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue  # tolerate partial/corrupt lines, common in live eve.json
        if record.get("event_type") != "alert":
            continue
        meta = record.get("alert", {})
        alerts.append(Alert(
            alert_id=_make_id(record),
            timestamp=record.get("timestamp", "unknown"),
            src_ip=record.get("src_ip", "0.0.0.0"),
            src_port=int(record.get("src_port", 0)),
            dest_ip=record.get("dest_ip", "0.0.0.0"),
            dest_port=int(record.get("dest_port", 0)),
            proto=record.get("proto", "unknown"),
            signature=meta.get("signature", "unknown signature"),
            category=meta.get("category", "unknown"),
            severity=int(meta.get("severity", 3)),
            raw=record,
        ))
    return alerts


def correlate_by_source(alerts: list[Alert]) -> dict[str, list[Alert]]:
    """Group alerts by source IP -- cheap correlation that gives the agent
    campaign-level context instead of judging alerts in isolation."""
    groups: dict[str, list[Alert]] = {}
    for a in alerts:
        groups.setdefault(a.src_ip, []).append(a)
    return groups
