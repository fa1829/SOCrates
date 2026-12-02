"""Normalise alerts from different products into ``Alert``.

Supported inputs (one record per JSON line, or a JSON array):

* **suricata** -- ``eve.json`` alert events (v1 behaviour, unchanged).
* **sentinel** -- rows of the Microsoft Sentinel ``SecurityAlert`` table as
  exported from Log Analytics (``Entities``/``Techniques`` may be JSON strings).
* **defender** -- Microsoft Graph security ``alerts_v2`` objects (Defender XDR),
  including the typed ``evidence`` collection.

Parsing is tolerant: corrupt lines and unknown entity types are skipped, never
fatal, because live exports are messy. Every record keeps its original form in
``Alert.raw`` for forensics; ``raw`` is excluded from prompts and API output.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .attack import extract_ids
from .models import Alert, Entity, EntityKind, Severity


# ----------------------------------------------------------------- helpers
def _stable_id(prefix: str, record: dict[str, Any]) -> str:
    basis = json.dumps(record, sort_keys=True, default=str)
    return f"{prefix}-{hashlib.sha256(basis.encode()).hexdigest()[:12]}"


def _ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    s = str(value or "").strip()
    if not s:
        return datetime.now(UTC)
    s = s.replace("Z", "+00:00")
    # Suricata writes +0000 (no colon) and microseconds; normalise both.
    if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return datetime.now(UTC)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _maybe_json(value: Any) -> Any:
    if isinstance(value, str) and value.strip()[:1] in "[{":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _read_csv(text: str) -> list[dict[str, Any]]:
    """Log Analytics / Sentinel 'Export to CSV'. Headers look like 'TimeGenerated [UTC]';
    JSON columns (Entities, ExtendedProperties) arrive as strings and are decoded later."""
    rows = []
    for row in csv.DictReader(io.StringIO(text)):
        clean = {re.sub(r"\s*\[(?:UTC|Local Time)\]$", "", (k or "").strip()): v for k, v in row.items()}
        if any(v not in (None, "") for v in clean.values()):
            rows.append(clean)
    return rows


def read_records(path: str | Path) -> list[dict[str, Any]]:
    """Read JSON-lines, a JSON array, or a Sentinel/Log Analytics CSV export; skip corrupt lines."""
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace").strip()
    if Path(path).suffix.lower() == ".csv":
        return _read_csv(text)
    if text.startswith("["):
        try:
            data = json.loads(text)
            return [r for r in data if isinstance(r, dict)]
        except json.JSONDecodeError:
            pass
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def detect_format(record: dict[str, Any]) -> str:
    if record.get("event_type") == "alert" or ("alert" in record and "src_ip" in record):
        return "suricata"
    if "AlertName" in record or "SystemAlertId" in record:
        return "sentinel"
    if "evidence" in record or "serviceSource" in record or "mitreTechniques" in record:
        return "defender"
    return "generic"


# ----------------------------------------------------------------- suricata
def from_suricata(rec: dict[str, Any], tenant_id: str) -> Alert | None:
    if rec.get("event_type") != "alert":
        return None
    meta = rec.get("alert", {}) or {}
    ents = []
    if rec.get("src_ip"):
        ents.append(Entity(kind=EntityKind.ip, value=str(rec["src_ip"]), role="source",
                           attributes={"port": str(rec.get("src_port", ""))}))
    if rec.get("dest_ip"):
        ents.append(Entity(kind=EntityKind.ip, value=str(rec["dest_ip"]), role="destination",
                           attributes={"port": str(rec.get("dest_port", "")),
                                       "proto": str(rec.get("proto", ""))}))
    dns = rec.get("dns") or {}
    for q in (dns.get("query") or [])[:3] if isinstance(dns.get("query"), list) else []:
        if q.get("rrname"):
            ents.append(Entity(kind=EntityKind.domain, value=q["rrname"], role="related"))
    sig = meta.get("signature", "unknown signature")
    return Alert(
        alert_id=_stable_id("sur", rec),
        tenant_id=tenant_id,
        source="suricata",
        product="Suricata IDS",
        title=sig,
        description=(f"{rec.get('proto', '')} {rec.get('src_ip')}:{rec.get('src_port')} -> "
                     f"{rec.get('dest_ip')}:{rec.get('dest_port')}"),
        category=meta.get("category", ""),
        severity=Severity.from_any(int(meta.get("severity", 3) or 3)),
        timestamp=_ts(rec.get("timestamp")),
        entities=ents,
        technique_hints=extract_ids(json.dumps(meta.get("metadata", {}))),
        raw=rec,
    )


# ----------------------------------------------------------------- sentinel
_SENTINEL_KIND = {
    "account": EntityKind.user, "host": EntityKind.host, "ip": EntityKind.ip,
    "url": EntityKind.url, "dns": EntityKind.domain, "filehash": EntityKind.file_hash,
    "file": EntityKind.file_hash, "process": EntityKind.process,
    "mailbox": EntityKind.mailbox, "cloud-application": EntityKind.cloud_app,
}


def _sentinel_entity(e: dict[str, Any]) -> Entity | None:
    kind = _SENTINEL_KIND.get(str(e.get("Type", "")).lower())
    if not kind:
        return None
    value: str | None
    attrs: dict[str, str] = {}
    if kind == EntityKind.user:
        name, suffix = e.get("Name"), e.get("UPNSuffix")
        value = f"{name}@{suffix}" if name and suffix else name or e.get("AadUserId")
        if e.get("IsDomainJoined") is not None:
            attrs["domain_joined"] = str(e.get("IsDomainJoined")).lower()
    elif kind == EntityKind.host:
        value = e.get("HostName") or e.get("FQDN")
        if e.get("OSFamily"):
            attrs["os"] = str(e["OSFamily"])
    elif kind == EntityKind.ip:
        value = e.get("Address")
        loc = e.get("Location") or {}
        if isinstance(loc, dict) and loc.get("CountryCode"):
            attrs["country"] = str(loc["CountryCode"])
    elif kind == EntityKind.url:
        value = e.get("Url")
    elif kind == EntityKind.domain:
        value = e.get("DomainName")
    elif kind == EntityKind.file_hash:
        value = e.get("Value")
        hashes = e.get("FileHashes")
        if not value and isinstance(hashes, list) and hashes and isinstance(hashes[0], dict):
            value = hashes[0].get("Value")
        attrs["algorithm"] = str(e.get("Algorithm", "")).lower()
    elif kind == EntityKind.process:
        value = e.get("CommandLine") or e.get("ProcessId")
    elif kind == EntityKind.mailbox:
        value = e.get("MailboxPrimaryAddress")
    else:
        value = e.get("Name") or e.get("AppId")
    if not value:
        return None
    return Entity(kind=kind, value=str(value), attributes=attrs)


def from_sentinel(rec: dict[str, Any], tenant_id: str) -> Alert:
    entities: list[Entity] = []
    for e in _maybe_json(rec.get("Entities")) or []:
        if isinstance(e, dict) and "$ref" not in e:
            ent = _sentinel_entity(e)
            if ent and ent not in entities:
                entities.append(ent)
    techniques = _maybe_json(rec.get("Techniques")) or []
    if isinstance(techniques, str):
        techniques = extract_ids(techniques)
    return Alert(
        alert_id=str(rec.get("SystemAlertId") or _stable_id("sen", rec)),
        tenant_id=tenant_id,
        source="sentinel",
        product=str(rec.get("ProductName") or rec.get("ProviderName") or "Microsoft Sentinel"),
        title=str(rec.get("AlertName") or rec.get("DisplayName") or "Untitled alert"),
        description=str(rec.get("Description") or ""),
        category=str(rec.get("Tactics") or ""),
        severity=Severity.from_any(rec.get("AlertSeverity"), Severity.medium),
        timestamp=_ts(rec.get("TimeGenerated") or rec.get("StartTime")),
        entities=entities,
        technique_hints=[t for t in techniques if isinstance(t, str)],
        raw=rec,
    )


# ----------------------------------------------------------------- defender
def _defender_entities(evidence: Iterable[dict[str, Any]]) -> list[Entity]:
    out: list[Entity] = []

    def add(kind: EntityKind, value: Any, role: str = "related", **attrs: str) -> None:
        if value:
            ent = Entity(kind=kind, value=str(value), role=role,  # type: ignore[arg-type]
                         attributes={k: v for k, v in attrs.items() if v})
            if ent not in out:
                out.append(ent)

    for ev in evidence:
        t = str(ev.get("@odata.type", "")).rsplit(".", 1)[-1]
        role = "target" if "impacted" in str(ev.get("roles", "")).lower() else "related"
        if t in ("userEvidence", "mailboxEvidence"):
            acct = ev.get("userAccount") or {}
            add(EntityKind.user, acct.get("userPrincipalName") or acct.get("accountName"), role)
            if t == "mailboxEvidence":
                add(EntityKind.mailbox, ev.get("primaryAddress"), role)
        elif t == "deviceEvidence":
            add(EntityKind.host, ev.get("deviceDnsName"), role,
                os=str(ev.get("osPlatform") or ""), mde_device_id=str(ev.get("mdeDeviceId") or ""))
        elif t == "ipEvidence":
            add(EntityKind.ip, ev.get("ipAddress"), role, country=str(ev.get("countryLetterCode") or ""))
        elif t == "urlEvidence":
            add(EntityKind.url, ev.get("url"), role)
        elif t == "fileEvidence":
            det = ev.get("fileDetails") or {}
            add(EntityKind.file_hash, det.get("sha256") or det.get("sha1"), role,
                file_name=str(det.get("fileName") or ""))
        elif t == "processEvidence":
            add(EntityKind.process, ev.get("processCommandLine"), role)
        elif t == "analyzedMessageEvidence":
            add(EntityKind.mailbox, ev.get("recipientEmailAddress"), "target")
            sender = ev.get("p1Sender")
            if isinstance(sender, dict):
                add(EntityKind.domain, sender.get("domainName"), "source")
            add(EntityKind.ip, ev.get("senderIp"), "source")
        elif t == "cloudApplicationEvidence":
            add(EntityKind.cloud_app, ev.get("displayName"), role)
    return out


def from_defender(rec: dict[str, Any], tenant_id: str) -> Alert:
    return Alert(
        alert_id=str(rec.get("id") or _stable_id("mde", rec)),
        tenant_id=tenant_id,
        source="defender",
        product=str(rec.get("serviceSource") or rec.get("detectionSource") or "Microsoft Defender XDR"),
        title=str(rec.get("title") or "Untitled alert"),
        description=str(rec.get("description") or ""),
        category=str(rec.get("category") or ""),
        severity=Severity.from_any(rec.get("severity"), Severity.medium),
        timestamp=_ts(rec.get("createdDateTime") or rec.get("firstActivityDateTime")),
        entities=_defender_entities(rec.get("evidence") or []),
        technique_hints=[t for t in rec.get("mitreTechniques") or [] if isinstance(t, str)],
        raw=rec,
    )


# ----------------------------------------------------------------- generic
def from_generic(rec: dict[str, Any], tenant_id: str) -> Alert:
    """Already-normalised records (e.g. produced by another pipeline)."""
    data = dict(rec)
    data.setdefault("tenant_id", tenant_id)
    data.setdefault("source", "generic")
    data.setdefault("alert_id", _stable_id("gen", rec))
    data.setdefault("timestamp", datetime.now(UTC))
    alert = Alert.model_validate(data)
    alert.raw = rec
    return alert


_PARSERS = {"suricata": from_suricata, "sentinel": from_sentinel,
            "defender": from_defender, "generic": from_generic}


def normalise(records: Iterable[dict[str, Any]], tenant_id: str = "default",
              fmt: str = "auto") -> list[Alert]:
    alerts: list[Alert] = []
    for rec in records:
        kind = detect_format(rec) if fmt == "auto" else fmt
        parser = _PARSERS.get(kind)
        if parser is None:
            raise ValueError(f"Unknown alert format: {fmt}")
        try:
            alert = parser(rec, tenant_id)
        except (ValueError, TypeError):
            continue  # one malformed record must not sink a batch
        if alert is not None:
            alerts.append(alert)
    return alerts


def load_alerts(path: str | Path, tenant_id: str = "default", fmt: str = "auto") -> list[Alert]:
    return normalise(read_records(path), tenant_id, fmt)
