from __future__ import annotations

import json

from conftest import ROOT
from socrates.attack import extract_ids
from socrates.evaluation.dataset import TEMPLATES
from socrates.heuristic import RULES
from socrates.ingest import detect_format, load_alerts, normalise, read_records
from socrates.models import EntityKind, Severity
from socrates.soar.playbooks import load_playbooks


def test_catalog_is_real_attack_data(catalog):
    assert len(catalog) > 600
    assert catalog.label("T1110.003") == "T1110.003 - Password Spraying"
    assert "credential-access" in catalog.get("T1003.001").tactics
    assert catalog.status("T9999.999") == "unknown"
    assert catalog.retired, "revoked/deprecated IDs must be tracked so they can be flagged"


def test_every_technique_we_reference_is_live(catalog):
    """Heuristic rules, playbooks and dataset labels must not cite retired or invented IDs."""
    used = {t for r in RULES for t in r.techniques}
    used |= {t for tpl in TEMPLATES for t in tpl.techniques}
    for pb in load_playbooks(ROOT / "playbooks"):
        used |= set(pb.when.techniques_any)
    bad = {t: catalog.status(t) for t in used if catalog.status(t) != "valid"}
    assert not bad, bad


def test_extract_ids_dedupes_in_order():
    assert extract_ids("T1110 then T1110.003 and T1110 again") == ["T1110", "T1110.003"]


def test_suricata_v1_sample_still_parses():
    alerts = load_alerts(ROOT / "data/sample_eve.json")
    assert len(alerts) == 7 and all(a.source == "suricata" for a in alerts)
    dns = next(a for a in alerts if "DNS Tunnel" in a.title)
    assert dns.severity == Severity.high
    assert {e.role for e in dns.entities} == {"source", "destination"}


def test_sentinel_entities_and_refs(tmp_path):
    alerts = load_alerts(ROOT / "data/sample_sentinel.json", tenant_id="acme-finance")
    spray = alerts[0]
    users = {e.value for e in spray.entities_of(EntityKind.user)}
    assert users == {"jdoe@contoso.com", "asmith@contoso.com"}
    assert len(spray.entities_of(EntityKind.ip)) == 1, "$ref entries must not duplicate entities"
    assert spray.technique_hints == ["T1110"]
    assert spray.tenant_id == "acme-finance"


def test_defender_evidence_types():
    alerts = load_alerts(ROOT / "data/sample_defender.json")
    lsass = next(a for a in alerts if "LSASS" in a.title)
    kinds = {e.kind for e in lsass.entities}
    assert {EntityKind.host, EntityKind.file_hash, EntityKind.user} <= kinds
    host = lsass.entities_of(EntityKind.host)[0]
    assert host.attributes["mde_device_id"].startswith("1e5bc9d7")


def test_corrupt_lines_and_unknown_records_are_tolerated(tmp_path):
    p = tmp_path / "mixed.jsonl"
    good = {"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "10.0.0.1",
            "alert": {"signature": "ET SCAN x", "severity": 2}}
    p.write_text(json.dumps(good) + "\n{not json\n" + json.dumps({"event_type": "flow"}) + "\n")
    assert len(read_records(p)) == 2
    assert len(load_alerts(p)) == 1


def test_detect_format():
    assert detect_format({"event_type": "alert", "src_ip": "x", "alert": {}}) == "suricata"
    assert detect_format({"AlertName": "x"}) == "sentinel"
    assert detect_format({"evidence": []}) == "defender"
    assert normalise([{"title": "x", "source": "generic"}], "t")[0].source == "generic"
