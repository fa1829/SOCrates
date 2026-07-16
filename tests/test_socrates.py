"""Smoke tests: ingestion, heuristic verdicts, audit chain integrity."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from socrates.ingest import load_eve_alerts, correlate_by_source  # noqa: E402
from socrates import heuristic  # noqa: E402
from socrates.audit import AuditLog  # noqa: E402
from socrates.models import VALID_VERDICTS, VALID_SEVERITIES  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "sample_eve.json"


def test_ingest_filters_alert_events():
    alerts = load_eve_alerts(SAMPLE)
    assert len(alerts) == 7  # 8 lines, 1 is a flow event
    assert all(a.signature for a in alerts)


def test_correlation_groups_by_source():
    alerts = load_eve_alerts(SAMPLE)
    groups = correlate_by_source(alerts)
    assert len(groups["203.0.113.45"]) == 3


def test_heuristic_verdict_schema():
    alerts = load_eve_alerts(SAMPLE)
    for a in alerts:
        v = heuristic.analyze(a, related_count=1)
        assert v.verdict in VALID_VERDICTS
        assert v.severity in VALID_SEVERITIES
        assert 0.0 <= v.confidence <= 1.0
        assert v.evidence and v.reasoning


def test_campaign_escalation():
    alerts = load_eve_alerts(SAMPLE)
    scan = next(a for a in alerts if "Nmap" in a.signature)
    v = heuristic.analyze(scan, related_count=3)
    assert v.severity == "high"


def test_audit_chain(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record("verdict", {"alert_id": "abc", "verdict": "true_positive"})
    log.record("human_decision", {"alert_id": "abc", "approved": False})
    assert log.verify_chain()
    # Tamper with the log -> chain must break
    p = tmp_path / "audit.jsonl"
    p.write_text(p.read_text().replace("true_positive", "false_positive"))
    assert not AuditLog(p).verify_chain()
