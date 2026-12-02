from __future__ import annotations

import csv
import json

from socrates.evaluation.compare import compare_reports
from socrates.evaluation.dataset import load_labeled
from socrates.evaluation.harness import run_eval
from socrates.evaluation.labeling import label_file, split_for
from socrates.finetune.dataset import build_sft_dataset
from socrates.ingest import load_alerts, read_records
from socrates.models import EntityKind


def _sentinel_csv(path, rows):
    cols = ["TimeGenerated [UTC]", "AlertName", "AlertSeverity", "Description", "ProductName",
            "Entities", "Techniques", "SystemAlertId"]
    with path.open("w", newline="", encoding="utf-8-sig") as f:  # Log Analytics writes a BOM
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def _row(i, name, user="lab.user@faisal-lab.onmicrosoft.com", ip="203.0.113.9"):
    return {"TimeGenerated [UTC]": f"2026-11-17T1{i}:00:00Z",
            "AlertName": name, "AlertSeverity": "Medium", "Description": f"{name} detected",
            "ProductName": "Azure Sentinel", "SystemAlertId": f"lab-{i}",
            "Entities": json.dumps([{"Type": "account", "Name": user.split("@")[0], "UPNSuffix": user.split("@")[1]},
                                    {"Type": "ip", "Address": ip}]),
            "Techniques": '["T1110"]'}


def test_sentinel_csv_export_is_ingested(tmp_path):
    p = tmp_path / "export.csv"
    _sentinel_csv(p, [_row(1, "Password spray from single IP"), _row(2, "Privileged role assigned")])
    recs = read_records(p)
    assert "TimeGenerated" in recs[0], "the ' [UTC]' header suffix must be stripped"
    alerts = load_alerts(p, tenant_id="lab")
    assert [a.title for a in alerts] == ["Password spray from single IP", "Privileged role assigned"]
    assert alerts[0].entities_of(EntityKind.user)[0].value == "lab.user@faisal-lab.onmicrosoft.com"
    assert alerts[0].technique_hints == ["T1110"]


def test_labelling_accepts_suggestions_resumes_and_skips(tmp_path):
    src, out = tmp_path / "export.csv", tmp_path / "private" / "labeled.jsonl"
    _sentinel_csv(src, [_row(1, "Password spray from single IP"), _row(2, "Privileged role assigned"),
                        _row(3, "Mass download")])
    answers = iter(["", "", "", "", "lab spray I ran myself",   # accept all suggestions for alert 1
                    "s",                                        # skip alert 2
                    "q"])                                       # quit at alert 3
    n = label_file(src, out, ask=lambda _: next(answers), say=lambda _: None)
    assert n == 1
    row = json.loads(out.read_text().splitlines()[0])
    assert row["label"]["disposition"] == "true_positive" and row["label"]["techniques"] == ["T1110.003"]
    assert row["label"]["notes"] == "lab spray I ran myself" and row["split"] in ("train", "test")

    answers = iter(["b", "l", "-", "n", "", "q"])              # resume: alert 1 is not asked again
    n = label_file(src, out, ask=lambda _: next(answers), say=lambda _: None)
    assert n == 1
    second = json.loads(out.read_text().splitlines()[1])
    assert second["label"] == {"disposition": "benign_positive", "severity": "low", "techniques": [],
                               "contain": False, "injection": False, "notes": ""}


def test_split_is_stable_per_alert_type():
    assert split_for("real:password-spray") == split_for("real:password-spray")


def _labeled(tmp_path):
    src, out = tmp_path / "export.csv", tmp_path / "labeled.jsonl"
    names = ["Password spray from single IP", "Privileged role assigned", "Brute force against VM",
             "Impossible travel", "Mass download", "Phishing link clicked"]
    _sentinel_csv(src, [_row(i, n, ip=f"203.0.113.{i + 10}") for i, n in enumerate(names)])
    label_file(src, out, ask=lambda _: "", say=lambda _: None)
    return out


def test_eval_on_a_custom_dataset(tmp_path):
    data = _labeled(tmp_path)
    rep = run_eval("heuristic", out_dir=tmp_path / "ev", split="all", dataset=data)
    assert rep["metrics"]["n"] == len(load_labeled(data)) and rep["dataset"] == str(data)
    assert (tmp_path / "ev" / "heuristic_labeled_all.json").exists()


def test_compare_reports_runs_paired_bootstrap(tmp_path):
    run_eval("heuristic", out_dir=tmp_path, split="test")
    base = tmp_path / "heuristic_test.json"
    other = tmp_path / "copy_test.json"
    meta = json.loads(base.read_text())
    meta["engine"] = "copy"
    other.write_text(json.dumps(meta))
    (tmp_path / "copy_test_predictions.jsonl").write_text((tmp_path / "heuristic_test_predictions.jsonl").read_text())
    table = compare_reports([base, other], n_boot=200)
    assert "`copy`" in table and "+0.000 [+0.000, +0.000]" in table, "identical runs must show a zero difference"


def test_private_test_alerts_never_reach_fine_tuning(tmp_path):
    data = _labeled(tmp_path)
    test_uids = {x.uid for x in load_labeled(data) if x.split == "test"}
    build_sft_dataset(tmp_path / "sft", per_template=1, extra=data)
    used = {json.loads(x)["meta"]["uid"] for f in ("train.jsonl", "val.jsonl")
            for x in (tmp_path / "sft" / f).read_text().splitlines() if x.strip()}
    assert not used & test_uids
