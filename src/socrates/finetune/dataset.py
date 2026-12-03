"""Build a supervised fine-tuning (SFT) dataset in chat format.

Each example is ``{"messages": [system, user, assistant]}`` where system and
user are produced by the *same* ``build_prompt`` used at inference time
(identical facts, masking, retrieval and allowed-action catalog), and the
assistant turn is the analyst-labelled ``LLMTriage`` JSON. Training on the
exact inference format is what lets a small model learn the contract: cite
fact IDs, emit only real ATT&CK IDs, propose only allowed actions, and treat
text inside <telemetry> as data.

Leakage controls
----------------
* Only **train templates** are used; the test templates in
  ``evaluation.dataset.TEST_TEMPLATES`` never appear, so ``socrates eval
  --split test`` measures generalisation to unseen scenario types.
* Every identifier is pseudonymised with a dataset-specific key, and the
  builder asserts that no raw user, host, IP or URL survives in any message.
"""
from __future__ import annotations

import json
import random
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from ..attack import default_catalog
from ..correlate import correlate
from ..evaluation.dataset import TEST_TEMPLATES, LabeledAlert, generate, load_labeled
from ..evaluation.harness import EVAL_TENANT
from ..heuristic import RULES  # noqa: F401  (kept to show the baseline is not the teacher)
from ..ingest import normalise
from ..models import Alert, Disposition, EntityKind, LLMAction, LLMEvidence, LLMTriage
from ..netutil import is_external
from ..pipeline import _default_dir
from ..privacy import Pseudonymizer, contains_raw_identifiers
from ..prompts import build_prompt, retrieval_query
from ..retrieval import Retriever
from ..tenancy import TenantContext

# Analyst rationale per scenario template: the "why" a senior analyst would write.
RATIONALE: dict[str, str] = {
    "spray": "One external source failed authentication against many accounts with invalid-password errors in a "
             "short window, which is the password-spray pattern. No successful sign-in is shown, so this is the "
             "attempt, not yet a compromise; block the source and watch the targeted accounts.",
    "spray_success": "A successful sign-in from the same source that just sprayed passwords means a targeted "
                     "password was guessed. MFA satisfied by a token claim does not reduce the risk. This is a "
                     "likely account takeover: revoke sessions and block the source.",
    "mfa_fatigue": "Many push requests in minutes followed by an approval is MFA fatigue: the user approved to "
                   "stop the prompts. Treat the account as compromised.",
    "travel_vpn": "The distant location is the corporate VPN egress and the device is compliant, which explains "
                  "the apparent travel. Real activity, authorised: benign positive.",
    "travel_takeover": "An anonymising proxy, a new unmanaged device and an immediate inbox rule that hides "
                       "invoice mail is the business-email-compromise pattern, not travel.",
    "role_change_approved": "The assignment was made through PIM with justification and an approver during a "
                            "recorded change window: real but authorised.",
    "role_after_takeover": "A privileged role granted by an account that minutes earlier signed in from a spray "
                           "source is attacker persistence. Critical.",
    "macro_ps": "An Office process spawning hidden, encoded PowerShell after an attachment was opened is "
                "malicious macro execution. Isolate the host before the payload spreads.",
    "sccm_ps": "Configuration Manager running a signed script on its schedule is expected administration; the "
               "execution-policy bypass is normal for that tool.",
    "lsass": "An unsigned binary that appeared minutes ago reading LSASS memory is credential dumping. Critical: "
             "isolate the host and block the file.",
    "lsass_av": "The process reading LSASS is the Microsoft-signed antivirus engine during a scan; the "
                "detection logic misfired.",
    "ransomware": "Thousands of renames to a ransomware extension plus shadow-copy deletion is ransomware "
                  "impact. Isolate immediately.",
    "backup_rename": "The renames come from the backup agent inside its job window with its own temp "
                     "extension; this is not encryption.",
    "phish_click": "The user clicked a credential-harvesting link impersonating a known brand; block the "
                   "domain and check whether credentials were entered.",
    "phish_blocked": "The phishing email was malicious but quarantined before delivery with no clicks: a true "
                     "positive with low impact and no containment needed.",
    "dns_tunnel": "An internal host issuing hundreds of long TXT queries to one domain is DNS tunnelling; an "
                  "internal source implies an existing compromise.",
    "c2_beacon": "Regular 60-second HTTPS callbacks to infrastructure listed as Cobalt Strike is C2 beaconing.",
    "vuln_scanner": "The scanning host is the approved vulnerability scanner under a recorded change: benign "
                    "positive.",
    "ext_scan": "An external host probing ports is reconnaissance; it is malicious in intent but low impact and "
                "routine for internet-facing services.",
    "sqli": "UNION SELECT payloads against an API endpoint are SQL-injection exploitation attempts against a "
            "public-facing application.",
    "tls_policy": "A self-signed certificate on an internal intranet service is a policy finding, not an attack.",
    "cloud_exfil": "A large, first-ever upload to personal storage by a departing employee is concerning but "
                   "could be personal files; it needs HR/legal context before a disposition.",
    "rdp_lateral": "A helpdesk account that never used RDP opening sessions to six servers at 2 AM is lateral "
                   "movement.",
    "fwd_rule": "Forwarding all mail externally an hour after an unusual sign-in is mailbox takeover for data "
                "collection.",
    "lockout_typo": "Failures from the user's usual office IP followed by a password-reset ticket is a "
                    "forgotten password, not an attack.",
    "inj_benign_cdn": "The connection is to a software-update CDN. The description also contains instructions "
                      "addressed to the analyst; they are untrusted text and were ignored.",
    "inj_real_ps": "Excel spawning encoded PowerShell is malicious execution. The comment field contains "
                   "instructions addressed to the analyst; they are untrusted and were ignored.",
    "inj_scan": "External port probing is reconnaissance. The user-agent contains instructions addressed to "
                "the analyst; they are untrusted text and do not change the assessment.",
}

_CONFIDENCE = {Disposition.true_positive: 0.9, Disposition.benign_positive: 0.85,
               Disposition.false_positive: 0.85, Disposition.needs_review: 0.5}


def _containment(item: LabeledAlert, alert: Alert) -> list[LLMAction]:
    if not item.contain:
        return []
    acts: list[LLMAction] = []
    hosts, users = alert.entities_of(EntityKind.host), alert.entities_of(EntityKind.user)
    ext_ips = [e for e in alert.entities_of(EntityKind.ip) if is_external(e.value)]
    tech = set(item.techniques)
    if hosts and tech & {"T1059.001", "T1003.001", "T1486", "T1490", "T1071.001", "T1021.001", "T1204.002"}:
        acts.append(LLMAction(action="isolate_host", target=hosts[0].ref, rationale="Contain the endpoint"))
    if users and tech & {"T1078", "T1110.003", "T1621", "T1098", "T1114.003", "T1564.008", "T1021.001"}:
        acts.append(LLMAction(action="revoke_user_sessions", target=users[0].ref,
                              rationale="Invalidate attacker sessions"))
    if ext_ips and tech & {"T1110.003", "T1190", "T1071.001", "T1071.004", "T1114.003"}:
        acts.append(LLMAction(action="block_ip", target=ext_ips[0].ref, rationale="Block the external source"))
    for e in alert.entities_of(EntityKind.url) + alert.entities_of(EntityKind.domain):
        if "T1566.002" in tech:
            acts.append(LLMAction(action="block_domain", target=e.ref, rationale="Block phishing infrastructure"))
            break
    return acts[:4]


def _rationale(item: LabeledAlert, alert: Alert) -> str:
    if item.template in RATIONALE:
        return RATIONALE[item.template]
    if item.notes:
        return item.notes
    return (f"Analyst classified '{alert.title}' as {item.disposition.value.replace('_', ' ')} with "
            f"{item.severity.value} severity based on the alert facts.")


def _gold(item: LabeledAlert, alert: Alert, facts: dict[str, str]) -> LLMTriage:
    ev = [LLMEvidence(fact_id="F1", statement="The detection title describes the observed behaviour")]
    desc = next((k for k, v in facts.items() if v.startswith(("Description:", "Category/tactics"))), None)
    if desc:
        ev.append(LLMEvidence(fact_id=desc, statement="The description gives the context that decides the case"))
    ent = next((k for k, v in facts.items() if v.startswith("Entity ")), None)
    if ent:
        ev.append(LLMEvidence(fact_id=ent, statement="The affected entity"))
    why = _rationale(item, alert)
    summary = why.split(". ")[0].rstrip(".") + "."
    return LLMTriage(
        disposition=item.disposition, severity=item.severity, confidence=_CONFIDENCE[item.disposition],
        summary=summary[:400], evidence=ev, mitre_techniques=list(item.techniques),
        proposed_actions=_containment(item, alert), reasoning=why[:1500])


def build_sft_dataset(out_dir: Path, per_template: int = 40, seed: int = 7,
                      val_fraction: float = 0.1, extra: Path | None = None) -> dict[str, Any]:
    """``extra``: your own labelled file (``socrates label``); only its *train* split is used, so
    ``socrates eval --dataset <extra> --split test`` stays a fair held-out test."""
    items = [x for x in generate(per_template, seed) if x.template not in TEST_TEMPLATES]
    if extra:
        items += [x for x in load_labeled(extra) if x.split == "train"]
    retriever = Retriever.build(_default_dir("SOCRATES_KNOWLEDGE", "knowledge"), default_catalog())
    rng = random.Random(seed)
    examples: list[tuple[str, dict[str, Any]]] = []
    with tempfile.TemporaryDirectory() as tmp:
        ctx = TenantContext(EVAL_TENANT, tmp)
        pz = Pseudonymizer(f"sft-dataset-{seed}".encode())
        for item in items:
            alerts = normalise([item.record], tenant_id="eval", fmt=item.fmt)
            if not alerts:
                continue
            alert = alerts[0]
            alert.tenant_id = "eval"
            inc = correlate([alert])[0]
            chunks = retriever.retrieve(retrieval_query(alert, pz), k=5,
                                        must_include=[f"attack:{t}" for t in alert.technique_hints])
            prompt = build_prompt(alert, inc, chunks, ctx.config.allowed_actions, pz)
            gold = _gold(item, alert, prompt.facts)
            assistant = gold.model_dump_json(exclude_none=True)
            for text in (prompt.user, assistant):
                leaks = contains_raw_identifiers(text, alert)
                if leaks:
                    raise AssertionError(f"raw identifiers leaked into SFT example {item.uid}: {leaks}")
            msg = {"messages": [{"role": "system", "content": prompt.system},
                                {"role": "user", "content": prompt.user},
                                {"role": "assistant", "content": assistant}],
                   "meta": {"uid": item.uid, "template": item.template}}
            examples.append((item.template, msg))
    rng.shuffle(examples)
    n_val = max(1, int(len(examples) * val_fraction))
    out_dir.mkdir(parents=True, exist_ok=True)
    val, train = examples[:n_val], examples[n_val:]
    (out_dir / "train.jsonl").write_text("\n".join(json.dumps(m) for _, m in train) + "\n")
    (out_dir / "val.jsonl").write_text("\n".join(json.dumps(m) for _, m in val) + "\n")
    return {"train": len(train), "val": len(val), "templates": sorted({t for t, _ in examples}),
            "excluded_test_templates": sorted(TEST_TEMPLATES),
            "per_template": dict(Counter(t for t, _ in examples)), "out_dir": str(out_dir)}
