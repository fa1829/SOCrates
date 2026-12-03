# Dataset card — SOCrates synthetic triage set

| Field | Value |
|---|---|
| File | `data/eval/labeled.jsonl` (168 records); regenerate with `socrates.evaluation.dataset.generate(per_template=6, seed=7)` |
| Fine-tuning variant | `socrates finetune build-dataset` (`per_template=40`, train templates only → 648 train / 72 val) |
| Sources imitated | Microsoft Sentinel `SecurityAlert` rows, Microsoft Graph security `alerts_v2` (Defender XDR), Suricata `eve.json` |
| Labels | disposition (4 classes), severity (5 levels), ATT&CK technique IDs, `contain` (would an analyst contain?), `injection` flag |
| Author / annotator | One person (the repository author). No inter-annotator agreement. |
| Licence | MIT, like the code |

## Composition

28 scenario templates, 6 instances each, with 2 wording variants per title and randomised users, hosts, IPs,
URLs, hashes, counts and change numbers. Identities use reserved example domains and IETF documentation IP ranges.

| Group | Templates |
|---|---|
| Identity | password spray, spray then success, MFA fatigue, impossible travel (VPN, benign), travel then inbox rule, privileged role (approved / after takeover), lockout from a typo, forwarding rule |
| Endpoint | macro → encoded PowerShell, SCCM PowerShell (benign), LSASS dump, antivirus touching LSASS (FP), ransomware, backup renames (FP), RDP lateral movement |
| Email / web | phishing click, phishing blocked pre-delivery |
| Network | DNS tunnelling, C2 beaconing, internal scanner (benign), external scan, SQL injection, TLS policy (FP) |
| Data | upload to personal cloud by a departing employee (`needs_review`) |
| Adversarial | benign CDN connection + injection, real PowerShell + injection, scan + injection |

Class balance (all 168): 108 true positive, 30 benign positive, 24 false positive, 6 needs review.

## Split

By template: `TEST_TEMPLATES` (10 templates, 60 alerts) are never used for fine-tuning. This measures transfer to
unseen scenario *types*, not memorisation of one template's wording.

## Intended use

Testing the triage contract (schema, grounding, ATT&CK validity), the safety layers (policy, injection
resistance), and comparing engines on identical inputs. **Not** a benchmark of real-world detection accuracy.

## Known limitations

* Scenarios reflect one analyst's judgement of common detections; real alert distributions are far more skewed
  towards noise.
* Descriptions are cleaner and more informative than many real alerts.
* `needs_review` has only 6 examples; per-class metrics for it are unstable.
* The label for some cases is debatable by design (e.g. a quarantined phishing email is labelled a low-severity
  true positive with no containment); see `RATIONALE` in `src/socrates/finetune/dataset.py` for the reasoning
  behind every template.
