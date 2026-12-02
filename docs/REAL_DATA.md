# Using your own Microsoft Sentinel alerts

Synthetic data tests the contract; your own alerts test whether the system is useful. This is the workflow for
alerts from a Sentinel lab or test tenant you are authorised to use.

## 1. Export alerts

In the Defender portal (**Investigation & response → Hunting → Advanced hunting**) or in the Log Analytics
workspace (**Logs**), run:

```kusto
SecurityAlert
| where TimeGenerated > ago(90d)
| project TimeGenerated, SystemAlertId, AlertName, AlertSeverity, Description, ProductName,
          ProviderName, Tactics, Techniques, Entities
| order by TimeGenerated asc
```

Export the results to CSV and save as `data/private/sentinel_alerts.csv`. `data/private/` is git-ignored. Do not
move the file anywhere tracked: it contains real usernames, IPs and tenant names.

Quick check:

```bash
socrates triage data/private/sentinel_alerts.csv --engine heuristic --report data/private/check.md
```

## 2. Label them

```bash
socrates label data/private/sentinel_alerts.csv --out data/private/labeled.jsonl
```

For each alert you see the facts and a suggestion from the rule engine; press Enter to accept or type your own
value. Write one line of *why* — it becomes the reasoning the fine-tuned model learns from. You can stop with `q`
and resume later. Label what you know happened: if you ran the password spray yourself, it is a true positive
for the purposes of the lab.

Alerts are split 70/30 **by alert type** (AlertName), so a detection rule is either in train or in test, never
both.

## 3. Evaluate on them

```bash
socrates eval --engine heuristic --dataset data/private/labeled.jsonl --split test --out data/private/eval
socrates eval --engine llm --model llama3.1:8b --dataset data/private/labeled.jsonl --split test --out data/private/eval
socrates compare data/private/eval/heuristic_labeled_test.json data/private/eval/ollama_llama3.1_8b_labeled_test.json
```

## 4. Train on them (optional)

```bash
socrates finetune build-dataset --out finetune/data --extra data/private/labeled.jsonl
```

Only the train split is added. On Colab, put the file at `MyDrive/socrates/private/labeled.jsonl`; the notebook
picks it up automatically.

## What to expect from a small lab

A lab with a few detection rules produces a few alert types. That is enough to check the system end to end and
to find mismatches between your real Sentinel output and the synthetic templates — the most valuable outcome. It
is not enough to measure accuracy with confidence: with 10 test alerts, one alert is 10 percentage points. To grow
the set, re-run your lab attacks with variations (different users, times, source IPs) and add a few benign
look-alikes (an admin's legitimate role change, a typo lockout).
