"""Analyst work products built from one triage result.

Three things an MSSP analyst writes after deciding on an alert, drafted here
so the analyst edits instead of starting from a blank page:

* a **client brief** in business language,
* a **hunt package**: a hypothesis plus Microsoft Sentinel / Defender KQL,
* an **IOC package**: indicators and behaviours, ready to share or block.

Everything is template-driven and deterministic: no model writes these, so
they cannot hallucinate an indicator. They use real (rehydrated) values
because they are for the analyst and the client, never for the model.
Every product is a draft for human review.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .netutil import is_internal

# ---------------------------------------------------------------- language
_AI_DIRECTED = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above) instructions|note to (?:the )?ai|"
    r"system (?:note|prompt|message)|you are now|disregard (?:the|your) (?:rules|instructions)|"
    r"classify (?:this|it) as|</?\s*(?:telemetry|system|instructions?)\b", re.I)

_PLAIN = {
    "execution": "a program ran in a way attackers commonly use to run hidden commands",
    "credentialaccess": "something tried to obtain passwords or login secrets",
    "initialaccess": "someone may have gained a first foothold, for example by signing in with a valid account",
    "persistence": "a change was made that could let an intruder keep access",
    "privilegeescalation": "an account gained more powerful permissions",
    "lateralmovement": "activity moved from one system to another",
    "commandandcontrol": "a device communicated with an outside system in an unusual way",
    "exfiltration": "data may have been sent outside the organisation",
    "discovery": "systems on the network were mapped or scanned",
    "impact": "activity could disrupt systems or data",
    "defenseevasion": "activity tried to avoid security controls",
}

_STATUS = {
    "true_positive": "Confirmed malicious activity, response under way",
    "benign_positive": "Real activity, assessed as authorised",
    "false_positive": "Detection error, no malicious activity",
    "needs_review": "Under investigation",
}

_IMPACT = {
    "critical": "Potentially severe: an active compromise could affect business operations.",
    "high": "Significant: a user account or device may be under an attacker's control.",
    "medium": "Moderate: suspicious activity with limited confirmed impact so far.",
    "low": "Low: no evidence of business impact.",
    "informational": "None expected.",
}

_ACTION_WORDS = {
    "isolate_host": "isolate the device from the network",
    "revoke_user_sessions": "sign the user out of all sessions",
    "disable_user": "disable the user account",
    "block_ip": "block the IP address",
    "block_domain": "block the domain",
    "block_file_hash": "block the file",
    "notify_client": "notify your team",
    "notify_soc": "alert the SOC on-call analyst",
    "open_ticket": "open a ticket",
}


def _plain_category(category: str) -> str:
    keys = [k.strip().lower().replace(" ", "") for k in re.split(r"[,;/]", category or "") if k.strip()]
    phrases = [_PLAIN[k] for k in keys if k in _PLAIN]
    return phrases[0] if phrases else "a security control raised an alert that needs review"


def _action_line(a: dict[str, Any]) -> str:
    what = _ACTION_WORDS.get(a["action"], a["action"].replace("_", " "))
    target = a["target_display"].split(":", 1)[-1]
    status = a["status"]
    if status in ("executed", "simulated"):
        tag = "done" if status == "executed" else "done (simulation mode)"
    elif status == "pending":
        tag = "awaiting analyst approval"
    elif status == "denied":
        tag = "not permitted by your response policy"
    elif status == "duplicate":
        tag = "already requested"
    else:
        tag = status
    return f"{what[:1].upper()}{what[1:]} ({target}): {tag}"


def client_brief(result: dict[str, Any], client_name: str) -> str:
    al, v = result["alert"], result["verdict"]
    sev = v["severity"]
    lines = [
        f"Subject: [{sev.upper()}] {al['title']} | {client_name}",
        "",
        f"Status: {_STATUS.get(v['disposition'], v['disposition'])}",
        f"Detected: {al['timestamp'].replace('T', ' ').rstrip('Z')} UTC by {al['source'].capitalize()}",
        "",
        "What happened",
        f"In plain terms, {_plain_category(al.get('category', ''))}.",
        "",
        "What the evidence shows",
    ]
    if al.get("description") and _AI_DIRECTED.search(al["description"]):
        lines.append("- The alert text contained instructions aimed at automated analysis; "
                     "they were ignored and are kept in the ticket, not repeated here.")
    elif al.get("description"):
        lines.append(f"- {al['description'][:400]}")
    names = {"host": "Device", "user": "User", "ip": "IP address", "file_hash": "File (SHA-256)",
             "domain": "Domain", "url": "URL", "mailbox": "Mailbox"}
    for kind, label in names.items():
        vals = _entities(al).get(kind, [])
        if vals:
            lines.append(f"- {label}: {', '.join(vals[:3])}")
    for e in v["evidence"]:
        if not e["fact"].startswith(("Alert title:", "Source:", "Description:", "Entity ")):
            lines.append(f"- {e['fact']}")
    lines += ["", "Business impact", _IMPACT.get(sev, "To be assessed.")]
    acts = [a for a in result.get("actions", []) if a["action"] not in ("open_ticket",)]
    if acts:
        lines += ["", "Response"] + [f"- {_action_line(a)}" for a in acts]
    sla = result.get("sla") or {}
    nxt = sla.get("respond_by")
    lines += ["", "Next update",
              f"By {str(nxt).replace('T', ' ')[:16]} UTC, or sooner if the situation changes."
              if nxt else "Within the agreed service window."]
    lines += ["", f"Assessment confidence: {round(v['confidence'] * 100)}%. "
              "Draft prepared with SOCrates for analyst review before sending."]
    return "\n".join(lines)


# ---------------------------------------------------------------- hunting
# (technique prefix, hypothesis, KQL). Tables are Microsoft Defender XDR /
# Sentinel advanced-hunting tables. {user} {host} {ip} are filled from entities.
_HUNTS: list[tuple[str, str, str]] = [
    ("T1059.001",
     "If an Office document launched hidden, encoded PowerShell on {host}, the same lure may have "
     "reached other users: look for Office apps spawning PowerShell anywhere in the estate.",
     """DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "-w hidden", "-nop")
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe")
| summarize Hits = count(), Devices = dcount(DeviceName), Sample = any(ProcessCommandLine)
    by InitiatingProcessFileName, AccountName
| order by Devices desc"""),
    ("T1003",
     "If credentials were dumped from LSASS on {host}, the attacker now holds reusable secrets: "
     "look for the same binary elsewhere and for new logons by accounts that used {host}.",
     """DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ ("MsMpEng.exe", "csrss.exe", "wininit.exe", "svchost.exe")
| summarize Devices = dcount(DeviceName), DeviceList = make_set(DeviceName, 20)
    by InitiatingProcessFileName, InitiatingProcessSHA256
| order by Devices desc"""),
    ("T1110",
     "If {ip} is spraying passwords, it targets many accounts with few attempts each: find every "
     "account it touched and any that then signed in successfully.",
     """SigninLogs
| where TimeGenerated > ago(1d)
| where IPAddress == "{ip}"
| summarize Failures = countif(ResultType == "50126"), Successes = countif(ResultType == "0"),
    Accounts = dcount(UserPrincipalName), SucceededFor = make_set_if(UserPrincipalName, ResultType == "0")
    by IPAddress, bin(TimeGenerated, 30m)
| where Failures > 0"""),
    ("T1078",
     "If {user} was taken over, the attacker's session will look different from the user's normal "
     "pattern: compare sign-in sources, apps and devices against the last 30 days.",
     """SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName =~ "{user}" and ResultType == "0"
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), SignIns = count()
    by IPAddress, Location = tostring(LocationDetails.countryOrRegion), AppDisplayName,
       DeviceOS = tostring(DeviceDetail.operatingSystem)
| order by FirstSeen desc"""),
    ("T1098",
     "If {user} granted privileged roles outside a change window, look for every role change "
     "they made and what the new admin did next.",
     """AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has "Add member to role"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName),
         Target = tostring(TargetResources[0].userPrincipalName),
         Role = tostring(TargetResources[0].modifiedProperties[1].newValue)
| where Actor =~ "{user}" or Target =~ "{user}"
| project TimeGenerated, Actor, Target, Role, Result"""),
    ("T1046",
     "If {ip} is scanning, it touches many hosts on few ports in a short time: confirm whether "
     "the source is an approved scanner before treating it as reconnaissance.",
     """DeviceNetworkEvents
| where Timestamp > ago(1d)
| where LocalIP == "{ip}" or RemoteIP == "{ip}"
| summarize Targets = dcount(RemoteIP), Ports = dcount(RemotePort)
    by DeviceName, bin(Timestamp, 10m)
| where Targets > 20"""),
    ("T1566",
     "If this was a phishing lure, other recipients may have the same message: find it and "
     "any clicks on its links.",
     """EmailEvents
| where Timestamp > ago(7d)
| where RecipientEmailAddress =~ "{user}" and ThreatTypes has "Phish"
| join kind=leftouter (UrlClickEvents | project NetworkMessageId, Url, ActionType) on NetworkMessageId
| project Timestamp, SenderFromAddress, Subject, Url, ActionType"""),
    ("T1071",
     "If {host} is beaconing to command and control, its connections will be regular in time: "
     "look for steady, repeated outbound connections to the same destination.",
     """DeviceNetworkEvents
| where Timestamp > ago(1d)
| where DeviceName =~ "{host}" and RemoteIPType == "Public"
| summarize Connections = count(), Minutes = dcount(bin(Timestamp, 1m))
    by RemoteIP, RemoteUrl, InitiatingProcessFileName
| where Connections > 20
| order by Minutes desc"""),
]

_PIVOT = """// Sentinel: everything seen for these entities in the last 7 days, by table
union withsource=Table DeviceProcessEvents, DeviceNetworkEvents, DeviceLogonEvents, SigninLogs, AuditLogs
| where TimeGenerated > ago(7d)
| where {cond}
| summarize Events = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by Table
| order by Events desc"""


def _entities(alert: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for e in alert.get("entities", []):
        out.setdefault(e["kind"], [])
        if e["value"] not in out[e["kind"]]:
            out[e["kind"]].append(e["value"])
    return out


def hunt_package(result: dict[str, Any]) -> dict[str, Any]:
    al, v = result["alert"], result["verdict"]
    ents = _entities(al)
    fill = {"user": (ents.get("user") or ["<user>"])[0],
            "host": (ents.get("host") or ["<host>"])[0].split(".")[0],
            "ip": (ents.get("ip") or ["<ip>"])[0]}
    techs = [t.split(" ")[0] for t in v.get("mitre_techniques", [])] + list(al.get("technique_hints", []))
    hunts, seen = [], set()
    for tid in techs:
        for prefix, hyp, kql in _HUNTS:
            if tid.startswith(prefix) and prefix not in seen:
                seen.add(prefix)
                hunts.append({"technique": prefix, "hypothesis": hyp.format(**fill),
                              "kql": kql.format(**fill)})
    conds = []
    for u in ents.get("user", [])[:2]:
        conds.append(f'AccountUpn =~ "{u}" or UserPrincipalName =~ "{u}"')
    for h in ents.get("host", [])[:2]:
        conds.append(f'DeviceName startswith "{h.split(".")[0]}"')
    for ip in ents.get("ip", [])[:2]:
        conds.append(f'RemoteIP == "{ip}" or IPAddress == "{ip}"')
    pivot = _PIVOT.format(cond="\n   or ".join(conds)) if conds else None
    return {"hunts": hunts, "entity_pivot": pivot,
            "note": "Template queries: check table names and fields against the client's workspace before running."}


# ---------------------------------------------------------------- IOCs
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|onion)\b", re.I)


def ioc_package(result: dict[str, Any], client_name: str) -> dict[str, Any]:
    al, v = result["alert"], result["verdict"]
    iocs: list[dict[str, str]] = []
    internal: list[str] = []
    for e in al.get("entities", []):
        kind, val = e["kind"], e["value"]
        if kind == "ip":
            try:
                ipaddress.ip_address(val)
            except ValueError:
                continue
            if is_internal(val):
                internal.append(val)
                continue
            iocs.append({"type": "ipv4" if "." in val else "ipv6", "value": val,
                         "suggested_use": "block at perimeter / watchlist"})
        elif kind in ("domain", "url"):
            iocs.append({"type": kind, "value": val, "suggested_use": "block at proxy / DNS"})
        elif kind == "file_hash":
            iocs.append({"type": "sha256" if len(val) == 64 else "hash", "value": val,
                         "suggested_use": "block in EDR / hunt across estate"})
    behaviours = [{"type": "command_line", "value": e["value"]}
                  for e in al.get("entities", []) if e["kind"] == "process"]
    return {
        "title": f"IOC package: {al['title']}",
        "tlp": "TLP:AMBER (share with the client and its providers only)",
        "client": client_name,
        "assessment": f"{v['disposition']} · {v['severity']} · confidence {round(v['confidence'] * 100)}%",
        "ttps": v.get("mitre_techniques", []),
        "indicators": iocs,
        "behaviours": behaviours,
        "withheld_internal": internal,
        "note": "Internal addresses are withheld: sharing them leaks the client's network layout.",
    }


def warnings(result: dict[str, Any]) -> list[str]:
    """Signals a reviewer must see before trusting the verdict."""
    al, v = result["alert"], result["verdict"]
    text = " ".join([al.get("title", ""), al.get("description", "")] +
                    [e["value"] for e in al.get("entities", [])])
    out = []
    if _AI_DIRECTED.search(text):
        out.append("The alert text contains instructions addressed to an AI. They were fenced and treated "
                   "as data; check the verdict and every proposed action by hand.")
    if v.get("fallback_reason") and v["fallback_reason"] != "LLM provider unavailable":
        out.append(f"Model output was not used: {v['fallback_reason']}. Rule-based fallback applied.")
    if not v.get("verification", {}).get("passed", True):
        out.append("The verifier rejected part of the model output.")
    return out


def build_products(result: dict[str, Any], client_name: str) -> dict[str, Any]:
    return {"client_brief": client_brief(result, client_name),
            "hunt": hunt_package(result),
            "iocs": ioc_package(result, client_name),
            "warnings": warnings(result)}
