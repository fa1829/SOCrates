"""Tamper-evident audit log.

Every verdict and every human decision is appended as JSONL with a hash chain
(each entry includes the SHA-256 of the previous entry). If any past entry is
edited, the chain breaks -- a lightweight integrity control that resonates
with auditors and interviewers alike.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path = "audit_log.jsonl"):
        self.path = Path(path)
        self._prev_hash = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "GENESIS"
        lines = [ln for ln in self.path.read_text().splitlines() if ln.strip()]
        if not lines:
            return "GENESIS"
        return json.loads(lines[-1])["entry_hash"]

    def record(self, event_type: str, payload: dict) -> dict:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": event_type,   # verdict | action_proposed | human_decision
            "payload": payload,
            "prev_hash": self._prev_hash,
        }
        entry["entry_hash"] = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()).hexdigest()
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        self._prev_hash = entry["entry_hash"]
        return entry

    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for line in self.path.read_text().splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            claimed = entry.pop("entry_hash")
            if entry.get("prev_hash") != prev:
                return False
            recomputed = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()).hexdigest()
            if recomputed != claimed:
                return False
            prev = claimed
        return True
