"""Tamper-evident, per-tenant audit log.

Every verdict, policy decision, approval and connector call is appended as a
JSON line whose ``entry_hash`` covers the entry and the previous entry's hash.
Editing, deleting or reordering any past line breaks the chain, and
``verify()`` reports the first bad line.

Scope of the guarantee: a hash chain detects tampering by someone who cannot
also recompute every later hash. Anyone with write access *and* the code can
rewrite the whole chain. Production deployments should anchor the head hash
externally (WORM storage, a SIEM, or a signed checkpoint) -- see
``head()`` and docs/THREAT_MODEL.md.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

GENESIS = "GENESIS"


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


class AuditLog:
    _locks: ClassVar[dict[str, threading.Lock]] = {}

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = self._locks.setdefault(str(self.path.resolve()), threading.Lock())

    def _tail(self) -> tuple[str, int]:
        if not self.path.exists():
            return GENESIS, 0
        last, n = None, 0
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last, n = line, n + 1
        return (json.loads(last)["entry_hash"], n) if last else (GENESIS, 0)

    def record(self, event_type: str, payload: dict[str, Any], actor: str = "socrates") -> dict[str, Any]:
        with self._lock:
            prev, seq = self._tail()
            entry = {
                "seq": seq,
                "ts": datetime.now(UTC).isoformat(timespec="seconds"),
                "event_type": event_type,
                "actor": actor,
                "payload": payload,
                "prev_hash": prev,
            }
            entry["entry_hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")
            return entry

    def verify(self) -> tuple[bool, int | None]:
        """(valid, first_bad_line_index)."""
        if not self.path.exists():
            return True, None
        prev = GENESIS
        with self.path.open(encoding="utf-8") as f:
            for i, line in enumerate(x for x in f if x.strip()):
                try:
                    entry = json.loads(line)
                    claimed = entry.pop("entry_hash")
                except (json.JSONDecodeError, KeyError):
                    return False, i
                if entry.get("prev_hash") != prev or entry.get("seq") != i:
                    return False, i
                if hashlib.sha256(_canonical(entry)).hexdigest() != claimed:
                    return False, i
                prev = claimed
        return True, None

    def head(self) -> str:
        """Current head hash -- publish it somewhere you don't control to anchor the chain."""
        return self._tail()[0]

    def entries(self, event_type: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows = [json.loads(x) for x in self.path.read_text(encoding="utf-8").splitlines() if x.strip()]
        if event_type:
            rows = [r for r in rows if r["event_type"] == event_type]
        return rows[-limit:]
