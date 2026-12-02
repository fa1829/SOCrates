"""The closed set of response actions SOCrates knows about.

A model may only *name* actions from this catalog; anything else is dropped
by the verifier. Each action declares its blast radius (``risk``) and how to
undo it, which the policy engine uses to decide whether a human must approve.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..models import EntityKind

Risk = Literal["low", "medium", "high"]


@dataclass(frozen=True)
class ActionSpec:
    name: str
    target_kinds: frozenset[EntityKind]
    risk: Risk
    reversible: bool
    rollback: str | None
    default_ttl_minutes: int | None
    description: str


_ANY = frozenset(EntityKind)

CATALOG: dict[str, ActionSpec] = {s.name: s for s in [
    ActionSpec("open_ticket", _ANY, "low", True, None, None,
               "Open or update a case in the client's ticketing system"),
    ActionSpec("notify_soc", _ANY, "low", True, None, None,
               "Page the on-shift L2/L3 analyst"),
    ActionSpec("notify_client", _ANY, "low", True, None, None,
               "Notify the client's escalation contact per the SLA"),
    ActionSpec("block_ip", frozenset({EntityKind.ip}), "medium", True, "unblock_ip", 24 * 60,
               "Block one external IP at the perimeter for a limited time"),
    ActionSpec("block_domain", frozenset({EntityKind.domain, EntityKind.url}), "medium", True,
               "unblock_domain", 24 * 60, "Add a domain/URL block indicator"),
    ActionSpec("block_file_hash", frozenset({EntityKind.file_hash}), "medium", True,
               "unblock_file_hash", 7 * 24 * 60, "Add a block indicator for a file hash"),
    ActionSpec("revoke_user_sessions", frozenset({EntityKind.user}), "medium", False, None, None,
               "Invalidate refresh tokens and sessions; the user must sign in again"),
    ActionSpec("isolate_host", frozenset({EntityKind.host}), "high", True, "release_host", None,
               "Network-isolate one endpoint (EDR keeps its own channel)"),
    ActionSpec("disable_user", frozenset({EntityKind.user}), "high", True, "enable_user", None,
               "Disable one account (blocks sign-in until re-enabled)"),
]}

ROLLBACKS = {"unblock_ip", "unblock_domain", "unblock_file_hash", "release_host", "enable_user"}


def spec(name: str) -> ActionSpec | None:
    return CATALOG.get(name)


def describe(names: list[str]) -> str:
    """Catalog lines for the prompt, restricted to what the tenant allows."""
    lines = []
    for n in names:
        s = CATALOG.get(n)
        if s:
            kinds = "any entity" if s.target_kinds == _ANY else "/".join(sorted(k.value for k in s.target_kinds))
            lines.append(f"- {s.name} (target: {kinds}; risk: {s.risk}): {s.description}")
    return "\n".join(lines)
