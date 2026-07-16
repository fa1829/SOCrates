"""Core data models. Every verdict is fully structured for explainability."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Alert:
    """A normalized IDS alert (from Suricata eve.json)."""
    alert_id: str
    timestamp: str
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    proto: str
    signature: str
    category: str
    severity: int  # Suricata: 1 = highest
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def summary_line(self) -> str:
        return (f"[{self.timestamp}] sev={self.severity} {self.signature} "
                f"({self.category}) {self.src_ip}:{self.src_port} -> "
                f"{self.dest_ip}:{self.dest_port}/{self.proto}")


@dataclass
class Verdict:
    """The agent's explainable decision for one alert.

    Every field exists so a human analyst can audit *why* the agent decided
    what it decided. This is the explainability contract of SOCrates.
    """
    alert_id: str
    verdict: str                 # true_positive | false_positive | needs_review
    severity: str                # critical | high | medium | low | informational
    confidence: float            # 0.0 - 1.0
    summary: str                 # one-line analyst-readable conclusion
    evidence: list[str]          # concrete observations supporting the verdict
    mitre_techniques: list[str]  # e.g. ["T1046 - Network Service Discovery"]
    recommended_actions: list[str]
    reasoning: str               # the agent's chain of reasoning, verbatim
    engine: str                  # "llm:<model>" or "heuristic"
    knowledge_used: list[str] = field(default_factory=list)  # RAG citations

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


VALID_VERDICTS = {"true_positive", "false_positive", "needs_review"}
VALID_SEVERITIES = {"critical", "high", "medium", "low", "informational"}
