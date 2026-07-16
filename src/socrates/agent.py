"""The triage agent: perceive -> retrieve -> reason -> decide -> explain.

Design principles
-----------------
1. Structured output only: the LLM must answer in a strict JSON schema; the
   schema is validated and any failure falls back to the transparent heuristic.
2. Grounding (RAG): relevant MITRE/playbook chunks are injected into the
   prompt and *cited* in the verdict (knowledge_used) for explainability.
3. Least agency: the agent recommends actions; execution requires a human
   (see hitl.py). This directly addresses OWASP LLM08: Excessive Agency.
"""
from __future__ import annotations
import sys

from . import heuristic
from .llm import OllamaClient, extract_json
from .models import Alert, Verdict, VALID_VERDICTS, VALID_SEVERITIES
from .rag import KnowledgeBase

_PROMPT = """You are SOCrates, a Tier-1 SOC analyst AI. Triage the following IDS alert.

## Alert
{alert}

## Correlation context
{correlation}

## Relevant knowledge base excerpts (cite these in your evidence when used)
{knowledge}

## Instructions
Respond with ONLY a JSON object, no prose, matching exactly this schema:
{{
  "verdict": "true_positive" | "false_positive" | "needs_review",
  "severity": "critical" | "high" | "medium" | "low" | "informational",
  "confidence": <float 0.0-1.0>,
  "summary": "<one sentence conclusion an analyst can read at a glance>",
  "evidence": ["<concrete observation 1>", "..."],
  "mitre_techniques": ["T#### - Name", "..."],
  "recommended_actions": ["<specific, safe, reversible action>", "..."],
  "reasoning": "<your step-by-step reasoning, 2-5 sentences>"
}}
Be conservative: if evidence is ambiguous, use "needs_review". Never invent
indicators that are not present in the alert or context."""


class TriageAgent:
    def __init__(self, knowledge_dir: str, llm: OllamaClient | None = None):
        self.kb = KnowledgeBase(knowledge_dir)
        self.llm = llm or OllamaClient()
        self.llm_ready = self.llm.is_available()

    def triage(self, alert: Alert, related: list[Alert]) -> Verdict:
        related_count = len(related)
        if not self.llm_ready:
            return heuristic.analyze(alert, related_count)

        chunks = self.kb.retrieve(f"{alert.signature} {alert.category}")
        knowledge_txt = "\n\n".join(
            f"[{c.source}]\n{c.text}" for c in chunks) or "(none found)"
        correlation = (
            f"{related_count} alert(s) from {alert.src_ip} in this batch:\n" +
            "\n".join(f"- {a.signature}" for a in related[:8]))

        prompt = _PROMPT.format(alert=alert.summary_line(),
                                correlation=correlation,
                                knowledge=knowledge_txt)
        
        try:
            raw = self.llm.generate(prompt)
            data = extract_json(raw)
            verdict = self._validate(alert, data, [c.source for c in chunks])
            if verdict:
                return verdict
            print(f"  [warn] LLM output failed schema validation for {alert.alert_id}; "
                  f"falling back to heuristic", file=sys.stderr)
        except Exception as exc:
            print(f"  [warn] LLM call failed for {alert.alert_id}: {exc}; "
                  f"falling back to heuristic", file=sys.stderr)
       
        # Any LLM failure -> transparent fallback, never a crash.
        v = heuristic.analyze(alert, related_count)
        v.reasoning = "LLM output invalid or unreachable; fell back to heuristic. " + v.reasoning
        return v

    def _validate(self, alert: Alert, data: dict | None,
                  sources: list[str]) -> Verdict | None:
        """Schema validation = the safety boundary between the LLM and the SOC."""
        if not isinstance(data, dict):
            return None
        if data.get("verdict") not in VALID_VERDICTS:
            return None
        if data.get("severity") not in VALID_SEVERITIES:
            return None
        try:
            confidence = max(0.0, min(1.0, float(data.get("confidence", 0))))
        except (TypeError, ValueError):
            return None
        return Verdict(
            alert_id=alert.alert_id,
            verdict=data["verdict"],
            severity=data["severity"],
            confidence=confidence,
            summary=str(data.get("summary", ""))[:300],
            evidence=[str(e) for e in data.get("evidence", [])][:10],
            mitre_techniques=[str(t) for t in data.get("mitre_techniques", [])][:6],
            recommended_actions=[str(a) for a in data.get("recommended_actions", [])][:6],
            reasoning=str(data.get("reasoning", ""))[:1500],
            engine=self.llm.name,
            knowledge_used=sources,
        )
