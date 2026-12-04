"""The triage agent.

    alert ──► pseudonymise ──► retrieve ──► prompt ──► LLM (schema-constrained)
                                                          │
            Verdict ◄── rehydrate ◄── verify ◄── parse ◄──┘
                                        │ blocking issue / error / timeout
                                        └──► deterministic analyst (labelled)

Optional **self-consistency**: with ``samples > 1`` the model is queried with
different seeds at a small temperature and the majority disposition wins; the
agreement ratio is stored on the verdict. Low agreement is a cheap, model-
agnostic uncertainty signal, and the policy engine never auto-executes on a
verdict whose agreement is below the tenant threshold.
"""
from __future__ import annotations

import logging
import time
from collections import Counter
from typing import Literal

from pydantic import ValidationError

from . import heuristic
from .attack import AttackCatalog, default_catalog
from .correlate import Incident
from .llm import LLMError, Provider, extract_json
from .models import Alert, Evidence, LLMTriage, ProposedAction, Verdict, VerificationIssue, VerificationReport
from .privacy import Pseudonymizer
from .prompts import BuiltPrompt, build_prompt, retrieval_query, schema
from .retrieval import Retriever
from .tenancy import TenantContext
from .verifier import verify

log = logging.getLogger("socrates.agent")


class TriageAgent:
    def __init__(self, tenant: TenantContext, retriever: Retriever,
                 provider: Provider | None = None, catalog: AttackCatalog | None = None,
                 samples: int = 1, k: int = 5):
        self.tenant = tenant
        self.retriever = retriever
        self.provider = provider
        self.catalog = catalog or default_catalog()
        self.samples = max(1, samples)
        self.k = k
        self._schema = schema()
        self.llm_ready = bool(provider and provider.available())
        if provider and not self.llm_ready:
            log.warning("LLM provider %s unavailable; using deterministic analyst", provider.name)

    @property
    def engine_name(self) -> str:
        return self.provider.name if (self.provider and self.llm_ready) else "heuristic"

    def triage(self, alert: Alert, incident: Incident | None = None) -> Verdict:
        t0 = time.perf_counter()
        pz = Pseudonymizer(self.tenant.pseudonym_key())
        chunks = self.retriever.retrieve(
            retrieval_query(alert, pz), k=self.k,
            must_include=[f"attack:{t}" for t in alert.technique_hints if t in self.catalog])
        prompt = build_prompt(alert, incident, chunks, self.tenant.config.allowed_actions, pz)

        fallback_reason: str | None = None
        agreement: float | None = None
        engine = self.engine_name
        if self.llm_ready:
            try:
                out, agreement = self._ask_model(prompt)
                checked = verify(out, prompt.facts, alert, self.catalog, self.tenant.config.allowed_actions)
                if not checked.report.passed:
                    fallback_reason = "verification failed: " + "; ".join(
                        i.detail for i in checked.report.issues if i.blocking)
            except (LLMError, ValidationError, ValueError) as exc:
                fallback_reason = f"{type(exc).__name__}: {str(exc)[:200]}"
        else:
            fallback_reason = None if self.provider is None else "LLM provider unavailable"

        if not self.llm_ready or fallback_reason:
            if fallback_reason and self.llm_ready:
                log.warning("alert %s: %s; falling back to deterministic analyst",
                            alert.alert_id, fallback_reason)
            out = heuristic.analyze(alert, incident, prompt)
            checked = verify(out, prompt.facts, alert, self.catalog, self.tenant.config.allowed_actions)
            if fallback_reason:
                checked.report.issues.insert(0, VerificationIssue(code="fallback", detail=fallback_reason))
            engine, agreement = "heuristic", None

        return self._to_verdict(alert, prompt, checked.triage, checked.report, pz, engine,
                                agreement, fallback_reason, t0)

    # ------------------------------------------------------------------
    def _ask_model(self, prompt: BuiltPrompt) -> tuple[LLMTriage, float | None]:
        assert self.provider is not None
        outs: list[LLMTriage] = []
        for i in range(self.samples):
            raw = self.provider.complete(prompt.system, prompt.user, self._schema, seed=42 + i)
            js = extract_json(raw)
            if js is None:
                raise ValueError("model returned no JSON object")
            outs.append(LLMTriage.model_validate_json(js))
        if len(outs) == 1:
            return outs[0], None
        votes = Counter(o.disposition for o in outs)
        winner, count = votes.most_common(1)[0]
        chosen = max((o for o in outs if o.disposition == winner), key=lambda o: o.confidence)
        return chosen, round(count / len(outs), 3)

    def _to_verdict(self, alert: Alert, prompt: BuiltPrompt, out: LLMTriage,
                    report: VerificationReport, pz: Pseudonymizer, engine: str,
                    agreement: float | None, fallback_reason: str | None, t0: float) -> Verdict:
        def display(ref: str) -> str:
            e = alert.entity_by_ref(ref)
            return f"{e.kind.value}:{e.value}" if e else ref

        origin: Literal["heuristic", "model"] = "heuristic" if engine == "heuristic" else "model"
        return Verdict(
            alert_id=alert.alert_id,
            tenant_id=alert.tenant_id,
            disposition=out.disposition,
            severity=out.severity,
            confidence=out.confidence,
            summary=pz.rehydrate(out.summary),
            evidence=[Evidence(fact_id=e.fact_id, fact=pz.rehydrate(prompt.facts[e.fact_id]),
                               statement=pz.rehydrate(e.statement)) for e in out.evidence],
            mitre_techniques=[self.catalog.label(t) for t in out.mitre_techniques],
            proposed_actions=[ProposedAction(action=a.action, target_ref=a.target,
                                             target_display=display(a.target),
                                             rationale=pz.rehydrate(a.rationale), origin=origin)
                              for a in out.proposed_actions],
            reasoning=pz.rehydrate(out.reasoning),
            engine=engine,
            knowledge_used=prompt.citations,
            model_facts=dict(prompt.facts),
            verification=report,
            self_consistency=agreement,
            fallback_reason=fallback_reason,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            prompt_sha256=prompt.sha256,
        )
