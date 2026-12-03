"""In-process counters exposed in Prometheus text format at /metrics.

Deliberately dependency-free. Labels carry tenant id and categorical values
only -- never entity values -- so the metrics endpoint cannot leak client data.
"""
from __future__ import annotations

import threading
from collections import Counter
from typing import Any


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.verdicts: Counter[tuple[str, str, str, str]] = Counter()
        self.actions: Counter[tuple[str, str, str]] = Counter()
        self.fallbacks: Counter[str] = Counter()
        self.hallucinated: Counter[str] = Counter()
        self.latency_sum: Counter[str] = Counter()
        self.latency_n: Counter[str] = Counter()

    def observe(self, tenant: str, verdict: Any, actions: list[Any]) -> None:
        with self._lock:
            self.verdicts[(tenant, verdict.disposition.value, verdict.severity.value, verdict.engine)] += 1
            for a in actions:
                self.actions[(tenant, a.action, a.status)] += 1
            if verdict.fallback_reason:
                self.fallbacks[tenant] += 1
            self.hallucinated[tenant] += len(verdict.verification.hallucinated_techniques)
            self.latency_sum[tenant] += verdict.latency_ms
            self.latency_n[tenant] += 1

    def render(self) -> str:
        out = ["# HELP socrates_verdicts_total Verdicts produced",
               "# TYPE socrates_verdicts_total counter"]
        with self._lock:
            for (t, d, s, e), n in sorted(self.verdicts.items()):
                out.append(f'socrates_verdicts_total{{tenant="{t}",disposition="{d}",severity="{s}",engine="{e}"}} {n}')
            out += ["# HELP socrates_actions_total SOAR actions by status",
                    "# TYPE socrates_actions_total counter"]
            for (t, a, st), n in sorted(self.actions.items()):
                out.append(f'socrates_actions_total{{tenant="{t}",action="{a}",status="{st}"}} {n}')
            out += ["# HELP socrates_llm_fallbacks_total Verdicts that fell back to the deterministic engine",
                    "# TYPE socrates_llm_fallbacks_total counter"]
            out += [f'socrates_llm_fallbacks_total{{tenant="{t}"}} {n}' for t, n in sorted(self.fallbacks.items())]
            out += ["# HELP socrates_hallucinated_techniques_total ATT&CK IDs removed by the verifier",
                    "# TYPE socrates_hallucinated_techniques_total counter"]
            out += [f'socrates_hallucinated_techniques_total{{tenant="{t}"}} {n}'
                    for t, n in sorted(self.hallucinated.items())]
            out += ["# HELP socrates_triage_latency_ms_sum Total triage latency",
                    "# TYPE socrates_triage_latency_ms_sum counter"]
            out += [f'socrates_triage_latency_ms_sum{{tenant="{t}"}} {n}' for t, n in sorted(self.latency_sum.items())]
            out += [f'socrates_triage_latency_ms_count{{tenant="{t}"}} {n}' for t, n in sorted(self.latency_n.items())]
        return "\n".join(out) + "\n"


METRICS = Metrics()
