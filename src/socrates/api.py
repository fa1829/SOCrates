"""HTTP API (FastAPI).

Authentication is per tenant: each tenant config carries the SHA-256 of its
API key (``api_key_sha256``); the server never stores plaintext keys. A key
resolves to exactly one tenant, and every route acts only on that tenant --
there is no route that accepts a tenant id from the caller, so one client
cannot address another's data by changing a URL.

Approvals additionally require ``X-Analyst`` (the human's identity), which is
written into the audit chain. In production put this behind your SSO proxy so
the header is set by the IdP, not typed by the caller.

Routes
------
POST /v1/alerts            triage a batch (format: auto|suricata|sentinel|defender|generic)
GET  /v1/verdicts          recent verdicts for the caller's tenant
GET  /v1/approvals         pending actions
POST /v1/approvals/{id}    {"approve": true|false}
POST /v1/rollbacks/run     run due time-boxed rollbacks
GET  /v1/audit/verify      hash-chain integrity + head hash
GET  /healthz              liveness (no auth)
GET  /metrics              Prometheus counters (no entity values)
GET  /v1/scenarios          bundled synthetic demo scenarios (no auth; no client data)
GET  /                     analyst triage workbench (static HTML)
"""
# No "from __future__ import annotations": FastAPI must resolve the local
# ``Tenant`` dependency alias at definition time.
import hashlib
import json
import threading
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__
from .ingest import normalise
from .llm import provider_from_env
from .metrics import METRICS
from .pipeline import Pipeline
from .products import build_products
from .tenancy import TenantConfig, TenantRegistry

STATIC = Path(__file__).parent / "static"


class AlertBatch(BaseModel):
    format: str = Field("auto", pattern="^(auto|suricata|sentinel|defender|generic)$")
    records: list[dict[str, Any]] = Field(min_length=1, max_length=500)


class Decision(BaseModel):
    approve: bool


def create_app(registry: TenantRegistry, engine: str = "auto") -> FastAPI:
    app = FastAPI(title="SOCrates", version=__version__,
                  description="Explainable local-LLM triage and SOAR for MSSPs")
    pipelines: dict[str, Pipeline] = {}
    lock = threading.Lock()

    def pipeline_for(cfg: TenantConfig) -> Pipeline:
        with lock:
            if cfg.id not in pipelines:
                provider = None if engine == "heuristic" else provider_from_env(cfg.model)
                pipelines[cfg.id] = Pipeline(registry.context(cfg.id), provider=provider)
            return pipelines[cfg.id]

    def tenant(x_api_key: Annotated[str | None, Header()] = None) -> TenantConfig:
        if not x_api_key:
            raise HTTPException(401, "missing X-API-Key")
        cfg = registry.by_api_key_hash(hashlib.sha256(x_api_key.encode()).hexdigest())
        if cfg is None:
            raise HTTPException(401, "invalid API key")
        return cfg

    Tenant = Annotated[TenantConfig, Depends(tenant)]

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "tenants": len(registry.ids())}

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> str:
        return METRICS.render()

    @app.post("/v1/alerts")
    def triage(batch: AlertBatch, cfg: Tenant) -> dict[str, Any]:
        alerts = normalise(batch.records, tenant_id=cfg.id, fmt=batch.format)
        if not alerts:
            raise HTTPException(422, "no alerts could be parsed from records")
        pipe = pipeline_for(cfg)
        results, incidents = pipe.run(alerts)
        rows = []
        for r in results:
            row = r.to_dict()
            row["products"] = build_products(row, cfg.name)
            rows.append(row)
        return {"tenant": cfg.id, "tenant_name": cfg.name, "engine": pipe.agent.engine_name,
                "execution_mode": cfg.execution_mode, "incidents": len(incidents), "results": rows}

    @app.get("/v1/scenarios")
    def scenarios() -> Any:
        return json.loads((STATIC / "scenarios.json").read_text(encoding="utf-8"))

    @app.get("/v1/verdicts")
    def verdicts(cfg: Tenant, limit: int = 50) -> list[dict[str, Any]]:
        return pipeline_for(cfg).history(min(max(limit, 1), 500))

    @app.get("/v1/approvals")
    def approvals(cfg: Tenant) -> list[dict[str, Any]]:
        return pipeline_for(cfg).soar.pending()

    @app.post("/v1/approvals/{action_id}")
    def decide(action_id: str, body: Decision, cfg: Tenant,
               x_analyst: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        if not x_analyst:
            raise HTTPException(400, "X-Analyst header (human identity) is required")
        try:
            return pipeline_for(cfg).soar.decide(action_id, x_analyst, body.approve)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except TimeoutError as exc:
            raise HTTPException(410, str(exc)) from exc

    @app.post("/v1/rollbacks/run")
    def rollbacks(cfg: Tenant) -> dict[str, Any]:
        done = pipeline_for(cfg).soar.expire()
        return {"executed": len(done)}

    @app.get("/v1/audit/verify")
    def audit_verify(cfg: Tenant) -> dict[str, Any]:
        audit = pipeline_for(cfg).soar.audit
        ok, bad = audit.verify()
        return {"valid": ok, "first_bad_entry": bad, "head": audit.head()}

    @app.get("/", response_class=HTMLResponse)
    def workbench() -> HTMLResponse:
        html = (STATIC / "workbench.html").read_text(encoding="utf-8")
        # Strict CSP: no third-party origins; alert text is attacker-controlled.
        return HTMLResponse(html, headers={
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                       "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                       "connect-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})

    @app.get("/console", response_class=HTMLResponse)
    def console() -> str:
        return (STATIC / "console.html").read_text(encoding="utf-8")

    return app
