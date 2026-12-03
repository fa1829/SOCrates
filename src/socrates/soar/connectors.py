"""Response connectors.

Every connector implements ``execute(action, target, context, dry_run)``. In
``dry_run`` (the tenant's ``execution_mode: simulate``, the default) a
connector returns the exact request it *would* send -- method, URL and body --
without sending it. That makes simulation useful for review: an approver sees
the precise Graph/Defender call, not a vague "would isolate host".

Built-in connectors
-------------------
* ``mock``      -- records state in the tenant's ``mock_infra.json`` so demos and
                   tests can observe blocks, isolations and rollbacks.
* ``defender``  -- Microsoft Defender for Endpoint API: isolate / release a
                   device, add / delete IP, domain, URL and file indicators.
* ``graph``     -- Microsoft Graph: revoke sign-in sessions, disable / enable a user.
* ``webhook``   -- signed (HMAC-SHA256) JSON POST to a firewall/SOAR webhook.

The Microsoft connectors follow the documented API shapes but have **not been
run against a live tenant** by the author; treat them as integration-ready
code that needs validation in a test tenant (docs/MSSP.md lists the
permissions each needs).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, Protocol
from urllib.parse import quote

import httpx

from ..models import Entity, EntityKind


@dataclass
class ConnectorResult:
    ok: bool
    detail: str
    request: dict[str, Any] = field(default_factory=dict)   # what was (or would be) sent
    external_id: str | None = None                           # e.g. indicator id, for rollback


class Connector(Protocol):
    name: str

    def supports(self, action: str) -> bool: ...

    def execute(self, action: str, target: Entity, comment: str, dry_run: bool,
                ttl_minutes: int | None = None, external_id: str | None = None) -> ConnectorResult: ...


# ---------------------------------------------------------------------- mock
class MockConnector:
    name = "mock"
    _ACTIONS: ClassVar[dict[str, tuple[str, bool]]] = {
                "block_ip": ("blocked_ips", True), "unblock_ip": ("blocked_ips", False),
                "block_domain": ("blocked_domains", True), "unblock_domain": ("blocked_domains", False),
                "block_file_hash": ("blocked_hashes", True), "unblock_file_hash": ("blocked_hashes", False),
                "isolate_host": ("isolated_hosts", True), "release_host": ("isolated_hosts", False),
                "disable_user": ("disabled_users", True), "enable_user": ("disabled_users", False),
                "revoke_user_sessions": ("revoked_sessions", True),
                "open_ticket": ("tickets", True), "notify_soc": ("notifications", True),
                "notify_client": ("notifications", True)}
    _lock = threading.Lock()

    def __init__(self, state_file: str | Path):
        self.state_file = Path(state_file)

    def supports(self, action: str) -> bool:
        return action in self._ACTIONS

    def state(self) -> dict[str, list[str]]:
        if not self.state_file.exists():
            return {}
        return json.loads(self.state_file.read_text())

    def execute(self, action: str, target: Entity, comment: str, dry_run: bool,
                ttl_minutes: int | None = None, external_id: str | None = None) -> ConnectorResult:
        bucket, add = self._ACTIONS[action]
        req = {"mock": action, "target": target.value, "comment": comment}
        if dry_run:
            return ConnectorResult(True, f"[simulated] {action} {target.value}", req)
        with self._lock:
            st = self.state()
            items = st.setdefault(bucket, [])
            if add:
                items.append(target.value)
            elif target.value in items:
                items.remove(target.value)
            self.state_file.write_text(json.dumps(st, indent=2))
        return ConnectorResult(True, f"{action} {target.value}", req, external_id=f"mock-{action}-{target.ref}")


# ------------------------------------------------------------- shared OAuth
class _TokenCache:
    """OAuth2 client-credentials tokens, cached until 5 min before expiry."""

    def __init__(self) -> None:
        self._tokens: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def get(self, tenant_env: str, client_env: str, secret_env: str, scope: str) -> str:
        key = f"{tenant_env}|{client_env}|{scope}"
        with self._lock:
            tok = self._tokens.get(key)
            if tok and tok[1] > time.time() + 300:
                return tok[0]
            aad_tenant, client_id, secret = (os.environ.get(tenant_env), os.environ.get(client_env),
                                             os.environ.get(secret_env))
            if not (aad_tenant and client_id and secret):
                raise RuntimeError(f"missing credentials: set {tenant_env}, {client_env}, {secret_env}")
            r = httpx.post(f"https://login.microsoftonline.com/{aad_tenant}/oauth2/v2.0/token",
                           data={"grant_type": "client_credentials", "client_id": client_id,
                                 "client_secret": secret, "scope": scope}, timeout=15)
            r.raise_for_status()
            body = r.json()
            self._tokens[key] = (body["access_token"], time.time() + int(body.get("expires_in", 3600)))
            return body["access_token"]


_TOKENS = _TokenCache()


class _MicrosoftBase:
    scope = ""

    def __init__(self, settings: dict[str, str]):
        # settings hold *environment variable names*, e.g. {"tenant_id_env": "ACME_AAD_TENANT"}
        self.settings = settings

    def _token(self) -> str:
        s = self.settings
        return _TOKENS.get(s.get("tenant_id_env", ""), s.get("client_id_env", ""),
                           s.get("client_secret_env", ""), self.scope)

    def _send(self, method: str, url: str, body: dict[str, Any] | None, dry_run: bool) -> ConnectorResult:
        req = {"method": method, "url": url, "body": body}
        if dry_run:
            return ConnectorResult(True, f"[simulated] {method} {url}", req)
        try:
            r = httpx.request(method, url, json=body, timeout=30,
                              headers={"Authorization": f"Bearer {self._token()}"})
        except (httpx.HTTPError, RuntimeError) as exc:
            return ConnectorResult(False, f"{type(exc).__name__}: {exc}", req)
        if r.status_code >= 400:
            return ConnectorResult(False, f"HTTP {r.status_code}: {r.text[:300]}", req)
        ext = None
        if r.content and r.headers.get("content-type", "").startswith("application/json"):
            ext = str(r.json().get("id")) if isinstance(r.json(), dict) and r.json().get("id") else None
        return ConnectorResult(True, f"HTTP {r.status_code}", req, external_id=ext)


# ---------------------------------------------------------------- defender
class DefenderConnector(_MicrosoftBase):
    """Microsoft Defender for Endpoint API (api.security.microsoft.com)."""

    name = "defender"
    scope = "https://api.securitycenter.microsoft.com/.default"
    _INDICATOR: ClassVar[dict[EntityKind, str]] = {EntityKind.ip: "IpAddress", EntityKind.domain: "DomainName",
                  EntityKind.url: "Url", EntityKind.file_hash: "FileSha256"}

    def __init__(self, settings: dict[str, str]):
        super().__init__(settings)
        self.base = settings.get("base_url", "https://api.security.microsoft.com").rstrip("/")

    def supports(self, action: str) -> bool:
        return action in {"isolate_host", "release_host", "block_ip", "unblock_ip", "block_domain",
                          "unblock_domain", "block_file_hash", "unblock_file_hash"}

    def execute(self, action: str, target: Entity, comment: str, dry_run: bool,
                ttl_minutes: int | None = None, external_id: str | None = None) -> ConnectorResult:
        if action in ("isolate_host", "release_host"):
            device = target.attributes.get("mde_device_id")
            if not device:
                return ConnectorResult(False, "no mde_device_id on host entity; cannot address device")
            verb = "isolate" if action == "isolate_host" else "unisolate"
            body: dict[str, Any] = {"Comment": comment[:200]}
            if verb == "isolate":
                body["IsolationType"] = self.settings.get("isolation_type", "Selective")
            return self._send("POST", f"{self.base}/api/machines/{device}/{verb}", body, dry_run)
        if action.startswith("unblock"):
            if not external_id:
                return ConnectorResult(False, "rollback needs the indicator id returned when it was created")
            return self._send("DELETE", f"{self.base}/api/indicators/{external_id}", None, dry_run)
        itype = self._INDICATOR.get(target.kind)
        if not itype:
            return ConnectorResult(False, f"cannot build an indicator for {target.kind.value}")
        expires = (datetime.now(UTC) + timedelta(minutes=ttl_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ") \
            if ttl_minutes else None
        body = {"indicatorValue": target.value, "indicatorType": itype, "action": "Block",
                "title": "SOCrates containment", "description": comment[:500], "severity": "High"}
        if expires:
            body["expirationTime"] = expires
        return self._send("POST", f"{self.base}/api/indicators", body, dry_run)


# ------------------------------------------------------------------- graph
class GraphConnector(_MicrosoftBase):
    """Microsoft Graph identity actions (graph.microsoft.com/v1.0)."""

    name = "graph"
    scope = "https://graph.microsoft.com/.default"
    base = "https://graph.microsoft.com/v1.0"

    def supports(self, action: str) -> bool:
        return action in {"revoke_user_sessions", "disable_user", "enable_user"}

    def execute(self, action: str, target: Entity, comment: str, dry_run: bool,
                ttl_minutes: int | None = None, external_id: str | None = None) -> ConnectorResult:
        # Percent-encode so a crafted UPN cannot add path segments or a query string.
        upn = f"{self.base}/users/{quote(target.value, safe='@.')}"
        if action == "revoke_user_sessions":
            return self._send("POST", f"{upn}/revokeSignInSessions", None, dry_run)
        enabled = action == "enable_user"
        return self._send("PATCH", upn, {"accountEnabled": enabled}, dry_run)


# ----------------------------------------------------------------- webhook
class WebhookConnector:
    """Signed JSON POST for firewalls / ticketing systems with automation hooks."""

    name = "webhook"

    def __init__(self, settings: dict[str, str]):
        self.url = os.environ.get(settings.get("url_env", ""), settings.get("url", ""))
        self.secret = os.environ.get(settings.get("secret_env", ""), "").encode()

    def supports(self, action: str) -> bool:
        return True

    def execute(self, action: str, target: Entity, comment: str, dry_run: bool,
                ttl_minutes: int | None = None, external_id: str | None = None) -> ConnectorResult:
        body = {"action": action, "target_kind": target.kind.value, "target": target.value,
                "ttl_minutes": ttl_minutes, "comment": comment[:500], "ts": int(time.time())}
        raw = json.dumps(body, sort_keys=True).encode()
        sig = hmac.new(self.secret, raw, hashlib.sha256).hexdigest() if self.secret else ""
        req = {"method": "POST", "url": self.url, "body": body}
        if dry_run:
            return ConnectorResult(True, f"[simulated] POST {self.url}", req)
        if not self.url or not self.secret:
            return ConnectorResult(False, "webhook url/secret not configured", req)
        try:
            r = httpx.post(self.url, content=raw, timeout=15,
                           headers={"Content-Type": "application/json", "X-SOCrates-Signature": sig})
        except httpx.HTTPError as exc:
            return ConnectorResult(False, str(exc), req)
        return ConnectorResult(r.status_code < 400, f"HTTP {r.status_code}", req)


def build_connectors(mapping: dict[str, str], settings: dict[str, dict[str, str]],
                     mock_state: Path) -> dict[str, Connector]:
    """action -> connector instance, per the tenant's ``connectors`` mapping
    (default: mock for everything)."""
    mock = MockConnector(mock_state)
    cache: dict[str, Connector] = {"mock": mock}
    out: dict[str, Connector] = {}
    factories: dict[str, Callable[[dict[str, str]], Connector]] = {
        "defender": DefenderConnector, "graph": GraphConnector, "webhook": WebhookConnector}
    from .catalog import CATALOG
    forward_of = {s.rollback: s.name for s in CATALOG.values() if s.rollback}
    for action in MockConnector._ACTIONS:
        # A rollback runs on the same system as the action it undoes.
        kind = mapping.get(action) or mapping.get(forward_of.get(action, ""), "mock")
        if kind not in cache:
            if kind not in factories:
                raise ValueError(f"unknown connector '{kind}' for {action}")
            cache[kind] = factories[kind](settings.get(kind, {}))
        conn = cache[kind]
        out[action] = conn if conn.supports(action) else mock
    return out
