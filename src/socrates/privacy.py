"""Privacy gateway: consistent, keyed pseudonymisation before any model call.

Why pseudonyms and not deletion
-------------------------------
Triage depends on *relationships*: the same user failing logins and then
signing in; the same host beaconing after a phishing click. Deleting
identifiers destroys that. Replacing each identifier with a keyed token keeps
the relationships ("USER_3fa1c2d0 appears in F2 and F5") while the model never
sees who or what it is.

Design
------
* Tokens are ``HMAC-SHA256(tenant_key, kind || value)`` truncated to 32 bits,
  so they are stable within a tenant and unlinkable across tenants.
* IPs keep one bit of meaning the analysis needs -- internal (RFC 1918 /
  loopback / link-local) vs external -- because "an internal host is
  beaconing" and "an external host is scanning" warrant different severities
  (this was the v1 model's key insight; masking must not erase it).
* File hashes are **not** masked: they identify malware, not people, and are
  needed for threat-intel matching.
* Secrets (bearer tokens, API keys, password assignments) are **redacted**
  irreversibly, never tokenised.
* The token -> value vault lives only in memory for the duration of a triage
  call and is used to rehydrate the model's output for the analyst.

Pseudonymised data is not anonymous: timestamps and context can still identify
people. This layer reduces exposure to the model; it is not a GDPR
anonymisation claim. See docs/THREAT_MODEL.md.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field

from .models import Alert, Entity, EntityKind
from .netutil import ip_scope

_PREFIX = {
    EntityKind.user: "USER", EntityKind.host: "HOST", EntityKind.domain: "DOMAIN",
    EntityKind.url: "URL", EntityKind.process: "PROC", EntityKind.mailbox: "MAILBOX",
    EntityKind.cloud_app: "APP",
}

# Free-text detectors. Order matters: emails before domains, URLs before both.
_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_SECRETS = [
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),  # JWT
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),                                     # AWS key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                                     # GitHub token
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*\S+"),
]
_TOKEN = re.compile(r"\b(?:USER|HOST|DOMAIN|URL|PROC|MAILBOX|APP|EMAIL|IP_INT|IP_EXT)_[0-9a-f]{8}\b")


def _ip_class(value: str) -> str | None:
    scope = ip_scope(value)
    return None if scope is None else ("IP_INT" if scope == "internal" else "IP_EXT")


@dataclass
class Pseudonymizer:
    key: bytes
    vault: dict[str, str] = field(default_factory=dict)  # token -> original

    # ------------------------------------------------------------ tokens
    def token(self, prefix: str, value: str) -> str:
        mac = hmac.new(self.key, f"{prefix}\x1f{value.strip().lower()}".encode(), hashlib.sha256)
        tok = f"{prefix}_{mac.hexdigest()[:8]}"
        self.vault.setdefault(tok, value)
        return tok

    def entity_token(self, e: Entity) -> str:
        if e.kind == EntityKind.file_hash:
            return e.value  # malware identifiers are not personal data
        if e.kind == EntityKind.ip:
            return self.token(_ip_class(e.value) or "IP_EXT", e.value)
        return self.token(_PREFIX[e.kind], e.value)

    # -------------------------------------------------------------- text
    def scrub(self, text: str, known: list[Entity] | None = None) -> str:
        """Mask secrets, known entity values, then pattern-detected identifiers."""
        if not text:
            return text
        for rx in _SECRETS:
            text = rx.sub(lambda m: (m.group(1) + " " if m.lastindex else "") + "[REDACTED_SECRET]", text)
        # Known entities first, longest value first so "jdoe@x.com" wins over "jdoe".
        # Short forms too: "WS-JDOE-01" for host ws-jdoe-01.contoso.com and "jdoe" for
        # jdoe@contoso.com appear in free text (found via the workbench's side-by-side view).
        forms = [(v, e) for e in (known or []) if e.kind != EntityKind.file_hash for v in _forms(e)]
        for value, e in sorted(forms, key=lambda f: len(f[0]), reverse=True):
            if len(value) < 3:
                continue
            text = re.sub(rf"(?<![\w.-]){re.escape(value)}(?![\w-])" if value != e.value else re.escape(value),
                          self.entity_token(e), text, flags=re.I)
        text = _URL.sub(lambda m: self.token("URL", m.group(0)), text)
        text = _EMAIL.sub(lambda m: self.token("EMAIL", m.group(0)), text)
        text = _IPV4.sub(lambda m: self.token(_ip_class(m.group(0)) or "IP_EXT", m.group(0)), text)
        text = _IPV6.sub(lambda m: self.token(_ip_class(m.group(0)) or "IP_EXT", m.group(0))
                         if _ip_class(m.group(0)) else m.group(0), text)
        return text

    def rehydrate(self, text: str) -> str:
        return _TOKEN.sub(lambda m: self.vault.get(m.group(0), m.group(0)), text or "")

    # ------------------------------------------------------------- alert
    def masked_view(self, alert: Alert) -> MaskedAlert:
        ents = [(e, self.entity_token(e)) for e in alert.entities]
        return MaskedAlert(
            title=self.scrub(alert.title, alert.entities),
            description=self.scrub(alert.description, alert.entities),
            category=self.scrub(alert.category, alert.entities),
            entities=[(e.ref, e.kind.value, e.role, tok,
                       {k: self.scrub(v, alert.entities) for k, v in e.attributes.items()
                        if k not in ("mde_device_id",)})
                      for e, tok in ents],
        )


def _forms(e: Entity) -> list[str]:
    """The entity value plus the short form people write in free text."""
    forms = [e.value]
    if e.kind == EntityKind.host and "." in e.value and not _IPV4.fullmatch(e.value):
        forms.append(e.value.split(".", 1)[0])
    elif e.kind in (EntityKind.user, EntityKind.mailbox) and "@" in e.value:
        forms.append(e.value.split("@", 1)[0])
    elif e.kind == EntityKind.user and "\\" in e.value:
        forms.append(e.value.rsplit("\\", 1)[1])
    return forms


@dataclass
class MaskedAlert:
    title: str
    description: str
    category: str
    # (entity ref, kind, role, token, scrubbed attributes)
    entities: list[tuple[str, str, str, str, dict[str, str]]]


def contains_raw_identifiers(text: str, alert: Alert) -> list[str]:
    """Test/assurance helper: which raw entity values leaked into ``text``?"""
    leaks = []
    low = text.lower()
    for e in alert.entities:
        if e.kind != EntityKind.file_hash and len(e.value) >= 3 and e.value.lower() in low:
            leaks.append(e.value)
    return leaks
