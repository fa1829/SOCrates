"""MITRE ATT&CK catalog.

SOCrates ships a compact catalog built from MITRE's official STIX 2.1 bundle
(https://github.com/mitre/cti, enterprise-attack.json). It is used for three
things:

1. **Grounding** -- technique descriptions and detection notes are retrieval
   documents the model can cite.
2. **Verification** -- every technique ID a model emits is checked against the
   catalog. IDs that do not exist, or that MITRE has revoked or deprecated, are
   flagged as hallucinations and removed from the verdict.
3. **Normalisation** -- IDs are mapped to their tactics so reports and SOAR
   playbooks can reason about kill-chain stage.

ATT&CK is (c) The MITRE Corporation and is reproduced under its terms of use:
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""
from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
DEFAULT_CATALOG = Path(__file__).parent / "data" / "attack_enterprise.json.gz"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    description: str
    detection: str
    platforms: tuple[str, ...] = field(default_factory=tuple)
    is_subtechnique: bool = False

    @property
    def label(self) -> str:
        return f"{self.id} - {self.name}"


class AttackCatalog:
    def __init__(self, techniques: dict[str, Technique], retired: set[str], version: str):
        self._t = techniques
        self.retired = retired
        self.version = version

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, path: str | Path = DEFAULT_CATALOG) -> AttackCatalog:
        p = Path(path)
        raw = gzip.decompress(p.read_bytes()) if p.suffix == ".gz" else p.read_bytes()
        data = json.loads(raw)
        techniques = {
            t["id"]: Technique(
                id=t["id"], name=t["name"], tactics=tuple(t["tactics"]),
                description=t["description"], detection=t.get("detection", ""),
                platforms=tuple(t.get("platforms", [])),
                is_subtechnique="." in t["id"],
            )
            for t in data["techniques"]
        }
        return cls(techniques, set(data.get("retired", [])), data.get("version", "unknown"))

    @classmethod
    def from_stix(cls, bundle_path: str | Path) -> AttackCatalog:
        """Build from MITRE's STIX bundle (enterprise-attack.json)."""
        bundle = json.loads(Path(bundle_path).read_text())
        techniques: dict[str, Technique] = {}
        retired: set[str] = set()
        version = "unknown"
        detection_by_pattern = _detection_strategies(bundle)
        for obj in bundle.get("objects", []):
            if obj.get("type") == "x-mitre-collection":
                version = obj.get("x_mitre_version", version)
            if obj.get("type") != "attack-pattern":
                continue
            ext_id = next((r.get("external_id") for r in obj.get("external_references", [])
                           if r.get("source_name") == "mitre-attack"), None)
            if not ext_id:
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                retired.add(ext_id)
                continue
            tactics = tuple(sorted({p["phase_name"] for p in obj.get("kill_chain_phases", [])
                                    if p.get("kill_chain_name") == "mitre-attack"}))
            techniques[ext_id] = Technique(
                id=ext_id,
                name=obj.get("name", ""),
                tactics=tactics,
                description=_clean(obj.get("description", ""), 700),
                # ATT&CK v18+ moved detection guidance into detection-strategy
                # objects; older bundles still carry x_mitre_detection.
                detection=_clean(detection_by_pattern.get(obj["id"])
                                 or obj.get("x_mitre_detection", ""), 600),
                platforms=tuple(obj.get("x_mitre_platforms", [])),
                is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
            )
        retired -= set(techniques)  # an ID can be revoked in one object and live in another
        if version == "unknown":
            # Recent bundles carry no collection object; date the snapshot instead.
            latest = max((o.get("modified", "") for o in bundle.get("objects", [])
                          if o.get("type") == "attack-pattern"), default="")
            version = f"enterprise-attack snapshot, objects modified through {latest[:10]}"
        return cls(techniques, retired, version)

    def save(self, path: str | Path) -> None:
        payload = {
            "source": "https://github.com/mitre/cti (enterprise-attack.json)",
            "version": self.version,
            "retired": sorted(self.retired),
            "techniques": [
                {"id": t.id, "name": t.name, "tactics": list(t.tactics),
                 "description": t.description, "detection": t.detection,
                 "platforms": list(t.platforms)}
                for t in sorted(self._t.values(), key=lambda t: t.id)
            ],
        }
        blob = json.dumps(payload, separators=(",", ":")).encode()
        Path(path).write_bytes(gzip.compress(blob, mtime=0) if str(path).endswith(".gz") else blob)

    # ----------------------------------------------------------------- query
    def __contains__(self, technique_id: str) -> bool:
        return technique_id in self._t

    def __len__(self) -> int:
        return len(self._t)

    def get(self, technique_id: str) -> Technique | None:
        return self._t.get(technique_id)

    def all(self) -> list[Technique]:
        return list(self._t.values())

    def status(self, technique_id: str) -> str:
        """'valid', 'retired' (revoked/deprecated by MITRE) or 'unknown' (hallucinated)."""
        if technique_id in self._t:
            return "valid"
        if technique_id in self.retired:
            return "retired"
        return "unknown"

    def label(self, technique_id: str) -> str:
        t = self._t.get(technique_id)
        return t.label if t else technique_id


def extract_ids(text: str) -> list[str]:
    """Pull technique IDs (T1110, T1110.003) out of free text, order-preserving."""
    seen: dict[str, None] = {}
    for m in TECHNIQUE_ID.findall(text or ""):
        seen.setdefault(m, None)
    return list(seen)


def _detection_strategies(bundle: dict) -> dict[str, str]:
    """Map attack-pattern STIX id -> detection text from DET/AN objects."""
    objs = {o["id"]: o for o in bundle.get("objects", [])}
    out: dict[str, list[str]] = {}
    for rel in bundle.get("objects", []):
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
            continue
        det = objs.get(rel.get("source_ref", ""))
        if not det or det.get("type") != "x-mitre-detection-strategy" or det.get("revoked"):
            continue
        parts = [det.get("name", "")]
        for ref in det.get("x_mitre_analytic_refs", [])[:2]:
            an = objs.get(ref)
            if an and an.get("description"):
                plat = "/".join(an.get("x_mitre_platforms", [])[:2])
                parts.append(f"[{plat}] {an['description']}" if plat else an["description"])
        out.setdefault(rel["target_ref"], []).append(" ".join(parts))
    return {k: " ".join(v) for k, v in out.items()}


def _clean(text: str, limit: int) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)  # markdown links -> text
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


@lru_cache(maxsize=4)
def default_catalog(path: str = str(DEFAULT_CATALOG)) -> AttackCatalog:
    return AttackCatalog.load(path)
