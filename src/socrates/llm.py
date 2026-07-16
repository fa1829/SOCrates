"""LLM backends.

Primary: a local Ollama server (free, private -- no alert data leaves the box,
which matters in a SOC). Fallback: deterministic heuristics, so the pipeline
degrades gracefully and demos never fail.
"""
from __future__ import annotations

import sys

import json
import os
import re
import urllib.request

OLLAMA_URL = os.environ.get("SOCRATES_OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("SOCRATES_MODEL", "llama3.1:8b")


class OllamaClient:
    """Minimal Ollama /api/generate client (stdlib only)."""

    def __init__(self, base_url: str = OLLAMA_URL, model: str = MODEL,
                 timeout: int = int(os.environ.get("SOCRATES_TIMEOUT", "300"))):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        

    @property
    def name(self) -> str:
        return f"llm:{self.model}"

    def is_available(self) -> bool:
        """True only if the server responds AND the requested model is pulled."""
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/tags", timeout=3) as r:
                tags = json.loads(r.read())
            names = {m.get("name", "") for m in tags.get("models", [])}
            if not any(n == self.model or n.split(":")[0] == self.model.split(":")[0]
                       and n == self.model for n in names):
                if self.model not in names:
                    print(f"[warn] Ollama is running but model '{self.model}' is not "
                          f"pulled (available: {', '.join(sorted(names)) or 'none'}). "
                          f"Run: ollama pull {self.model}", file=sys.stderr)
                    return False
            return True
        except Exception:
            return False

    def generate(self, prompt: str, temperature: float = 0.1) -> str:
        payload = json.dumps({
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            # Low temperature: triage must be consistent, not creative.
            "options": {"temperature": temperature},
            "keep_alive": "15m",
        }).encode()
        req = urllib.request.Request(
            f"{self.base_url}/api/generate", data=payload,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read())["response"]


def extract_json(text: str) -> dict | None:
    """Robustly pull the first JSON object out of an LLM response
    (models love wrapping JSON in prose or ``` fences)."""
    text = re.sub(r"```(?:json)?", "", text)
    depth, start = 0, None
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    start = None
    return None
