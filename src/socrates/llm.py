"""Local LLM providers.

All providers speak *constrained decoding*: the ``LLMTriage`` JSON Schema is
handed to the inference server, which restricts generation to tokens that
keep the output valid. v1 asked for JSON in the prompt and measured 2/7
schema failures at 3B; grammar-constrained output removes the "invalid JSON"
failure class (it cannot remove wrong *content* -- that is the verifier's job).

* ``OllamaProvider``       -- Ollama /api/chat with ``format=<schema>`` (Ollama >= 0.5).
* ``OpenAICompatProvider`` -- any local OpenAI-compatible server: vLLM,
  llama.cpp ``llama-server``, LM Studio, SGLang. Uses
  ``response_format={"type":"json_schema", ...}``.
* ``ScriptedProvider``     -- deterministic test double.

No provider sends data to a third party unless an operator points the base
URL at one; ``SOCRATES_ALLOW_REMOTE_LLM=1`` is required for any non-local
host, so a typo in config cannot ship client telemetry to the internet.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx


class LLMError(RuntimeError):
    pass


class Provider(Protocol):
    @property
    def name(self) -> str: ...

    def available(self) -> bool: ...

    def complete(self, system: str, user: str, schema: dict[str, Any], seed: int = 42) -> str: ...


def _assert_local(url: str) -> None:
    host = urlparse(url).hostname or ""
    if os.environ.get("SOCRATES_ALLOW_REMOTE_LLM") == "1":
        return
    local_names = {"localhost", "ollama", "vllm", "llm", "host.docker.internal"}
    if host in local_names:
        return
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback:
            return
    except ValueError:
        pass
    raise LLMError(f"Refusing non-local LLM endpoint '{host}'. Set SOCRATES_ALLOW_REMOTE_LLM=1 "
                   f"only if your data-processing agreement allows it.")


class OllamaProvider:
    def __init__(self, model: str | None = None, base_url: str | None = None,
                 timeout: float | None = None, temperature: float = 0.0):
        self.model = model or os.environ.get("SOCRATES_MODEL", "llama3.1:8b")
        self.base_url = (base_url or os.environ.get("SOCRATES_OLLAMA_URL", "http://localhost:11434")).rstrip("/")
        self.timeout = timeout or float(os.environ.get("SOCRATES_TIMEOUT", "600"))
        self.temperature = temperature
        _assert_local(self.base_url)

    @property
    def name(self) -> str:
        return f"ollama:{self.model}"

    def available(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/api/tags", timeout=3)
            r.raise_for_status()
        except httpx.HTTPError:
            return False
        names = {m.get("name", "") for m in r.json().get("models", [])}
        wanted = self.model if ":" in self.model else f"{self.model}:latest"
        return wanted in names or self.model in names

    def complete(self, system: str, user: str, schema: dict[str, Any], seed: int = 42) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "format": schema,
            "stream": False,
            "keep_alive": "15m",
            "options": {"temperature": self.temperature, "seed": seed, "num_ctx": 8192},
        }
        try:
            r = httpx.post(f"{self.base_url}/api/chat", json=body, timeout=self.timeout)
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama call failed: {exc}") from exc
        return str(r.json().get("message", {}).get("content", ""))


class OpenAICompatProvider:
    def __init__(self, model: str, base_url: str | None = None, api_key: str | None = None,
                 timeout: float | None = None, temperature: float = 0.0):
        self.model = model
        self.base_url = (base_url or os.environ.get("SOCRATES_OPENAI_BASE_URL", "http://localhost:8000/v1")).rstrip("/")
        self.api_key = api_key or os.environ.get("SOCRATES_OPENAI_API_KEY", "not-needed")
        self.timeout = timeout or float(os.environ.get("SOCRATES_TIMEOUT", "600"))
        self.temperature = temperature
        _assert_local(self.base_url)

    @property
    def name(self) -> str:
        return f"openai-compat:{self.model}"

    def available(self) -> bool:
        try:
            r = httpx.get(f"{self.base_url}/models", timeout=3,
                          headers={"Authorization": f"Bearer {self.api_key}"})
            return r.status_code == 200
        except httpx.HTTPError:
            return False

    def complete(self, system: str, user: str, schema: dict[str, Any], seed: int = 42) -> str:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "temperature": self.temperature,
            "seed": seed,
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": "triage", "schema": schema, "strict": True}},
        }
        try:
            r = httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout,
                           headers={"Authorization": f"Bearer {self.api_key}"})
            r.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"OpenAI-compatible call failed: {exc}") from exc
        return str(r.json()["choices"][0]["message"]["content"])


class ScriptedProvider:
    """Test double: returns whatever ``responder(system, user)`` returns."""

    def __init__(self, responder: Callable[[str, str], str], name: str = "scripted"):
        self._responder = responder
        self.name = name
        self.calls: list[tuple[str, str]] = []

    def available(self) -> bool:
        return True

    def complete(self, system: str, user: str, schema: dict[str, Any], seed: int = 42) -> str:
        self.calls.append((system, user))
        return self._responder(system, user)


def provider_from_env(model: str | None = None) -> Provider:
    kind = os.environ.get("SOCRATES_PROVIDER", "ollama")
    if kind == "openai":
        return OpenAICompatProvider(model or os.environ.get("SOCRATES_MODEL", "local-model"))
    return OllamaProvider(model)


def extract_json(text: str) -> str | None:
    """Return the first balanced JSON object in ``text`` (tolerates fences/prose).

    With constrained decoding this is normally a no-op; it remains for servers
    that ignore the schema and for fine-tuned models served without a grammar.
    """
    text = re.sub(r"```(?:json)?", "", text or "")
    depth, start, in_str, esc = 0, None, False, False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and start is not None:
                candidate = text[start:i + 1]
                try:
                    json.loads(candidate)
                    return candidate
                except json.JSONDecodeError:
                    start = None
    return None
