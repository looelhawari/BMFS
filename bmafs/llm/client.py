"""Unified LLM client for the cluster.

All five agents talk to Groq. We expose a single `LLMClient` ABC and one
real implementation (`GroqLLMClient`) plus a `MockLLMClient` for offline
tests so the test suite never touches the network.

The Groq API is OpenAI-compatible chat.completions, so the wrapper is thin.
We force JSON mode (response_format) where possible and retry once on parse
failure — verdict JSON correctness is the only thing we care about here.
"""
from __future__ import annotations

import asyncio
import json
import logging
import random
from abc import ABC, abstractmethod
from typing import Any

from tenacity import (
    AsyncRetrying,
    RetryError,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from ..config import GROQ_API_KEY

log = logging.getLogger(__name__)


class LLMError(RuntimeError):
    """Wraps any provider error so callers don't depend on SDK exception types."""


class LLMClient(ABC):
    model: str

    @abstractmethod
    async def analyze(self, system_prompt: str, user_prompt: str,
                      *, max_tokens: int = 1024, temperature: float = 0.2) -> dict[str, Any]:
        """Run a JSON-producing analysis call. Returns the parsed JSON dict.

        Implementations MUST raise `LLMError` on persistent failure rather
        than letting provider-specific exceptions leak.
        """


# --------------------------------------------------------------------------- #
# Real Groq client
# --------------------------------------------------------------------------- #
class GroqLLMClient(LLMClient):
    """Groq SDK wrapper with retries, JSON-mode, and graceful degradation.

    Tool-use is supported by all four models in our pool but we don't use it
    in the analysis path — verdicts are plain JSON. The PBFT primary later
    aggregates verdicts; that aggregation is also a plain JSON call.
    """

    def __init__(self, model: str, *, api_key: str | None = None) -> None:
        try:
            from groq import AsyncGroq  # local import: lets MockLLMClient work without the SDK
        except ImportError as e:  # pragma: no cover
            raise RuntimeError(
                "groq SDK not installed. `pip install groq` or use MockLLMClient."
            ) from e

        key = api_key or GROQ_API_KEY
        if not key:
            raise RuntimeError(
                "GROQ_API_KEY is empty. Set it in .env or export it."
            )
        self._client = AsyncGroq(api_key=key)
        self.model = model

    async def analyze(self, system_prompt: str, user_prompt: str,
                      *, max_tokens: int = 1024,
                      temperature: float = 0.2) -> dict[str, Any]:
        kwargs: dict[str, Any] = dict(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": user_prompt},
            ],
            max_tokens=max_tokens,
            temperature=temperature,
        )
        # JSON mode: gpt-oss & qwen support it; llama-4 fall-through is fine
        # because the system prompt also instructs JSON-only output.
        kwargs["response_format"] = {"type": "json_object"}

        try:
            async for attempt in AsyncRetrying(
                stop=stop_after_attempt(3),
                wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
                retry=retry_if_exception_type(Exception),
                reraise=True,
            ):
                with attempt:
                    resp = await self._client.chat.completions.create(**kwargs)
                    raw = resp.choices[0].message.content or "{}"
                    return _parse_json(raw)
        except RetryError as e:  # pragma: no cover - safety net
            raise LLMError(f"groq retries exhausted: {e}") from e
        except Exception as e:
            raise LLMError(f"groq call failed: {e}") from e


# --------------------------------------------------------------------------- #
# Mock client — deterministic, offline. Used in tests and when GROQ_API_KEY
# is missing in dev. Produces realistic-looking verdicts for known evidence
# fingerprints so consensus tests are reproducible.
# --------------------------------------------------------------------------- #
class MockLLMClient(LLMClient):
    """Returns canned verdicts. Honest by default; configurable per-agent.

    Construction params:
      model           — purely informational (matches the real model name)
      role            — agent role; selects a "personality" verdict template
      seed            — RNG seed for tiny perturbation of confidence scores
      always_return   — if set, *every* analyze() returns this dict
    """

    def __init__(self, model: str, *, role: str = "auxiliary_judge",
                 seed: int | None = None,
                 always_return: dict[str, Any] | None = None) -> None:
        self.model = model
        self.role = role
        self._rng = random.Random(seed if seed is not None else hash(model) & 0xFFFF)
        self._always = always_return

    async def analyze(self, system_prompt: str, user_prompt: str,
                      *, max_tokens: int = 1024,
                      temperature: float = 0.2) -> dict[str, Any]:
        await asyncio.sleep(0)  # keep the call truly awaitable
        if self._always is not None:
            return dict(self._always)

        # Look at the user prompt for a recognizable evidence fingerprint
        # (the test suite seeds these strings into evidence content).
        fingerprint = _fingerprint(user_prompt)
        verdict = _MOCK_VERDICTS.get(fingerprint, _MOCK_VERDICTS["__default__"]).copy()
        # tiny per-agent perturbation so verdicts aren't byte-identical
        verdict["confidence"] = round(
            min(0.99, max(0.05, verdict["confidence"] + self._rng.uniform(-0.05, 0.05))),
            3,
        )
        verdict.setdefault("reasoning", f"[mock-{self.role}] fingerprint={fingerprint}")
        return verdict


def build_client(model: str, *, role: str = "auxiliary_judge",
                 mock: bool = False, api_key: str | None = None) -> LLMClient:
    """Factory: returns a real client unless `mock=True` or no API key is set.

    `api_key` overrides the env var so per-agent keys can be threaded in
    via `bmafs.config.groq_api_key_for(agent_id)`.
    """
    effective_key = api_key if api_key is not None else GROQ_API_KEY
    if mock or not effective_key:
        if not effective_key and not mock:
            log.warning("No Groq API key for %s — falling back to MockLLMClient", model)
        return MockLLMClient(model, role=role)
    return GroqLLMClient(model, api_key=effective_key)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _parse_json(raw: str) -> dict[str, Any]:
    """Tolerant JSON parse: strips fences, finds the outer braces if needed."""
    s = raw.strip()
    if s.startswith("```"):
        s = s.strip("`")
        if s.startswith("json"):
            s = s[4:].lstrip()
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        first, last = s.find("{"), s.rfind("}")
        if first != -1 and last > first:
            return json.loads(s[first : last + 1])
        raise


def _fingerprint(prompt: str) -> str:
    p = prompt.lower()
    if "lsass" in p or "mimikatz" in p:
        return "mimikatz"
    if "beacon" in p or "cobalt" in p:
        return "cobalt_strike"
    if "powershell" in p and ("base64" in p or "iex" in p):
        return "ps_obfuscation"
    if "phishing" in p or "macro" in p:
        return "macro_phish"
    return "__default__"


# Honest baseline verdicts keyed by evidence fingerprint.
_MOCK_VERDICTS: dict[str, dict[str, Any]] = {
    "mimikatz": {
        "threat_label": "Mimikatz",
        "confidence": 0.91,
        "iocs": ["lsass.exe access", "sekurlsa::logonpasswords", "wdigest enabled"],
        "mitre_techniques": ["T1003.001", "T1059.001"],
        "reasoning": "lsass memory access pattern matches Mimikatz credential dump",
    },
    "cobalt_strike": {
        "threat_label": "Cobalt Strike Beacon",
        "confidence": 0.87,
        "iocs": ["beacon.dll", "443/tcp jitter", "malleable C2 profile"],
        "mitre_techniques": ["T1071.001", "T1055"],
        "reasoning": "HTTPS beacon with malleable profile and jitter",
    },
    "ps_obfuscation": {
        "threat_label": "Obfuscated PowerShell",
        "confidence": 0.78,
        "iocs": ["IEX (New-Object Net.WebClient)", "FromBase64String"],
        "mitre_techniques": ["T1059.001", "T1027"],
        "reasoning": "base64-encoded inline expression invocation",
    },
    "macro_phish": {
        "threat_label": "Macro-based Phishing Doc",
        "confidence": 0.82,
        "iocs": ["AutoOpen", "Shell(\"cmd /c\")", "winword spawning cmd"],
        "mitre_techniques": ["T1566.001", "T1204.002"],
        "reasoning": "office macro auto-executes a shell payload",
    },
    "__default__": {
        "threat_label": "Suspicious Activity",
        "confidence": 0.45,
        "iocs": ["unknown"],
        "mitre_techniques": ["T1059"],
        "reasoning": "no specific signature matched; flagged as suspicious",
    },
}
