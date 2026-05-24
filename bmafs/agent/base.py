"""Abstract Agent — pure analysis layer (LLM-facing).

The agent is *not* aware of consensus. It receives evidence, calls its LLM,
returns a Verdict. Consensus messages live one layer up in the runner. This
separation is what lets us unit-test agents independently of PBFT.

Each subclass overrides `system_prompt()` and (optionally) `_parse_extra()`.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass

from pydantic import ValidationError

from ..consensus.messages import Evidence, Verdict
from ..llm.client import LLMClient, LLMError

log = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    verdict: Verdict
    raw_response: dict
    error: str | None = None


class Agent(ABC):
    role: str

    def __init__(self, agent_id: str, llm: LLMClient) -> None:
        self.agent_id = agent_id
        self.llm = llm

    @abstractmethod
    def system_prompt(self) -> str: ...

    def _user_prompt(self, evidence: Evidence) -> str:
        return (
            f"Evidence artifact (case={evidence.case_id}, "
            f"type={evidence.artifact_type}):\n\n"
            f"{evidence.content}\n\n"
            "Return JSON ONLY with the schema specified in the system prompt."
        )

    async def analyze(self, evidence: Evidence) -> AnalysisResult:
        sys_p = self.system_prompt()
        user_p = self._user_prompt(evidence)
        try:
            raw = await self.llm.analyze(sys_p, user_p)
        except LLMError as e:
            log.warning("[%s] LLM error: %s — emitting low-confidence stub", self.agent_id, e)
            stub = Verdict(
                case_id=evidence.case_id,
                agent_id=self.agent_id,
                threat_label="Inconclusive",
                confidence=0.05,
                reasoning=f"llm-error: {e}",
            )
            return AnalysisResult(verdict=stub, raw_response={}, error=str(e))

        try:
            verdict = Verdict(
                case_id=evidence.case_id,
                agent_id=self.agent_id,
                threat_label=str(raw.get("threat_label", "Unknown"))[:128],
                confidence=float(raw.get("confidence", 0.0)),
                iocs=[str(x) for x in (raw.get("iocs") or [])][:32],
                mitre_techniques=[
                    str(x) for x in (raw.get("mitre_techniques") or [])
                ][:32],
                reasoning=str(raw.get("reasoning", ""))[:1024],
            )
        except (ValidationError, ValueError, TypeError) as e:
            log.warning("[%s] verdict parse failed: %s — payload=%s", self.agent_id, e, raw)
            verdict = Verdict(
                case_id=evidence.case_id,
                agent_id=self.agent_id,
                threat_label="Malformed",
                confidence=0.0,
                reasoning=f"parse-error: {e}",
            )
            return AnalysisResult(verdict=verdict, raw_response=raw, error=str(e))

        return AnalysisResult(verdict=verdict, raw_response=raw)
