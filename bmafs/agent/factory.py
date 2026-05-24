"""Map an agent_id to a concrete Agent class + LLM client."""
from __future__ import annotations

from ..config import CLUSTER, AgentConfig, groq_api_key_for
from ..llm.client import LLMClient, build_client
from .auxiliary_judge import AuxiliaryJudge
from .base import Agent
from .file_analyst import FileAnalyst
from .memory_analyst import MemoryAnalyst
from .mitre_mapper import MitreMapper
from .network_analyst import NetworkAnalyst

_ROLE_TO_CLASS: dict[str, type[Agent]] = {
    "memory_analyst":    MemoryAnalyst,
    "network_analyst":   NetworkAnalyst,
    "file_analyst":      FileAnalyst,
    "mitre_mapper":      MitreMapper,
    "auxiliary_judge":   AuxiliaryJudge,
}


def build_agent(agent_id: str, *, mock: bool = False,
                llm: LLMClient | None = None) -> Agent:
    cfg: AgentConfig = CLUSTER.agent(agent_id)
    cls = _ROLE_TO_CLASS[cfg.role]
    client = llm or build_client(
        cfg.model, role=cfg.role, mock=mock,
        api_key=groq_api_key_for(agent_id),
    )
    return cls(agent_id=agent_id, llm=client)
