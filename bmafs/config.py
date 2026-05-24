"""Cluster-wide configuration: agent roster, model assignments, and tunables.

The 5 agents are hard-coded. To scale beyond 5, extend `CLUSTER` and
recompute `f` via `(n - 1) // 3`. The PBFT quorum size is `2f + 1`.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


# --------------------------------------------------------------------------- #
# Model pool — only the four Groq-hosted models the user has access to.
# Keep this list as the SINGLE SOURCE OF TRUTH for which models exist.
# --------------------------------------------------------------------------- #
GROQ_MODELS = {
    "gpt_oss_120b":  "openai/gpt-oss-120b",
    "gpt_oss_20b":   "openai/gpt-oss-20b",
    "qwen3_32b":     "qwen/qwen3-32b",
    "llama4_scout":  "meta-llama/llama-4-scout-17b-16e-instruct",
    "llama3_70b":    "llama-3.3-70b-versatile",
}


@dataclass(frozen=True)
class AgentConfig:
    agent_id: str
    role: str
    model: str
    description: str


@dataclass(frozen=True)
class ClusterConfig:
    agents: tuple[AgentConfig, ...]

    @property
    def n(self) -> int:
        return len(self.agents)

    @property
    def f(self) -> int:
        """Maximum tolerated Byzantine agents under PBFT (n >= 3f + 1)."""
        return (self.n - 1) // 3

    @property
    def quorum(self) -> int:
        """PBFT quorum size for prepare/commit (2f + 1)."""
        return 2 * self.f + 1

    @property
    def agent_ids(self) -> tuple[str, ...]:
        return tuple(a.agent_id for a in self.agents)

    def agent(self, agent_id: str) -> AgentConfig:
        for a in self.agents:
            if a.agent_id == agent_id:
                return a
        raise KeyError(f"unknown agent: {agent_id}")

    def primary_for_view(self, view: int) -> str:
        """Round-robin primary by view number."""
        return self.agent_ids[view % self.n]


CLUSTER = ClusterConfig(agents=(
    AgentConfig("A0", "memory_analyst",
                GROQ_MODELS["gpt_oss_120b"],
                "Volatility-flavored memory dump triage"),
    AgentConfig("A1", "network_analyst",
                GROQ_MODELS["gpt_oss_20b"],
                "PCAP / netflow indicator extraction"),
    AgentConfig("A2", "file_analyst",
                GROQ_MODELS["llama4_scout"],
                "File-sample triage: hashes, magic bytes, packers"),
    AgentConfig("A3", "mitre_mapper",
                GROQ_MODELS["qwen3_32b"],
                "Maps observed TTPs to MITRE ATT&CK techniques"),
    AgentConfig("A4", "auxiliary_judge",
                GROQ_MODELS["llama3_70b"],
                "Cross-checks the other four; tiebreaker"),
))


# --------------------------------------------------------------------------- #
# Runtime knobs
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class TimingConfig:
    heartbeat_interval_s:    float = 1.0
    heartbeat_dead_after_s:  float = 4.0     # mark agent down after this gap

    # Raft election randomized timeout window. Wider window = lower
    # split-vote probability. With 4 candidates, a 1.5s spread isn't enough.
    election_timeout_min_s:  float = 0.5
    election_timeout_max_s:  float = 2.5

    # PBFT phase timeout — if leader is silent this long, trigger view change.
    pbft_phase_timeout_s:    float = 5.0

    # Verdict similarity threshold (cosine of label/IOC overlap, 0..1) below
    # which a follower votes against a primary's proposal.
    similarity_threshold:    float = 0.55


TIMING = TimingConfig()


# --------------------------------------------------------------------------- #
# Paths & secrets
# --------------------------------------------------------------------------- #
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
REPLICA_DIR = DATA_DIR / "replicas"
EVIDENCE_DIR = DATA_DIR / "evidence"
MITRE_CACHE = DATA_DIR / "mitre_attack.json"

REPLICA_DIR.mkdir(parents=True, exist_ok=True)
(DATA_DIR / "logs").mkdir(parents=True, exist_ok=True)


def replica_db_path(agent_id: str) -> Path:
    return REPLICA_DIR / f"caselog_{agent_id}.sqlite"


GROQ_API_KEY     = os.getenv("GROQ_API_KEY", "")
REDIS_URL        = os.getenv("REDIS_URL", "redis://localhost:6379/0")
HMAC_SECRET      = os.getenv("BMAFS_HMAC_SECRET", "dev-secret").encode("utf-8")
LOG_LEVEL        = os.getenv("BMAFS_LOG_LEVEL", "INFO")
MAX_LLM_PER_ROUND = int(os.getenv("BMAFS_MAX_LLM_CALLS_PER_ROUND", "10"))


def groq_api_key_for(agent_id: str) -> str:
    """Resolve the API key for a given agent.

    Resolution order:
      1. GROQ_API_KEY_<AGENT_ID>   (e.g. GROQ_API_KEY_A0)
      2. GROQ_API_KEY              (single shared key fallback)

    Per-agent keys spread rate-limit pressure across distinct accounts —
    important on Groq's free tier where each key has its own RPM/TPM quota.
    """
    specific = os.getenv(f"GROQ_API_KEY_{agent_id.upper()}")
    if specific:
        return specific
    return GROQ_API_KEY


# --------------------------------------------------------------------------- #
# Channel names — keep all Redis topic strings in one place.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Channels:
    broadcast:   str = "bmafs.broadcast"
    heartbeat:   str = "bmafs.heartbeat"
    consensus:   str = "bmafs.consensus"     # Redis Stream — totally ordered
    election:    str = "bmafs.election"
    evidence:    str = "bmafs.evidence"
    audit:       str = "bmafs.audit"          # everything goes here for the dashboard
    control:     str = "bmafs.control"        # dashboard → agents (shutdown, byzantine mode, ...)

    def direct(self, agent_id: str) -> str:
        return f"bmafs.direct.{agent_id}"


CHANNELS = Channels()


__all__ = [
    "GROQ_MODELS", "AgentConfig", "ClusterConfig", "CLUSTER",
    "TimingConfig", "TIMING",
    "PROJECT_ROOT", "DATA_DIR", "REPLICA_DIR", "EVIDENCE_DIR", "MITRE_CACHE",
    "replica_db_path",
    "GROQ_API_KEY", "groq_api_key_for",
    "REDIS_URL", "HMAC_SECRET", "LOG_LEVEL", "MAX_LLM_PER_ROUND",
    "Channels", "CHANNELS",
]
