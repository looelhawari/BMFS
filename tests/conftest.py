"""Shared pytest fixtures.

All tests run against the in-process bus + mock LLM. No network, no API keys.
"""
from __future__ import annotations

import asyncio
import logging

import pytest
import pytest_asyncio

from bmafs.config import CLUSTER, replica_db_path
from bmafs.network.bus import InMemoryBus
from bmafs.orchestrator.runner import AgentRunner

logging.basicConfig(level=logging.WARNING)


def _wipe_replicas() -> None:
    for aid in CLUSTER.agent_ids:
        for suffix in ("", "-wal", "-shm"):
            p = replica_db_path(aid).with_suffix(f".sqlite{suffix}")
            if p.exists():
                p.unlink()


@pytest.fixture(autouse=True)
def _isolate_replicas():
    _wipe_replicas()
    InMemoryBus.reset_shared()
    yield
    _wipe_replicas()
    InMemoryBus.reset_shared()


@pytest_asyncio.fixture
async def cluster():
    """Spin up an honest 5-agent cluster on the in-process bus."""
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners: list[AgentRunner] = []
    for aid in CLUSTER.agent_ids:
        r = AgentRunner(agent_id=aid, bus=bus, mock_llm=True)
        await r.start()
        runners.append(r)
    yield runners
    await asyncio.gather(*(r.stop() for r in runners))
    InMemoryBus.reset_shared()
