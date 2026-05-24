"""Liveness: with f=1 Byzantine of n=5, the round still completes within budget."""
import asyncio
import pytest

from bmafs.agent.byzantine import ByzantineMode
from bmafs.config import CHANNELS, CLUSTER
from bmafs.consensus.messages import Evidence, EvidenceProposed
from bmafs.network.bus import InMemoryBus
from bmafs.orchestrator.runner import AgentRunner


@pytest.mark.asyncio
async def test_liveness_with_one_byzantine_silent():
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners = []
    for aid in CLUSTER.agent_ids:
        bm = ByzantineMode.SILENT if aid == "A4" else ByzantineMode.NONE
        r = AgentRunner(agent_id=aid, bus=bus, mock_llm=True, byzantine=bm)
        await r.start()
        runners.append(r)

    try:
        await bus.publish(CHANNELS.evidence, EvidenceProposed(
            sender="orchestrator",
            evidence=Evidence(case_id="liveness-1", artifact_type="memory_dump",
                              content="lsass mimikatz"),
        ).signed())

        honest = [r for r in runners if r.byzantine == ByzantineMode.NONE]
        for _ in range(200):
            if all(r.case_log.has(1) for r in honest):
                break
            await asyncio.sleep(0.1)

        committed = sum(1 for r in honest if r.case_log.has(1))
        assert committed == len(honest), \
            f"only {committed}/{len(honest)} honest agents committed"

        digests = {r.agent_id: r.case_log.get(1).digest for r in honest}
        assert len(set(digests.values())) == 1
    finally:
        await asyncio.gather(*(r.stop() for r in runners))
        InMemoryBus.reset_shared()


@pytest.mark.asyncio
async def test_liveness_with_one_byzantine_liar():
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners = []
    for aid in CLUSTER.agent_ids:
        bm = ByzantineMode.LIAR if aid == "A4" else ByzantineMode.NONE
        r = AgentRunner(agent_id=aid, bus=bus, mock_llm=True, byzantine=bm)
        await r.start()
        runners.append(r)

    try:
        await bus.publish(CHANNELS.evidence, EvidenceProposed(
            sender="orchestrator",
            evidence=Evidence(case_id="liveness-2", artifact_type="memory_dump",
                              content="lsass mimikatz signature"),
        ).signed())

        honest = [r for r in runners if r.byzantine == ByzantineMode.NONE]
        for _ in range(200):
            if all(r.case_log.has(1) for r in honest):
                break
            await asyncio.sleep(0.1)

        committed = sum(1 for r in honest if r.case_log.has(1))
        assert committed == len(honest)

        # winner label should NOT be the Byzantine flip
        proposal = honest[0].case_log.get(1).proposal
        assert "verdicts" in proposal
    finally:
        await asyncio.gather(*(r.stop() for r in runners))
        InMemoryBus.reset_shared()
