"""Leader election: kill the primary mid-flight, verify new primary takes over."""
import asyncio
import pytest

from bmafs.config import CHANNELS, CLUSTER
from bmafs.consensus.messages import Evidence, EvidenceProposed
from bmafs.network.bus import InMemoryBus
from bmafs.orchestrator.runner import AgentRunner


@pytest.mark.asyncio
async def test_leader_crash_triggers_election_and_resumes():
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners = []
    for aid in CLUSTER.agent_ids:
        r = AgentRunner(agent_id=aid, bus=bus, mock_llm=True)
        await r.start()
        runners.append(r)

    try:
        # commit one round normally
        await bus.publish(CHANNELS.evidence, EvidenceProposed(
            sender="orchestrator",
            evidence=Evidence(case_id="elect-1", artifact_type="memory_dump",
                              content="lsass mimikatz"),
        ).signed())
        for _ in range(120):
            if all(r.case_log.has(1) for r in runners):
                break
            await asyncio.sleep(0.1)
        assert all(r.case_log.has(1) for r in runners)

        # kill primary (view=0 → A0)
        primary_id = CLUSTER.primary_for_view(0)
        primary = next(r for r in runners if r.agent_id == primary_id)
        await primary.stop()
        runners.remove(primary)

        # Wait for election to install a new primary in the survivors.
        for _ in range(80):
            if any(r.pbft.view > 0 for r in runners):
                break
            await asyncio.sleep(0.1)

        # fire next round; the new primary must propose and commit
        await bus.publish(CHANNELS.evidence, EvidenceProposed(
            sender="orchestrator",
            evidence=Evidence(case_id="elect-2", artifact_type="memory_dump",
                              content="Cobalt Strike beacon"),
        ).signed())

        for _ in range(300):
            if all(r.case_log.has(2) for r in runners):
                break
            await asyncio.sleep(0.1)

        survived_committed = sum(1 for r in runners if r.case_log.has(2))
        assert survived_committed >= CLUSTER.quorum, \
            f"only {survived_committed} survivors committed; needed {CLUSTER.quorum}"

        # view should have advanced past 0
        assert any(r.pbft.view > 0 for r in runners), \
            f"no view change happened: views={[r.pbft.view for r in runners]}"
    finally:
        await asyncio.gather(*(r.stop() for r in runners))
        InMemoryBus.reset_shared()
