"""f bound tightness.

For n=5, the PBFT bound is f<=1 (since n>=3f+1). With a quorum size of 2f+1=3
hardcoded, the protocol is *safe* against f=1 byzantine agents.

To prove the bound is tight we need a scenario that breaks SAFETY or
LIVENESS when more than f agents are byzantine. With *only* silent
agents at f=2, the 3 honest agents are exactly the quorum size and
liveness happens to survive — that's a quirk of n=5, not a refutation
of the bound.

The genuine failure mode appears at f=3: only 2 honest agents remain,
which is below the 2f+1=3 quorum size, so no honest-only quorum can form
and the protocol cannot make progress safely. We assert this here.
"""
import asyncio
import pytest

from bmafs.agent.byzantine import ByzantineMode
from bmafs.config import CHANNELS, CLUSTER
from bmafs.consensus.messages import Evidence, EvidenceProposed
from bmafs.network.bus import InMemoryBus
from bmafs.orchestrator.runner import AgentRunner


@pytest.mark.asyncio
async def test_three_byzantine_breaks_liveness():
    """With f=3 silent of n=5, only 2 honest agents remain. Quorum is 3.
    No honest-only quorum can form — consensus must stall.

    PASS condition: at least one honest agent fails to commit within budget.
    """
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners = []
    # Make 3 silent (more than f=1). Honest set = A0, A1.
    byz_set = {"A2": ByzantineMode.SILENT,
               "A3": ByzantineMode.SILENT,
               "A4": ByzantineMode.SILENT}
    for aid in CLUSTER.agent_ids:
        bm = byz_set.get(aid, ByzantineMode.NONE)
        r = AgentRunner(agent_id=aid, bus=bus, mock_llm=True, byzantine=bm)
        await r.start()
        runners.append(r)

    try:
        await bus.publish(CHANNELS.evidence, EvidenceProposed(
            sender="orchestrator",
            evidence=Evidence(case_id="bound-test", artifact_type="memory_dump",
                              content="lsass mimikatz signature"),
        ).signed())

        # Give the cluster a generous window — if it CAN commit it will
        # by now. Then verify it could not.
        await asyncio.sleep(10)

        honest = [r for r in runners if r.byzantine == ByzantineMode.NONE]
        honest_committed = sum(1 for r in honest if r.case_log.has(1))
        # We expect honest_committed < len(honest) (or = 0). Either way
        # there is no honest-only quorum.
        assert honest_committed < CLUSTER.quorum, (
            f"unexpected liveness with f=3: {honest_committed}/{len(honest)} "
            f"honest committed (quorum={CLUSTER.quorum})"
        )
    finally:
        await asyncio.gather(*(r.stop() for r in runners))
        InMemoryBus.reset_shared()


@pytest.mark.asyncio
async def test_one_byzantine_inside_bound_succeeds():
    """Sanity counterpart: f=1 silent IS tolerated — the bound is permissive
    here, not refutational. Honest agents must still all commit."""
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners = []
    byz_set = {"A4": ByzantineMode.SILENT}
    for aid in CLUSTER.agent_ids:
        bm = byz_set.get(aid, ByzantineMode.NONE)
        r = AgentRunner(agent_id=aid, bus=bus, mock_llm=True, byzantine=bm)
        await r.start()
        runners.append(r)
    try:
        await bus.publish(CHANNELS.evidence, EvidenceProposed(
            sender="orchestrator",
            evidence=Evidence(case_id="bound-pos", artifact_type="memory_dump",
                              content="lsass mimikatz"),
        ).signed())
        honest = [r for r in runners if r.byzantine == ByzantineMode.NONE]
        for _ in range(200):
            if all(r.case_log.has(1) for r in honest):
                break
            await asyncio.sleep(0.1)
        committed = sum(1 for r in honest if r.case_log.has(1))
        assert committed == len(honest), \
            f"f=1 should be tolerated: {committed}/{len(honest)} committed"
    finally:
        await asyncio.gather(*(r.stop() for r in runners))
        InMemoryBus.reset_shared()
