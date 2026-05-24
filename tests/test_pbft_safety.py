"""PBFT safety: no two honest replicas commit different values for the same seq."""
import asyncio
import pytest

from bmafs.config import CHANNELS, CLUSTER
from bmafs.consensus.messages import Evidence, EvidenceProposed


def _ev(case_id: str, content: str) -> EvidenceProposed:
    return EvidenceProposed(
        sender="orchestrator",
        evidence=Evidence(case_id=case_id, artifact_type="memory_dump",
                          content=content),
    ).signed()


@pytest.mark.asyncio
async def test_safety_single_round(cluster):
    bus = cluster[0].bus
    await bus.publish(CHANNELS.evidence, _ev("safety-1", "lsass mimikatz"))

    # wait for commits
    for _ in range(150):
        if all(r.case_log.has(1) for r in cluster):
            break
        await asyncio.sleep(0.1)

    # SAFETY: every replica that committed seq=1 has the same digest
    digests = {r.agent_id: r.case_log.get(1).digest for r in cluster
               if r.case_log.has(1)}
    assert len(digests) == CLUSTER.n, f"only {len(digests)} replicas committed"
    assert len(set(digests.values())) == 1, f"divergent digests: {digests}"


@pytest.mark.asyncio
async def test_safety_three_rounds(cluster):
    bus = cluster[0].bus
    contents = [
        "lsass mimikatz dump",
        "Cobalt Strike beacon over 443",
        "powershell base64 IEX webclient",
    ]
    for i, c in enumerate(contents, start=1):
        await bus.publish(CHANNELS.evidence, _ev(f"safety-multi-{i}", c))
        # let one round commit before firing the next
        for _ in range(100):
            if all(r.case_log.has(i) for r in cluster):
                break
            await asyncio.sleep(0.1)

    # All three sequences must converge across all replicas
    for seq in (1, 2, 3):
        digests = {r.agent_id: r.case_log.get(seq).digest for r in cluster
                   if r.case_log.has(seq)}
        assert len(digests) == CLUSTER.n, f"seq={seq} only on {len(digests)} replicas"
        assert len(set(digests.values())) == 1, f"seq={seq} divergent: {digests}"
