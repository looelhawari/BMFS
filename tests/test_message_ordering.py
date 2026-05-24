"""FIFO + total-order verifiers."""
import asyncio
import pytest

from bmafs.network.bus import InMemoryBus
from bmafs.network.ordering import FifoVerifier, TotalOrderVerifier


def test_fifo_verifier_passes_on_monotone():
    v = FifoVerifier()
    for s in range(1, 100):
        assert v.observe("A0", "A1", s)
    assert v.ok


def test_fifo_verifier_flags_reorder():
    v = FifoVerifier()
    assert v.observe("A0", "A1", 1)
    assert v.observe("A0", "A1", 2)
    assert not v.observe("A0", "A1", 1)  # out-of-order
    assert not v.ok


def test_total_order_verifier_consistent():
    v = TotalOrderVerifier()
    for replica in ("A0", "A1", "A2", "A3", "A4"):
        for seq in range(1, 11):
            v.observe(replica, seq, f"digest-{seq}")
    assert v.consistent()


def test_total_order_verifier_flags_divergence():
    v = TotalOrderVerifier()
    v.observe("A0", 1, "digest-X")
    v.observe("A1", 1, "digest-Y")
    assert not v.consistent()


@pytest.mark.asyncio
async def test_inmemory_bus_preserves_publish_order():
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    received: list[int] = []

    from bmafs.consensus.messages import Heartbeat

    async def consumer():
        async for msg in bus.subscribe("test.fifo"):
            received.append(int(msg.timestamp))
            if len(received) >= 50:
                return

    task = asyncio.create_task(consumer())
    await asyncio.sleep(0.05)
    for i in range(50):
        await bus.publish("test.fifo",
                          Heartbeat(sender="A0", timestamp=float(i)).signed())
    await asyncio.wait_for(task, timeout=5)
    assert received == list(range(50))
    InMemoryBus.reset_shared()
