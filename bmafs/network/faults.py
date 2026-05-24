"""Network fault injection.

Wraps a `MessageBus` and applies configurable hostility:
  - random delay (uniform [delay_min, delay_max])
  - drop probability per message
  - partition: a set of (sender, receiver) pairs that NEVER deliver

Used in tests to provoke view changes and to demo asynchrony.
"""
from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from typing import AsyncIterator

from ..consensus.messages import Message
from .bus import MessageBus


@dataclass
class FaultProfile:
    delay_min_s: float = 0.0
    delay_max_s: float = 0.0
    drop_prob: float = 0.0
    partition_pairs: set[tuple[str, str]] = field(default_factory=set)
    seed: int | None = None


class FaultInjector(MessageBus):
    """A bus middleware. Use anywhere a MessageBus is expected."""

    def __init__(self, inner: MessageBus, profile: FaultProfile,
                 *, agent_id: str | None = None) -> None:
        self.inner = inner
        self.profile = profile
        self._rng = random.Random(profile.seed)
        # If set, this lets us suppress *outgoing* messages on partitioned pairs.
        self.agent_id = agent_id

    async def publish(self, channel: str, msg: Message) -> None:
        if self._rng.random() < self.profile.drop_prob:
            return
        if self.profile.delay_max_s > 0:
            delay = self._rng.uniform(self.profile.delay_min_s,
                                      self.profile.delay_max_s)
            await asyncio.sleep(delay)
        await self.inner.publish(channel, msg)

    async def subscribe(self, channel: str) -> AsyncIterator[Message]:
        async for msg in self.inner.subscribe(channel):
            if self.agent_id is not None:
                if (msg.sender, self.agent_id) in self.profile.partition_pairs:
                    continue
            yield msg

    async def append_to_stream(self, stream: str, msg: Message) -> str:
        return await self.inner.append_to_stream(stream, msg)

    async def read_stream(self, stream: str, *, from_id: str = "0"):
        return await self.inner.read_stream(stream, from_id=from_id)

    async def close(self) -> None:
        await self.inner.close()
