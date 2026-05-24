"""Two interchangeable message buses behind a single ABC.

`RedisBus`     — production path. pub/sub gives FIFO between any sender→
                  receiver pair; Redis Streams give a totally-ordered audit
                  log (`CHANNELS.audit` and `CHANNELS.consensus`).
`InMemoryBus`  — used by the test suite and in-process demo runs. Single
                  asyncio.Queue per channel, no network. Same API.

Both buses publish a parallel copy of every message into the audit stream
so the dashboard can replay the run from offset 0.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from abc import ABC, abstractmethod
from collections import defaultdict
from typing import AsyncIterator

from ..config import CHANNELS, REDIS_URL
from ..consensus.messages import Message, parse_envelope

log = logging.getLogger(__name__)


class MessageBus(ABC):
    @abstractmethod
    async def publish(self, channel: str, msg: Message) -> None: ...

    @abstractmethod
    async def subscribe(self, channel: str) -> AsyncIterator[Message]:
        """Async iterator. Note: registration of the underlying queue may
        not happen until the first `__anext__` is awaited. If you need the
        subscription to be live before `publish` is called (i.e. during a
        race-prone test), prefer `register_subscription`."""

    def register_subscription(self, channel: str):
        """Synchronously register a queue for `channel` and return an async
        iterator over it. The queue is in `_subscribers` immediately on return,
        so messages published after this call (even before the iterator is
        first awaited) are buffered, not dropped.

        Default implementation just delegates to `subscribe()`; the in-memory
        bus overrides for true synchronous registration.
        """
        return self.subscribe(channel)

    @abstractmethod
    async def append_to_stream(self, stream: str, msg: Message) -> str: ...

    @abstractmethod
    async def read_stream(self, stream: str, *, from_id: str = "0") -> list[tuple[str, Message]]: ...

    @abstractmethod
    async def close(self) -> None: ...


# --------------------------------------------------------------------------- #
# In-memory bus — the lifeline of the test suite
# --------------------------------------------------------------------------- #
class InMemoryBus(MessageBus):
    """Singleton-ish in-process bus. All agents in the same Python process
    share the same instance via `InMemoryBus.shared()`."""

    _instance: "InMemoryBus | None" = None

    def __init__(self) -> None:
        self._subscribers: dict[str, list[asyncio.Queue[Message]]] = defaultdict(list)
        self._streams:     dict[str, list[tuple[str, Message]]] = defaultdict(list)
        self._counter = 0
        self._lock = asyncio.Lock()
        self._closed = False

    @classmethod
    def shared(cls) -> "InMemoryBus":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_shared(cls) -> None:
        cls._instance = None

    async def publish(self, channel: str, msg: Message) -> None:
        if self._closed:
            return
        # Always mirror into the audit stream
        await self.append_to_stream(CHANNELS.audit, msg)
        for q in list(self._subscribers.get(channel, [])):
            await q.put(msg)

    async def subscribe(self, channel: str) -> AsyncIterator[Message]:
        q = self._make_queue(channel)
        async for msg in self._iterate_queue(channel, q):
            yield msg

    def register_subscription(self, channel: str):
        """Pre-register the queue synchronously so messages published before
        the iterator is first awaited are buffered."""
        q = self._make_queue(channel)
        return self._iterate_queue(channel, q)

    def _make_queue(self, channel: str) -> "asyncio.Queue[Message]":
        q: asyncio.Queue[Message] = asyncio.Queue()
        self._subscribers[channel].append(q)
        return q

    async def _iterate_queue(self, channel: str, q: "asyncio.Queue[Message]"):
        try:
            while not self._closed:
                msg = await q.get()
                yield msg
        finally:
            try:
                self._subscribers[channel].remove(q)
            except ValueError:
                pass

    async def append_to_stream(self, stream: str, msg: Message) -> str:
        async with self._lock:
            self._counter += 1
            entry_id = f"{int(time.time() * 1000)}-{self._counter}"
            self._streams[stream].append((entry_id, msg))
            return entry_id

    async def read_stream(self, stream: str, *, from_id: str = "0") -> list[tuple[str, Message]]:
        async with self._lock:
            if from_id == "0":
                return list(self._streams.get(stream, []))
            return [(eid, m) for eid, m in self._streams.get(stream, []) if eid > from_id]

    async def close(self) -> None:
        self._closed = True


# --------------------------------------------------------------------------- #
# Redis bus
# --------------------------------------------------------------------------- #
class RedisBus(MessageBus):
    """Async Redis wrapper. Tolerates Redis being slow to come up (retry loop)."""

    def __init__(self, url: str = REDIS_URL) -> None:
        self.url = url
        self._client = None         # type: ignore[assignment]
        self._connected_event = asyncio.Event()

    async def _connect(self) -> None:
        if self._client is not None:
            return
        try:
            import redis.asyncio as aioredis
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("redis package not installed") from e

        delay = 0.5
        for attempt in range(8):
            try:
                self._client = aioredis.from_url(
                    self.url, encoding="utf-8", decode_responses=True
                )
                await self._client.ping()
                self._connected_event.set()
                return
            except Exception as e:
                log.warning("redis connect attempt %d failed: %s", attempt + 1, e)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 5.0)
        raise RuntimeError(f"could not connect to redis at {self.url}")

    async def publish(self, channel: str, msg: Message) -> None:
        await self._connect()
        payload = msg.model_dump_json()
        await self._client.publish(channel, payload)
        await self.append_to_stream(CHANNELS.audit, msg)

    async def subscribe(self, channel: str) -> AsyncIterator[Message]:
        await self._connect()
        pubsub = self._client.pubsub()
        await pubsub.subscribe(channel)
        try:
            async for raw in pubsub.listen():
                if raw.get("type") != "message":
                    continue
                try:
                    yield parse_envelope(raw["data"])
                except (ValueError, json.JSONDecodeError) as e:
                    log.warning("dropped malformed message on %s: %s", channel, e)
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.close()

    async def append_to_stream(self, stream: str, msg: Message) -> str:
        await self._connect()
        return await self._client.xadd(stream, {"payload": msg.model_dump_json()})

    async def read_stream(self, stream: str, *, from_id: str = "0") -> list[tuple[str, Message]]:
        await self._connect()
        entries = await self._client.xrange(stream, min=from_id)
        out: list[tuple[str, Message]] = []
        for entry_id, fields in entries:
            try:
                out.append((entry_id, parse_envelope(fields["payload"])))
            except (ValueError, json.JSONDecodeError):
                continue
        return out

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
