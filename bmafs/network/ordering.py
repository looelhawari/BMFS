"""Verifiers for the three message-ordering guarantees claimed in the design doc.

These run inside tests (and optionally as background watchers in the dashboard)
to *prove* the ordering properties rather than just asserting them in prose.

- FIFO     : per (sender, receiver) pair, monotonically increasing seq numbers.
- Causal   : Lamport-style happens-before; a `send(seq=k)` precedes any
             dependent `recv(seq=k+1)`. We approximate this with vector
             clocks attached to each message in tests.
- Total    : every replica sees commits in the *same* global order. We get this
             from Redis Streams (or InMemoryBus's stream): both record a single
             insertion-ordered log all replicas read.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass


class FifoVerifier:
    """Records one sequence number per (sender, receiver) pair and asserts
    they only ever increase. Call `observe(sender, receiver, seq)` per message."""

    def __init__(self) -> None:
        self._last: dict[tuple[str, str], int] = {}
        self.violations: list[str] = []

    def observe(self, sender: str, receiver: str, seq: int) -> bool:
        key = (sender, receiver)
        prev = self._last.get(key)
        if prev is not None and seq <= prev:
            self.violations.append(
                f"FIFO violation {sender}->{receiver}: seq {seq} arrived after {prev}"
            )
            return False
        self._last[key] = seq
        return True

    @property
    def ok(self) -> bool:
        return not self.violations


class TotalOrderVerifier:
    """Compares the commit order observed by each replica.

    Feed `observe(replica_id, seq, digest)` once per local commit; at the end
    call `consistent()`. Total order means: for every pair (i, j), if both
    replicas committed seq=k they committed *the same digest*.
    """

    def __init__(self) -> None:
        self._by_seq: dict[int, dict[str, str]] = defaultdict(dict)
        self.violations: list[str] = []

    def observe(self, replica: str, seq: int, digest: str) -> None:
        existing = self._by_seq[seq]
        for other_replica, other_digest in existing.items():
            if other_digest != digest:
                self.violations.append(
                    f"TOTAL-ORDER violation seq={seq}: {replica}={digest[:8]} "
                    f"vs {other_replica}={other_digest[:8]}"
                )
        existing[replica] = digest

    def consistent(self) -> bool:
        return not self.violations


@dataclass
class _VC:
    clock: dict[str, int]

    def merge(self, other: "_VC") -> None:
        for k, v in other.clock.items():
            if v > self.clock.get(k, 0):
                self.clock[k] = v

    def increment(self, who: str) -> None:
        self.clock[who] = self.clock.get(who, 0) + 1

    def happens_before(self, other: "_VC") -> bool:
        less_or_eq = all(
            self.clock.get(k, 0) <= other.clock.get(k, 0) for k in self.clock
        )
        strict = any(
            self.clock.get(k, 0) < other.clock.get(k, 0)
            for k in set(self.clock) | set(other.clock)
        )
        return less_or_eq and strict


class CausalVerifier:
    """Vector-clock checker. Each agent maintains its own clock; on send,
    increment own slot; on receive, merge then deliver only when all
    causal dependencies are present."""

    def __init__(self, replicas: list[str]) -> None:
        self.replicas = list(replicas)
        self._clocks = {r: _VC({x: 0 for x in self.replicas}) for r in self.replicas}
        self.violations: list[str] = []

    def on_send(self, sender: str) -> dict[str, int]:
        self._clocks[sender].increment(sender)
        return dict(self._clocks[sender].clock)

    def on_receive(self, receiver: str, sender: str, msg_clock: dict[str, int]) -> bool:
        # delivery rule: msg_clock[sender] == local[sender] + 1 AND
        #                msg_clock[k] <= local[k] for all k != sender
        local = self._clocks[receiver].clock
        if msg_clock.get(sender, 0) != local.get(sender, 0) + 1:
            self.violations.append(
                f"causal: {receiver} got {sender}@{msg_clock.get(sender)} "
                f"with local {sender}@{local.get(sender)}"
            )
            return False
        for k, v in msg_clock.items():
            if k == sender:
                continue
            if v > local.get(k, 0):
                self.violations.append(
                    f"causal: {receiver} missing dependency {k}@{v}"
                )
                return False
        self._clocks[receiver].merge(_VC(msg_clock))
        return True

    @property
    def ok(self) -> bool:
        return not self.violations
