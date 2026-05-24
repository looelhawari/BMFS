"""Lightweight view-change driver.

In real PBFT, view-change is a separate protocol with `view-change` and
`new-view` messages bundling proofs of prepared rounds. We delegate the
*election* of a new primary to the Raft layer (`raft_election.py`) and
trigger that election whenever the local PBFT node has an in-flight
round older than `pbft_phase_timeout_s`.

This file is just the glue: a coroutine that watches the PBFT node and
nudges the election layer when forward progress stalls. Once an election
is in flight, we back off — repeatedly nudging would prevent any
candidate from completing their vote-collection window.
"""
from __future__ import annotations

import asyncio
import logging
import time

from ..config import TIMING
from .pbft import PBFTNode
from .raft_election import RaftElection, Role

log = logging.getLogger(__name__)


class ViewChangeWatcher:
    def __init__(self, *, pbft: PBFTNode, election: RaftElection,
                 poll_s: float = 1.0) -> None:
        self.pbft = pbft
        self.election = election
        self.poll_s = poll_s
        self._stop = asyncio.Event()
        self._last_nudge_at: float = 0.0

    async def start(self) -> None:
        while not self._stop.is_set():
            await asyncio.sleep(self.poll_s)
            # Don't kick the election if one is already in flight or we just
            # nudged within the election timeout window.
            if self.election.role == Role.CANDIDATE:
                continue
            if (time.time() - self._last_nudge_at) < TIMING.election_timeout_max_s * 2:
                continue
            stuck = self.pbft.has_uncommitted_rounds()
            if stuck is not None:
                view, seq = stuck
                log.warning("[%s] stalled at (v=%d,s=%d), provoking election",
                            self.pbft.agent_id, view, seq)
                self.election._last_heartbeat_at = (
                    time.time() - 10 * TIMING.election_timeout_max_s
                )
                self._last_nudge_at = time.time()

    def stop(self) -> None:
        self._stop.set()
