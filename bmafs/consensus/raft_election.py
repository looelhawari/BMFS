"""Raft-style leader election.

We map Raft's `term` directly to PBFT's `view`. When a follower's heartbeat
timeout fires (no heartbeat from primary within `dead_after_s`), it becomes
a candidate, increments term, and broadcasts RequestVote. A node votes once
per term, granting if (a) it hasn't voted this term and (b) the candidate's
last log seq is >= its own. The first candidate to collect a majority
(> n/2) wins, broadcasts NewView, and becomes the PBFT primary.

Notes:
- Randomized election timeout breaks split votes.
- We do NOT replicate logs through Raft; PBFT does that. Raft is *only*
  used to pick the next view's primary.
- Pre-vote optimization is omitted for brevity.
"""
from __future__ import annotations

import asyncio
import logging
import random
import time
from enum import Enum

from ..config import CHANNELS, ClusterConfig, TIMING
from .messages import Heartbeat, Message, NewView, RequestVote, VoteGranted

log = logging.getLogger(__name__)


class Role(str, Enum):
    FOLLOWER  = "follower"
    CANDIDATE = "candidate"
    LEADER    = "leader"


class RaftElection:
    """Per-agent election state machine.

    The runner:
      1. instantiates one of these
      2. calls `record_heartbeat(sender)` for every Heartbeat seen
      3. calls `handle_election_msg(msg)` for RequestVote / VoteGranted / NewView
      4. awaits `start()` which loops forever, triggering elections on timeout
      5. registers `on_new_view(handler)` to be told when leadership changes
    """

    def __init__(self, *, agent_id: str, cluster: ClusterConfig,
                 broadcaster, get_last_log_seq, rng_seed: int | None = None) -> None:
        self.agent_id = agent_id
        self.cluster = cluster
        self.broadcast = broadcaster
        self._get_last_log_seq = get_last_log_seq

        self.role = Role.FOLLOWER
        self.term = 0                              # current term
        self.voted_for: dict[int, str] = {}        # term -> candidate we voted for
        self.votes_received: set[str] = set()
        self.leader: str = cluster.primary_for_view(0)

        self._last_heartbeat_at = time.time()
        self._timeout = self._random_timeout(rng_seed)
        self._stop = asyncio.Event()
        self._on_new_view = []

    # --------------------------------------------------------------------- #
    # Public hooks
    # --------------------------------------------------------------------- #
    def on_new_view(self, handler) -> None:
        self._on_new_view.append(handler)

    def record_heartbeat(self, sender: str, view: int = 0) -> None:
        """Note: any heartbeat from the *current* leader resets the timer.
        A heartbeat from a higher-view leader updates our term."""
        if view > self.term:
            self.term = view
            self.leader = sender
            self.role = Role.FOLLOWER
        if sender == self.leader:
            self._last_heartbeat_at = time.time()

    async def handle_election_msg(self, msg: Message) -> None:
        if isinstance(msg, RequestVote):
            await self._on_request_vote(msg)
        elif isinstance(msg, VoteGranted):
            await self._on_vote_granted(msg)
        elif isinstance(msg, NewView):
            await self._on_new_view_msg(msg)

    async def start(self) -> None:
        """Background loop. Trigger elections on heartbeat timeout."""
        while not self._stop.is_set():
            await asyncio.sleep(0.1)
            if self.role == Role.LEADER:
                continue
            if (time.time() - self._last_heartbeat_at) >= self._timeout:
                await self._begin_election()
                # Reset the timer AFTER starting so we wait the full
                # randomized window before re-trying. Without this we'd
                # immediately re-elect if our first attempt didn't reach
                # majority within ~100ms (livelock).
                self._last_heartbeat_at = time.time()
                self._timeout = self._random_timeout()

    def stop(self) -> None:
        self._stop.set()

    # --------------------------------------------------------------------- #
    # Election internals
    # --------------------------------------------------------------------- #
    async def _begin_election(self) -> None:
        self.term += 1
        self.role = Role.CANDIDATE
        self.voted_for[self.term] = self.agent_id
        self.votes_received = {self.agent_id}
        log.info("[%s] starting election term=%d", self.agent_id, self.term)

        rv = RequestVote(
            sender=self.agent_id,
            term=self.term,
            last_log_seq=self._get_last_log_seq(),
        ).signed()
        await self.broadcast(CHANNELS.election, rv)

    async def _on_request_vote(self, msg: RequestVote) -> None:
        if msg.term < self.term:
            await self._send_vote(msg.sender, msg.term, granted=False)
            return
        if msg.term > self.term:
            self.term = msg.term
            self.role = Role.FOLLOWER
            self.voted_for.pop(self.term, None)

        already_voted = self.voted_for.get(msg.term)
        log_ok = msg.last_log_seq >= self._get_last_log_seq()
        grant = (already_voted in (None, msg.sender)) and log_ok
        if grant:
            self.voted_for[msg.term] = msg.sender
            self._last_heartbeat_at = time.time()  # postpone our own election

        await self._send_vote(msg.sender, msg.term, granted=grant)

    async def _send_vote(self, candidate: str, term: int, granted: bool) -> None:
        vg = VoteGranted(
            sender=self.agent_id,
            term=term,
            granted=granted,
            voter=self.agent_id,
            candidate=candidate,
        ).signed()
        await self.broadcast(CHANNELS.election, vg)

    async def _on_vote_granted(self, msg: VoteGranted) -> None:
        # Filter: must be a positive vote, for me, in my current term, and
        # I must still be a candidate (not yet leader).
        if self.role != Role.CANDIDATE or msg.term != self.term or not msg.granted:
            return
        if msg.candidate != self.agent_id:
            return
        self.votes_received.add(msg.voter)
        majority = (self.cluster.n // 2) + 1
        log.debug("[%s] vote granted by %s (term=%d, total=%d/%d)",
                  self.agent_id, msg.voter, msg.term,
                  len(self.votes_received), majority)
        if len(self.votes_received) >= majority:
            await self._become_leader()

    async def _become_leader(self) -> None:
        self.role = Role.LEADER
        self.leader = self.agent_id
        log.info("[%s] elected leader at term=%d (votes=%d)",
                 self.agent_id, self.term, len(self.votes_received))
        nv = NewView(
            sender=self.agent_id,
            term=self.term,
            view=self.term,
            leader=self.agent_id,
        ).signed()
        await self.broadcast(CHANNELS.election, nv)
        await self._fire_new_view(self.term)

    async def _on_new_view_msg(self, msg: NewView) -> None:
        if msg.term < self.term:
            return
        self.term = msg.term
        self.role = Role.LEADER if msg.leader == self.agent_id else Role.FOLLOWER
        self.leader = msg.leader
        self._last_heartbeat_at = time.time()
        await self._fire_new_view(msg.view)

    async def _fire_new_view(self, view: int) -> None:
        for h in self._on_new_view:
            try:
                res = h(view)
                if asyncio.iscoroutine(res):
                    await res
            except Exception:
                log.exception("[%s] new_view handler failed", self.agent_id)

    @staticmethod
    def _random_timeout(seed: int | None = None) -> float:
        rng = random.Random(seed) if seed is not None else random
        return rng.uniform(TIMING.election_timeout_min_s,
                           TIMING.election_timeout_max_s)
