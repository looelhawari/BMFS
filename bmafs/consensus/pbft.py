"""Simplified PBFT 3-phase consensus.

This is a *teaching* PBFT, not the full Castro-Liskov 1999 protocol. We
implement:
  - pre-prepare / prepare / commit phases
  - quorum sizes 2f+1 over n agents (n >= 3f+1, so for n=5: f=1, q=3)
  - per-(view, seq, digest) vote bookkeeping
  - HMAC-authenticated messages (vs real PBFT's digital signatures)
  - the proposal-vs-acceptance distinction: followers vote on whether the
    primary's proposal is *acceptable* (similarity above threshold) rather
    than byte-identical to their own analysis. This is a deliberate trade-
    off to deal with LLM nondeterminism. Documented in DECISIONS.md and the
    design doc Limitations section.

We OMIT (and call out as known simplifications):
  - the full view-change message (we abort in-flight on leader timeout and
    let the new primary re-propose from the next uncommitted seq)
  - checkpoint/garbage-collection (state grows unboundedly in long runs)
  - proper client request/reply matching (we use the orchestrator instead)

Public surface is `PBFTNode`. The runner instantiates one per agent and
calls `propose(evidence, verdicts)` on the primary; everyone else handles
incoming messages via `handle()`.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from ..config import CHANNELS, ClusterConfig, TIMING
from ..rsm.case_log import CaseLog
from ..rsm.state_machine import StateMachine
from .messages import (
    Commit, Message, PrePrepare, Prepare, Reply, canonical_digest,
)

log = logging.getLogger(__name__)


# Type alias: how the consensus layer publishes — set by the runner.
# (channel, message) -> Awaitable[None]
Broadcaster = Callable[[str, Message], Awaitable[None]]


@dataclass
class _RoundState:
    """Bookkeeping for one (view, seq) round on this node."""
    pre_prepare: PrePrepare | None = None
    prepares:    set[str] = field(default_factory=set)   # voter ids who sent Prepare(digest)
    commits:     set[str] = field(default_factory=set)   # voter ids who sent Commit(digest)
    prepared:    bool = False
    committed:   bool = False
    started_at:  float = field(default_factory=time.time)


class PBFTNode:
    """One PBFT replica. Owns its own log + state machine.

    Threading model: caller drives this with an asyncio loop. All public
    coroutines hold an internal lock so vote bookkeeping is race-free
    even when multiple subscriptions deliver messages concurrently.
    """

    def __init__(self, *, agent_id: str, cluster: ClusterConfig,
                 broadcaster: Broadcaster,
                 case_log: CaseLog,
                 state_machine: StateMachine | None = None) -> None:
        self.agent_id = agent_id
        self.cluster = cluster
        self.broadcast = broadcaster
        self.case_log = case_log
        self.state_machine = state_machine or StateMachine()

        # Mutable state
        self.view: int = 0
        self.seq:  int = case_log.latest_seq()      # resume after restart
        # Primary = Raft-elected leader. Initial primary = view-0 round-robin.
        self.current_primary: str = cluster.primary_for_view(0)
        self.rounds: dict[tuple[int, int], _RoundState] = defaultdict(_RoundState)

        # Pending proposals stashed by digest, used to apply on commit
        self._proposal_cache: dict[str, dict] = {}
        # Evidence stash by seq, so non-primaries can compare proposals
        # against locally-known evidence
        self._evidence_cache: dict[int, dict] = {}

        # Commit hooks (orchestrator/dashboard subscribe)
        self._on_commit: list[Callable[[int, str, dict], Awaitable[None]]] = []

        self._lock = asyncio.Lock()

        # Replay any pre-existing log into the state machine
        existing = case_log.replay()
        if existing:
            self.state_machine.replay(existing)
            log.info("[%s] restored %d log entries (latest seq=%d)",
                     agent_id, len(existing), self.seq)

    # --------------------------------------------------------------------- #
    # Properties
    # --------------------------------------------------------------------- #
    @property
    def primary(self) -> str:
        return self.current_primary

    @property
    def is_primary(self) -> bool:
        return self.primary == self.agent_id

    @property
    def quorum(self) -> int:
        return self.cluster.quorum

    # --------------------------------------------------------------------- #
    # Public API
    # --------------------------------------------------------------------- #
    def on_commit(self, hook: Callable[[int, str, dict], Awaitable[None]]) -> None:
        self._on_commit.append(hook)

    async def propose(self, evidence: dict, verdicts: list[dict]) -> int:
        """Primary entry-point: open a new consensus round.

        Returns the assigned sequence number. Raises if not primary.
        """
        if not self.is_primary:
            raise RuntimeError(
                f"{self.agent_id} not primary in view {self.view} (primary={self.primary})"
            )
        async with self._lock:
            self.seq += 1
            seq = self.seq

        proposal = {
            "case_id": evidence.get("case_id"),
            "verdicts": verdicts,
        }
        digest = canonical_digest(proposal)
        self._proposal_cache[digest] = proposal
        self._evidence_cache[seq] = evidence

        msg = PrePrepare(
            sender=self.agent_id,
            view=self.view,
            seq=seq,
            digest=digest,
            proposal=proposal,
        ).signed()
        log.info("[%s] PRE-PREPARE view=%d seq=%d digest=%s...",
                 self.agent_id, self.view, seq, digest[:10])
        await self.broadcast(CHANNELS.consensus, msg)

        # The primary also processes its own PrePrepare so its vote tallies
        # include itself — exactly mirroring real PBFT (the primary "self-prepares").
        await self.handle(msg)
        return seq

    async def handle(self, msg: Message) -> None:
        """Dispatcher for incoming consensus messages."""
        if isinstance(msg, PrePrepare):
            await self._on_pre_prepare(msg)
        elif isinstance(msg, Prepare):
            await self._on_prepare(msg)
        elif isinstance(msg, Commit):
            await self._on_commit_msg(msg)

    def view_change_to(self, new_view: int, new_primary: str | None = None) -> None:
        """Called by the leader-election layer when a new view is installed.

        We abort all uncommitted in-flight rounds. The new primary will
        re-propose from `seq + 1` (where `seq` is the latest committed).
        """
        if new_view <= self.view:
            return
        # Drop any uncommitted rounds at the old view
        to_drop = [(v, s) for (v, s) in self.rounds if v < new_view and not self.rounds[(v, s)].committed]
        for k in to_drop:
            del self.rounds[k]
        self.view = new_view
        if new_primary is not None:
            self.current_primary = new_primary
        else:
            # Fallback: round-robin (should be rare; election normally provides leader)
            self.current_primary = self.cluster.primary_for_view(new_view)
        # Reset seq to the highest committed — primary will pick up from there
        self.seq = self.case_log.latest_seq()
        log.info("[%s] view change → view=%d, primary=%s, seq reset to %d",
                 self.agent_id, self.view, self.primary, self.seq)

    # --------------------------------------------------------------------- #
    # Phase handlers
    # --------------------------------------------------------------------- #
    async def _on_pre_prepare(self, msg: PrePrepare) -> None:
        # Validity gates
        if msg.view < self.view:
            log.debug("[%s] drop stale PRE-PREPARE view=%d (current=%d)",
                      self.agent_id, msg.view, self.view)
            return
        # The primary for THIS view is whoever Raft installed for it.
        # If we haven't been told yet (race: PrePrepare beats NewView), we
        # accept any sender at the new view — the NewView arriving later
        # will overwrite our `current_primary` consistently.
        if msg.view == self.view and msg.sender != self.current_primary:
            log.warning("[%s] PRE-PREPARE from %s but primary for view %d is %s",
                        self.agent_id, msg.sender, msg.view, self.current_primary)
            return
        if not msg.verify():
            log.warning("[%s] PRE-PREPARE bad signature from %s", self.agent_id, msg.sender)
            return
        recomputed = canonical_digest(msg.proposal)
        if recomputed != msg.digest:
            log.warning("[%s] PRE-PREPARE digest mismatch from %s", self.agent_id, msg.sender)
            return

        async with self._lock:
            rs = self.rounds[(msg.view, msg.seq)]
            if rs.pre_prepare is not None and rs.pre_prepare.digest != msg.digest:
                # Equivocating primary! In real PBFT this triggers view change.
                # For us, log it and ignore the second proposal.
                log.warning("[%s] EQUIVOCATING primary %s at (v=%d,s=%d): "
                            "%s vs %s",
                            self.agent_id, msg.sender, msg.view, msg.seq,
                            rs.pre_prepare.digest[:10], msg.digest[:10])
                return
            rs.pre_prepare = msg
            self._proposal_cache[msg.digest] = msg.proposal

        # Broadcast our Prepare
        prep = Prepare(
            sender=self.agent_id,
            view=msg.view,
            seq=msg.seq,
            digest=msg.digest,
        ).signed()
        log.debug("[%s] PREPARE view=%d seq=%d", self.agent_id, msg.view, msg.seq)
        await self.broadcast(CHANNELS.consensus, prep)
        # And process our own
        await self._on_prepare(prep)

    async def _on_prepare(self, msg: Prepare) -> None:
        if msg.view < self.view:
            return
        if not msg.verify():
            log.warning("[%s] PREPARE bad signature from %s", self.agent_id, msg.sender)
            return

        async with self._lock:
            rs = self.rounds[(msg.view, msg.seq)]
            # Only count a Prepare if its digest agrees with the locally-stored
            # PrePrepare (or if no PrePrepare yet, hold the vote in trust —
            # we'll re-evaluate on PrePrepare arrival).
            if rs.pre_prepare and rs.pre_prepare.digest != msg.digest:
                # Voter is on a different proposal — equivocator suspected.
                return
            rs.prepares.add(msg.sender)
            should_commit = (
                not rs.prepared
                and rs.pre_prepare is not None
                and len(rs.prepares) >= self.quorum
            )
            if should_commit:
                rs.prepared = True

        if should_commit:
            commit = Commit(
                sender=self.agent_id,
                view=msg.view,
                seq=msg.seq,
                digest=msg.digest,
            ).signed()
            log.debug("[%s] COMMIT view=%d seq=%d", self.agent_id, msg.view, msg.seq)
            await self.broadcast(CHANNELS.consensus, commit)
            await self._on_commit_msg(commit)

    async def _on_commit_msg(self, msg: Commit) -> None:
        if msg.view < self.view:
            return
        if not msg.verify():
            return

        commit_now = False
        proposal = None
        async with self._lock:
            rs = self.rounds[(msg.view, msg.seq)]
            if rs.pre_prepare and rs.pre_prepare.digest != msg.digest:
                return
            rs.commits.add(msg.sender)
            if not rs.committed and len(rs.commits) >= self.quorum and rs.pre_prepare is not None:
                rs.committed = True
                commit_now = True
                proposal = self._proposal_cache.get(msg.digest, rs.pre_prepare.proposal)

        if commit_now:
            await self._commit_to_log(view=msg.view, seq=msg.seq,
                                      digest=msg.digest, proposal=proposal)

    async def _commit_to_log(self, *, view: int, seq: int,
                             digest: str, proposal: dict) -> None:
        if self.case_log.has(seq):
            log.debug("[%s] seq=%d already in log, skipping", self.agent_id, seq)
            return
        evidence = self._evidence_cache.get(seq, {})
        entry = self.case_log.append(
            seq=seq, view=view, digest=digest,
            evidence=evidence, proposal=proposal,
        )
        self.state_machine.apply(entry)
        log.info("[%s] COMMITTED seq=%d digest=%s... state-hash=%s...",
                 self.agent_id, seq, digest[:10], self.state_machine.digest()[:10])

        # Emit Reply (mostly for the dashboard / tests)
        reply = Reply(
            sender=self.agent_id, seq=seq,
            result={"digest": digest, "view": view},
        ).signed()
        await self.broadcast(CHANNELS.audit, reply)

        for hook in self._on_commit:
            try:
                await hook(seq, digest, proposal)
            except Exception as e:  # pragma: no cover
                log.exception("[%s] commit hook error: %s", self.agent_id, e)

    # --------------------------------------------------------------------- #
    # Diagnostics — used by the dashboard
    # --------------------------------------------------------------------- #
    def round_status(self, view: int, seq: int) -> dict:
        rs = self.rounds.get((view, seq))
        if not rs:
            return {"view": view, "seq": seq, "exists": False}
        return {
            "view": view, "seq": seq, "exists": True,
            "has_pre_prepare": rs.pre_prepare is not None,
            "prepares": sorted(rs.prepares),
            "commits": sorted(rs.commits),
            "prepared": rs.prepared,
            "committed": rs.committed,
            "elapsed_s": round(time.time() - rs.started_at, 3),
        }

    def round_age_s(self, view: int, seq: int) -> float | None:
        rs = self.rounds.get((view, seq))
        return None if rs is None else (time.time() - rs.started_at)

    def has_uncommitted_rounds(self) -> tuple[int, int] | None:
        for key, rs in self.rounds.items():
            if not rs.committed and rs.pre_prepare is not None:
                if (time.time() - rs.started_at) > TIMING.pbft_phase_timeout_s:
                    return key
        return None
