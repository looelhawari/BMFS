"""Per-agent process: wires LLM agent + PBFT + Raft + bus into a single loop.

CLI:
    python -m bmafs.orchestrator.runner --agent A0
    python -m bmafs.orchestrator.runner --agent A0 --byzantine liar
    python -m bmafs.orchestrator.runner --agent A0 --bus memory   (in-process tests)
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
import time  # noqa: F401  (kept for diagnostic timing)
from typing import Optional

import typer

from ..agent import build_agent, ByzantineMode, corrupt_verdict
from ..agent.byzantine import equivocate, from_env as byz_from_env
from ..config import (
    CHANNELS, CLUSTER, LOG_LEVEL, REPLICA_DIR, TIMING, replica_db_path,
)
from ..consensus.aggregator import aggregate
from ..consensus.messages import (
    Commit, ControlMessage, EvidenceProposed, Heartbeat, Message,
    NewView, PrePrepare, Prepare,
    RequestVote, VoteGranted, Verdict, parse_envelope,
)
from ..consensus.pbft import PBFTNode
from ..consensus.raft_election import RaftElection
from ..consensus.view_change import ViewChangeWatcher
from ..network.bus import InMemoryBus, MessageBus, RedisBus
from ..rsm.case_log import CaseLog

app = typer.Typer(add_completion=False)
log = logging.getLogger("bmafs.runner")


class AgentRunner:
    """One per agent process. Owns:
        - the LLM-backed Agent
        - a PBFT node
        - a Raft election state machine
        - subscriptions to the relevant Redis channels
    """

    def __init__(self, *, agent_id: str, bus: MessageBus,
                 byzantine: ByzantineMode = ByzantineMode.NONE,
                 mock_llm: bool = False) -> None:
        self.agent_id = agent_id
        self.cluster = CLUSTER
        self.bus = bus
        self.byzantine = byzantine

        self.agent = build_agent(agent_id, mock=mock_llm)
        self.case_log = CaseLog(replica_db_path(agent_id))
        self.pbft = PBFTNode(
            agent_id=agent_id,
            cluster=self.cluster,
            broadcaster=self._broadcast,
            case_log=self.case_log,
        )
        self.election = RaftElection(
            agent_id=agent_id,
            cluster=self.cluster,
            broadcaster=self._broadcast,
            get_last_log_seq=lambda: self.case_log.latest_seq(),
        )
        self.election.on_new_view(self._on_new_view)
        self.view_watcher = ViewChangeWatcher(pbft=self.pbft, election=self.election)

        # Cache of analyses we've done locally — primary uses these to bundle
        # a proposal; followers compare against the primary's bundle.
        self._verdicts: dict[str, list[Verdict]] = {}  # case_id -> [verdict, ...]
        # Evidence we've analyzed but haven't yet seen committed. If we
        # become primary mid-flight (post-election), we re-propose.
        self._pending_evidence: dict[str, EvidenceProposed] = {}

        self._tasks: list[asyncio.Task] = []
        self._stop = asyncio.Event()

    # --------------------------------------------------------------------- #
    # Lifecycle
    # --------------------------------------------------------------------- #
    async def start(self) -> None:
        log.info("[%s] starting (byzantine=%s, role=%s, primary=%s)",
                 self.agent_id, self.byzantine.value, self.agent.role,
                 self.cluster.primary_for_view(0))
        # Pre-register subscriptions synchronously so we don't lose any
        # messages published between start() returning and the first await
        # inside the consumer task.
        for ch in (CHANNELS.broadcast, CHANNELS.consensus, CHANNELS.election,
                   CHANNELS.heartbeat, CHANNELS.evidence, CHANNELS.control):
            iterator = self.bus.register_subscription(ch)
            self._tasks.append(asyncio.create_task(self._sub_loop_iter(ch, iterator)))
        self._tasks.append(asyncio.create_task(self._heartbeat_loop()))
        self._tasks.append(asyncio.create_task(self.election.start()))
        self._tasks.append(asyncio.create_task(self.view_watcher.start()))

    async def stop(self) -> None:
        self._stop.set()
        self.election.stop()
        self.view_watcher.stop()
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        await self.bus.close()
        self.case_log.close()

    async def run_forever(self) -> None:
        await self.start()
        try:
            await self._stop.wait()
        finally:
            await self.stop()

    # --------------------------------------------------------------------- #
    # Bus plumbing
    # --------------------------------------------------------------------- #
    async def _broadcast(self, channel: str, msg: Message) -> None:
        # Equivocator-as-primary specialization is handled in `propose()`,
        # not here, so this stays simple.
        if self.byzantine == ByzantineMode.SILENT:
            return
        await self.bus.publish(channel, msg)

    async def _sub_loop_iter(self, channel: str, iterator) -> None:
        try:
            async for msg in iterator:
                # Don't process our own broadcasts twice — PBFT handles its own
                # PrePrepare/Prepare/Commit synchronously inside propose/handle.
                if msg.sender == self.agent_id and channel == CHANNELS.consensus:
                    continue
                await self._dispatch(msg)
        except asyncio.CancelledError:
            return
        except Exception:
            log.exception("[%s] subscription %s crashed", self.agent_id, channel)

    async def _dispatch(self, msg: Message) -> None:
        if isinstance(msg, Heartbeat):
            self.election.record_heartbeat(msg.sender, view=msg.view)
        elif isinstance(msg, (RequestVote, VoteGranted, NewView)):
            await self.election.handle_election_msg(msg)
        elif isinstance(msg, (PrePrepare, Prepare, Commit)):
            await self.pbft.handle(msg)
        elif isinstance(msg, EvidenceProposed):
            await self._on_evidence(msg)
        elif isinstance(msg, ControlMessage):
            await self._on_control(msg)

    async def _on_control(self, msg: ControlMessage) -> None:
        if msg.target not in (self.agent_id, "*"):
            return
        log.warning("[%s] CONTROL action=%s args=%s",
                    self.agent_id, msg.action, msg.args)
        if msg.action == "shutdown":
            # Graceful exit so docker `restart: unless-stopped` can revive us.
            self._stop.set()
            await asyncio.sleep(0.1)
            os._exit(0)
        elif msg.action == "set_byzantine":
            mode = msg.args.get("mode", "none").lower()
            try:
                self.byzantine = ByzantineMode(mode)
            except ValueError:
                log.warning("[%s] unknown byzantine mode %r", self.agent_id, mode)
        elif msg.action == "force_election":
            # Pretend the leader heartbeat is ancient so the election timer fires
            self.election._last_heartbeat_at = 0.0
        elif msg.action == "ping":
            log.info("[%s] PONG", self.agent_id)

    async def _heartbeat_loop(self) -> None:
        try:
            while not self._stop.is_set():
                hb = Heartbeat(
                    sender=self.agent_id,
                    view=self.pbft.view,
                    is_primary=self.pbft.is_primary,
                ).signed()
                await self.bus.publish(CHANNELS.heartbeat, hb)
                await asyncio.sleep(TIMING.heartbeat_interval_s)
        except asyncio.CancelledError:
            return

    # --------------------------------------------------------------------- #
    # Evidence handling — analysis + (if primary) propose
    # --------------------------------------------------------------------- #
    async def _on_evidence(self, msg: EvidenceProposed) -> None:
        ev = msg.evidence
        log.info("[%s] received evidence case=%s artifact=%s",
                 self.agent_id, ev.case_id, ev.artifact_type)
        self._pending_evidence[ev.case_id] = msg
        result = await self.agent.analyze(ev)
        v = result.verdict
        if self.byzantine in (ByzantineMode.LIAR, ByzantineMode.EQUIVOCATOR):
            corrupted = corrupt_verdict(v, self.byzantine)
            if corrupted is not None:
                v = corrupted
        self._verdicts.setdefault(ev.case_id, []).append(v)
        log.info("[%s] verdict: %s (conf=%.2f)", self.agent_id,
                 v.threat_label, v.confidence)

        if self.pbft.is_primary:
            asyncio.create_task(self._propose_when_ready(ev))

    async def _propose_when_ready(self, evidence) -> None:
        case_id = evidence.case_id
        deadline = time.time() + 4.0
        target = self.cluster.n  # all agents, including ourselves
        while time.time() < deadline:
            if len(self._verdicts.get(case_id, [])) >= self.cluster.quorum:
                # got at least a quorum of verdicts; proceed
                if len(self._verdicts.get(case_id, [])) >= target:
                    break
            await asyncio.sleep(0.2)

        verdicts = self._verdicts.get(case_id, [])
        proposal = aggregate(verdicts)

        # Re-check primary at proposal time — view may have changed since
        # _on_evidence scheduled this task.
        if not self.pbft.is_primary:
            log.debug("[%s] no longer primary at propose time (view=%d, primary=%s); "
                      "skipping", self.agent_id, self.pbft.view, self.pbft.primary)
            return

        log.info("[%s] proposing for case=%s with %d verdicts (winner=%s)",
                 self.agent_id, case_id, len(verdicts),
                 proposal.get("consensus_label"))

        if self.byzantine == ByzantineMode.EQUIVOCATOR:
            await self._equivocate_proposal(evidence, verdicts, proposal)
            return

        try:
            await self.pbft.propose(evidence.model_dump(), proposal["verdicts"])
        except RuntimeError as e:
            log.debug("[%s] propose race lost: %s", self.agent_id, e)

    async def _equivocate_proposal(self, evidence, verdicts, base_proposal) -> None:
        """Send two contradictory PrePrepares back-to-back on the same seq.

        Honest agents accept whichever they see first and reject the other
        as equivocation (PBFTNode._on_pre_prepare already implements this
        check). The dashboard surfaces the second as a flagged equivocation,
        which is exactly what we want to demo.
        """
        from ..consensus.messages import canonical_digest

        # Proposal A: the truth (or close to it)
        pa = {"case_id": evidence.case_id,
              "verdicts": [v.model_dump() for v in verdicts]}
        # Proposal B: a corrupted contradiction
        flipped = [corrupt_verdict(v, ByzantineMode.LIAR) for v in verdicts]
        pb = {"case_id": evidence.case_id,
              "verdicts": [v.model_dump() for v in flipped if v is not None]}

        async with self.pbft._lock:
            self.pbft.seq += 1
            seq = self.pbft.seq

        for proposal in (pa, pb):
            digest = canonical_digest(proposal)
            self.pbft._proposal_cache[digest] = proposal
            self.pbft._evidence_cache[seq] = evidence.model_dump()
            msg = PrePrepare(
                sender=self.agent_id, view=self.pbft.view,
                seq=seq, digest=digest, proposal=proposal,
            ).signed()
            await self.bus.publish(CHANNELS.consensus, msg)
            await asyncio.sleep(0.01)
        log.warning("[%s] EQUIVOCATED at seq=%d (two contradictory PrePrepares)",
                    self.agent_id, seq)

    # --------------------------------------------------------------------- #
    # Election callback
    # --------------------------------------------------------------------- #
    async def _on_new_view(self, view: int) -> None:
        # The actual leader is whoever Raft elected — read from election state.
        new_primary = self.election.leader
        log.info("[%s] new view %d, primary=%s",
                 self.agent_id, view, new_primary)
        self.pbft.view_change_to(view, new_primary=new_primary)
        # If we're the new primary and there's pending evidence not yet
        # committed, take ownership and propose.
        if self.pbft.is_primary:
            for case_id, msg in list(self._pending_evidence.items()):
                if not self._already_committed(case_id):
                    asyncio.create_task(self._propose_when_ready(msg.evidence))

    def _already_committed(self, case_id: str) -> bool:
        # Cheap: did any of our committed log entries reference this case?
        for entry in self.case_log.replay():
            if entry.evidence.get("case_id") == case_id:
                return True
        return False


# --------------------------------------------------------------------------- #
# Convenience builder
# --------------------------------------------------------------------------- #
def build_runner_for(agent_id: str, *, bus_kind: str = "redis",
                     byzantine: Optional[str] = None,
                     mock_llm: bool = False) -> AgentRunner:
    if bus_kind == "memory":
        bus: MessageBus = InMemoryBus.shared()
    else:
        bus = RedisBus()
    if byzantine:
        bm = ByzantineMode(byzantine.lower())
    else:
        bm = byz_from_env()
    return AgentRunner(agent_id=agent_id, bus=bus, byzantine=bm, mock_llm=mock_llm)


# --------------------------------------------------------------------------- #
# CLI entry point
# --------------------------------------------------------------------------- #
def _setup_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s :: %(message)s",
        datefmt="%H:%M:%S",
    )


@app.command()
def main(
    agent: str = typer.Option(..., help="Agent id (A0..A4)"),
    byzantine: Optional[str] = typer.Option(None, help="none|silent|liar|equivocator"),
    bus: str = typer.Option("redis", help="redis|memory"),
    mock_llm: bool = typer.Option(False, "--mock-llm", help="use MockLLMClient (offline)"),
):
    """Boot a single BMAFS agent process."""
    _setup_logging()
    runner = build_runner_for(agent, bus_kind=bus, byzantine=byzantine, mock_llm=mock_llm)

    async def _run():
        try:
            await runner.run_forever()
        except KeyboardInterrupt:
            pass

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    app()
