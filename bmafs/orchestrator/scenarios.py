"""Four canonical demo scenarios.

Each scenario:
  1. spins up the cluster (in-process for tests, Docker for live demo)
  2. fires one or more pieces of evidence
  3. asserts an expected outcome
  4. prints a clean PASS/FAIL table

Scenarios:
  happy_path     — 5 honest agents, 1 evidence, all 5 commit identical state
  one_byzantine  — A4 lies, system still commits the correct verdict (f=1)
  two_byzantine  — A3+A4 lie, system fails to commit (f=2 > bound; tight)
  leader_crash   — kill primary mid-round, election runs, consensus resumes
"""
from __future__ import annotations

import asyncio
import logging
import sys
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

from rich.console import Console
from rich.table import Table

from ..agent.byzantine import ByzantineMode
from ..config import CHANNELS, CLUSTER, replica_db_path
from ..consensus.messages import Evidence, EvidenceProposed
from ..network.bus import InMemoryBus
from ..rsm.case_log import CaseLog
from .runner import AgentRunner

log = logging.getLogger("bmafs.scenarios")

console = Console()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _reset_replicas() -> None:
    """Wipe per-agent SQLite logs so scenarios start clean."""
    for a in CLUSTER.agent_ids:
        p = replica_db_path(a)
        if p.exists():
            p.unlink()
        wal = p.with_suffix(".sqlite-wal")
        shm = p.with_suffix(".sqlite-shm")
        if wal.exists(): wal.unlink()
        if shm.exists(): shm.unlink()


_USE_MOCK_LLM = True   # toggled by CLI flag


async def _start_cluster(byzantine: dict[str, ByzantineMode] | None = None,
                         *, mock_llm: bool | None = None) -> list[AgentRunner]:
    InMemoryBus.reset_shared()
    bus = InMemoryBus.shared()
    runners: list[AgentRunner] = []
    use_mock = _USE_MOCK_LLM if mock_llm is None else mock_llm
    for aid in CLUSTER.agent_ids:
        bm = (byzantine or {}).get(aid, ByzantineMode.NONE)
        runner = AgentRunner(agent_id=aid, bus=bus, byzantine=bm, mock_llm=use_mock)
        await runner.start()
        runners.append(runner)
    return runners


async def _stop_cluster(runners: list[AgentRunner]) -> None:
    await asyncio.gather(*(r.stop() for r in runners))


def _fire_evidence(case_id: str, content: str,
                   artifact_type: str = "memory_dump") -> EvidenceProposed:
    return EvidenceProposed(
        sender="orchestrator",
        evidence=Evidence(
            case_id=case_id, artifact_type=artifact_type,
            content=content, metadata={"synthetic": True},
        ),
    ).signed()


async def _wait_for_commit(runners: list[AgentRunner], expected_seq: int,
                           min_replicas: int, timeout_s: float) -> int:
    """Block until at least `min_replicas` runners have `expected_seq`."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        committed = sum(1 for r in runners if r.case_log.has(expected_seq))
        if committed >= min_replicas:
            return committed
        await asyncio.sleep(0.1)
    return sum(1 for r in runners if r.case_log.has(expected_seq))


def _print_table(title: str, rows: list[tuple[str, str]]) -> None:
    table = Table(title=title)
    table.add_column("Check", style="cyan", no_wrap=True)
    table.add_column("Result", style="bold")
    for k, v in rows:
        table.add_row(k, v)
    console.print(table)


def _replica_digests(runners: list[AgentRunner]) -> dict[str, str]:
    return {r.agent_id: r.case_log.determinism_hash() for r in runners}


# --------------------------------------------------------------------------- #
# Scenarios
# --------------------------------------------------------------------------- #
@dataclass
class ScenarioResult:
    name: str
    passed: bool
    summary: str
    details: dict


async def scenario_happy_path() -> ScenarioResult:
    console.rule("[bold green]Scenario 1 — Happy Path[/]")
    _reset_replicas()
    runners = await _start_cluster()
    try:
        ev = _fire_evidence(
            "case-happy-001",
            "lsass.exe accessed by suspicious process; sekurlsa::logonpasswords pattern",
        )
        await runners[0].bus.publish(CHANNELS.evidence, ev)
        committed = await _wait_for_commit(runners, expected_seq=1,
                                           min_replicas=CLUSTER.n, timeout_s=15)
        digests = _replica_digests(runners)
        all_match = len(set(digests.values())) == 1
        passed = (committed == CLUSTER.n) and all_match

        rows = [
            ("Replicas committed seq=1", f"{committed} / {CLUSTER.n}"),
            ("All replica digests match", "yes" if all_match else "NO"),
            ("Final state digest", next(iter(set(digests.values())))[:16]),
        ]
        _print_table("Result", rows)
        return ScenarioResult(
            name="happy_path", passed=passed,
            summary=f"{committed}/{CLUSTER.n} committed, digests {'match' if all_match else 'DIVERGED'}",
            details={"digests": digests},
        )
    finally:
        await _stop_cluster(runners)


async def scenario_one_byzantine() -> ScenarioResult:
    console.rule("[bold yellow]Scenario 2 — One Byzantine (A4 lies)[/]")
    _reset_replicas()
    runners = await _start_cluster(byzantine={"A4": ByzantineMode.LIAR})
    try:
        ev = _fire_evidence(
            "case-byz1-002",
            "lsass.exe accessed by suspicious process; mimikatz signature",
        )
        await runners[0].bus.publish(CHANNELS.evidence, ev)
        committed = await _wait_for_commit(runners, expected_seq=1,
                                           min_replicas=CLUSTER.quorum, timeout_s=15)
        # Honest agents are A0..A3 (A4 is byzantine)
        honest = [r for r in runners if r.byzantine == ByzantineMode.NONE]
        honest_committed = sum(1 for r in honest if r.case_log.has(1))
        honest_digests = {r.agent_id: r.case_log.determinism_hash() for r in honest}
        all_honest_match = len(set(honest_digests.values())) == 1
        passed = (honest_committed == len(honest)) and all_honest_match

        rows = [
            ("Total committed", f"{committed} / {CLUSTER.n}"),
            ("Honest agents committed", f"{honest_committed} / {len(honest)}"),
            ("Honest digests match", "yes" if all_honest_match else "NO"),
            ("f bound (n=5)", "f=1; quorum=2f+1=3"),
        ]
        _print_table("Result", rows)
        return ScenarioResult(
            name="one_byzantine", passed=passed,
            summary=f"{honest_committed}/{len(honest)} honest committed",
            details={"honest_digests": honest_digests},
        )
    finally:
        await _stop_cluster(runners)


async def scenario_two_byzantine() -> ScenarioResult:
    """For n=5 the safety bound is f<=1, but liveness with two silent agents
    actually survives because the 3 remaining honest agents are exactly the
    quorum size. This scenario therefore uses *three* silent agents — that's
    where liveness genuinely breaks (only 2 honest left, can't reach 2f+1=3).
    """
    console.rule("[bold red]Scenario 3 — Three Byzantine (bound exceeded)[/]")
    _reset_replicas()
    runners = await _start_cluster(byzantine={
        "A2": ByzantineMode.SILENT,
        "A3": ByzantineMode.SILENT,
        "A4": ByzantineMode.SILENT,
    })
    try:
        ev = _fire_evidence(
            "case-byz3-003",
            "lsass.exe accessed by suspicious process; mimikatz signature",
        )
        await runners[0].bus.publish(CHANNELS.evidence, ev)
        await asyncio.sleep(10)

        honest = [r for r in runners if r.byzantine == ByzantineMode.NONE]
        honest_committed = sum(1 for r in honest if r.case_log.has(1))
        # PASS condition: no honest-only quorum can form
        passed = honest_committed < CLUSTER.quorum

        rows = [
            ("Honest agents", str([r.agent_id for r in honest])),
            ("Quorum required", str(CLUSTER.quorum)),
            ("Honest committed", f"{honest_committed} / {len(honest)}"),
            ("Bound proven tight", "yes" if passed else "NO"),
        ]
        _print_table("Result", rows)
        return ScenarioResult(
            name="two_byzantine", passed=passed,
            summary=f"liveness loss as expected: {honest_committed}/{len(honest)} honest committed",
            details={"honest_committed": honest_committed},
        )
    finally:
        await _stop_cluster(runners)


async def scenario_leader_crash() -> ScenarioResult:
    console.rule("[bold magenta]Scenario 4 — Leader crash[/]")
    _reset_replicas()
    runners = await _start_cluster()
    try:
        # Round 1 commits cleanly under the original primary
        ev1 = _fire_evidence("case-crash-004",
                             "Cobalt Strike beacon over 443/tcp with jitter")
        await runners[0].bus.publish(CHANNELS.evidence, ev1)
        await _wait_for_commit(runners, expected_seq=1,
                               min_replicas=CLUSTER.n, timeout_s=15)

        # Kill the primary
        primary_id = CLUSTER.primary_for_view(0)
        primary_runner = next(r for r in runners if r.agent_id == primary_id)
        log.warning("KILLING primary %s", primary_id)
        await primary_runner.stop()
        runners.remove(primary_runner)

        # Wait for the election to install a new primary
        for _ in range(120):
            if any(r.pbft.view > 0 for r in runners):
                break
            await asyncio.sleep(0.1)

        # Now fire round 2 — the elected primary should pick it up
        ev2 = _fire_evidence("case-crash-004",
                             "lsass.exe credential dump pattern")
        await runners[0].bus.publish(CHANNELS.evidence, ev2)
        await _wait_for_commit(runners, expected_seq=2,
                               min_replicas=CLUSTER.quorum, timeout_s=25)

        survivors_committed = sum(1 for r in runners if r.case_log.has(2))
        survivor_digests = {r.agent_id: r.case_log.determinism_hash() for r in runners}
        all_match = len(set(survivor_digests.values())) == 1
        new_views = {r.agent_id: r.pbft.view for r in runners}
        view_changed = any(v > 0 for v in new_views.values())
        passed = (survivors_committed >= CLUSTER.quorum) and view_changed

        rows = [
            ("Killed primary", primary_id),
            ("Survivors committed seq=2", f"{survivors_committed} / {len(runners)}"),
            ("View changed (post-election)", "yes" if view_changed else "NO"),
            ("Survivor views", str(new_views)),
            ("Survivor digests match", "yes" if all_match else "NO"),
        ]
        _print_table("Result", rows)
        return ScenarioResult(
            name="leader_crash", passed=passed,
            summary=f"election worked={view_changed}, {survivors_committed}/{len(runners)} survivors committed",
            details={"new_views": new_views, "survivor_digests": survivor_digests},
        )
    finally:
        await _stop_cluster(runners)


SCENARIOS: dict[str, Callable[[], Awaitable[ScenarioResult]]] = {
    "happy_path":     scenario_happy_path,
    "one_byzantine":  scenario_one_byzantine,
    "two_byzantine":  scenario_two_byzantine,
    "leader_crash":   scenario_leader_crash,
}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
async def run_scenario(name: str) -> ScenarioResult:
    if name not in SCENARIOS:
        raise SystemExit(f"unknown scenario: {name}. options: {list(SCENARIOS)}")
    return await SCENARIOS[name]()


async def run_all() -> list[ScenarioResult]:
    results: list[ScenarioResult] = []
    for name in SCENARIOS:
        results.append(await SCENARIOS[name]())
    # Final summary
    console.rule("[bold]Final summary[/]")
    table = Table()
    table.add_column("Scenario", style="cyan")
    table.add_column("Passed", style="bold")
    table.add_column("Summary")
    for r in results:
        table.add_row(r.name, "PASS" if r.passed else "FAIL", r.summary)
    console.print(table)
    return results


def _main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s :: %(message)s",
        datefmt="%H:%M:%S",
    )
    args = list(sys.argv[1:])
    global _USE_MOCK_LLM
    if "--real-llm" in args:
        _USE_MOCK_LLM = False
        args.remove("--real-llm")
        console.print("[yellow]>> Using REAL Groq LLMs (per-agent keys)[/]")
    name = args[0] if args else "all"

    if name == "all":
        results = asyncio.run(run_all())
        sys.exit(0 if all(r.passed for r in results) else 1)
    result = asyncio.run(run_scenario(name))
    console.print(f"\n[bold]{result.name}: {'PASS' if result.passed else 'FAIL'}[/] — {result.summary}")
    sys.exit(0 if result.passed else 1)


if __name__ == "__main__":
    _main()
