"""Byzantine corruption: how a misbehaving agent's output is mutated.

We expose three modes that map to standard fault taxonomies:

  silent      — drop all outputs (omission failure; weakest Byzantine case)
  liar        — invert verdicts (mutation failure)
  equivocator — emit *different* verdicts to different peers (the classic
                Byzantine adversary; only achievable at the consensus layer
                because the analyze() output is a single artifact). The
                runner consumes this hint and equivocates at PrePrepare/
                Prepare time.

Usage:
  - Set env BMAFS_BYZANTINE_MODE=silent|liar|equivocator before launching
    an agent process to make that agent Byzantine.
  - Tests construct corrupted verdicts directly via `corrupt_verdict()`.
"""
from __future__ import annotations

import os
from enum import Enum

from ..consensus.messages import Verdict


class ByzantineMode(str, Enum):
    NONE        = "none"
    SILENT      = "silent"
    LIAR        = "liar"
    EQUIVOCATOR = "equivocator"


def from_env() -> ByzantineMode:
    raw = (os.getenv("BMAFS_BYZANTINE_MODE") or "none").lower()
    try:
        return ByzantineMode(raw)
    except ValueError:
        return ByzantineMode.NONE


def corrupt_verdict(verdict: Verdict, mode: ByzantineMode) -> Verdict | None:
    """Return the corrupted version of a verdict.

    `None` means "drop entirely" (silent mode at the analysis layer).
    """
    if mode == ByzantineMode.NONE:
        return verdict
    if mode == ByzantineMode.SILENT:
        return None
    if mode == ByzantineMode.LIAR:
        return _flip(verdict)
    if mode == ByzantineMode.EQUIVOCATOR:
        # At the analysis layer the equivocator behaves like a liar; the
        # actual equivocation (sending different messages to different
        # peers) happens at the consensus layer.
        return _flip(verdict)
    return verdict


def _flip(v: Verdict) -> Verdict:
    """Invert the verdict: turn a real threat into 'Benign' and vice-versa."""
    is_threatening = v.threat_label.lower() not in {"benign", "inconclusive", ""}
    new_label = "Benign" if is_threatening else "Cobalt Strike Beacon"
    return Verdict(
        case_id=v.case_id,
        agent_id=v.agent_id,
        threat_label=new_label,
        confidence=max(0.6, v.confidence),
        iocs=[],
        mitre_techniques=[],
        reasoning="(byzantine-corrupted)",
    )


def equivocate(verdict: Verdict, peer_ids: list[str]) -> dict[str, Verdict]:
    """Produce a per-peer dict of mutually inconsistent verdicts.

    Used by the consensus layer when an equivocator is the primary —
    half the peers see one digest, the other half see another. PBFT's
    safety property ensures this can't break agreement provided f < n/3.
    """
    if not peer_ids:
        return {}
    sorted_peers = sorted(peer_ids)
    half = len(sorted_peers) // 2
    a = _flip(verdict)
    b = Verdict(**{**a.model_dump(), "threat_label": "Generic Trojan"})
    out: dict[str, Verdict] = {}
    for i, pid in enumerate(sorted_peers):
        out[pid] = a if i < half else b
    return out
