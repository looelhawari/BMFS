"""Deterministic state machine over the case log.

`apply(entry, state) -> state'` MUST be:
  - pure (no I/O, no clocks, no randomness)
  - total (no exceptions for any well-formed entry)
  - order-stable (any iteration over collections is sorted)

Two honest replicas that replay the same sequence of `LogEntry`s end with
state objects whose `digest()` is identical. This is the core RSM property.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..consensus.messages import canonical_digest
from .case_log import LogEntry


@dataclass
class CaseFinding:
    threat_label: str
    confidence: float
    iocs: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    contributing_agents: list[str] = field(default_factory=list)
    evidence_seqs: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "threat_label": self.threat_label,
            "confidence": round(self.confidence, 4),
            "iocs": sorted(set(self.iocs)),
            "mitre_techniques": sorted(set(self.mitre_techniques)),
            "contributing_agents": sorted(set(self.contributing_agents)),
            "evidence_seqs": sorted(set(self.evidence_seqs)),
        }


@dataclass
class CaseState:
    """State per case_id. Replicated across all 5 agents post-consensus."""
    case_id: str
    findings: dict[str, CaseFinding] = field(default_factory=dict)  # threat_label -> finding
    last_seq: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "last_seq": self.last_seq,
            "findings": {k: v.to_dict() for k, v in sorted(self.findings.items())},
        }

    def digest(self) -> str:
        return canonical_digest(self.to_dict())


class StateMachine:
    """One state machine per *replica* — holds state for all cases the
    replica has ever participated in. Cases are keyed by `case_id`."""

    def __init__(self) -> None:
        self.cases: dict[str, CaseState] = {}

    # --------------------------------------------------------------------- #
    # The reducer. PURE. No I/O.
    # --------------------------------------------------------------------- #
    def apply(self, entry: LogEntry) -> CaseState:
        proposal = entry.proposal
        case_id = proposal.get("case_id") or entry.evidence.get("case_id", "unknown")
        state = self.cases.setdefault(case_id, CaseState(case_id=case_id))

        # Two proposal shapes are supported:
        #   1. {"verdict": {<verdict-fields>}, "agents": [..]} — single agreed verdict
        #   2. {"verdicts": [<verdict>, ...]} — primary's aggregation of all peers
        verdicts: list[dict[str, Any]] = []
        if "verdict" in proposal:
            verdicts.append(proposal["verdict"])
        if "verdicts" in proposal:
            verdicts.extend(proposal["verdicts"])

        for v in verdicts:
            label = v.get("threat_label", "Unknown").strip()
            finding = state.findings.get(label)
            if finding is None:
                finding = CaseFinding(
                    threat_label=label,
                    confidence=float(v.get("confidence", 0.0)),
                )
                state.findings[label] = finding
            else:
                # confidence: max-merge. Conservative but deterministic.
                finding.confidence = max(finding.confidence,
                                         float(v.get("confidence", 0.0)))
            finding.iocs.extend(v.get("iocs", []) or [])
            finding.mitre_techniques.extend(v.get("mitre_techniques", []) or [])
            agent = v.get("agent_id") or v.get("sender")
            if agent:
                finding.contributing_agents.append(agent)
            finding.evidence_seqs.append(entry.seq)

        state.last_seq = max(state.last_seq, entry.seq)
        return state

    def replay(self, entries: list[LogEntry]) -> None:
        # Deterministic order: by seq ascending
        for entry in sorted(entries, key=lambda e: e.seq):
            self.apply(entry)

    def digest(self) -> str:
        """Hash of the *entire* state across all cases. Two replicas with the
        same committed log entries produce the same digest."""
        snapshot = {cid: cs.to_dict() for cid, cs in sorted(self.cases.items())}
        return canonical_digest(snapshot)
