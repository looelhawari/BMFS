"""Verdict aggregation — used by the primary to bundle peer verdicts into
a single proposal before PrePrepare.

We do a simple weighted majority by `threat_label`. Ties broken by total
confidence. The output is the *proposal* that goes through PBFT — once
committed, it's the case-log entry the RSM applies.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .messages import Verdict


def aggregate(verdicts: Iterable[Verdict]) -> dict:
    """Bundle verdicts into a single proposal payload.

    Output shape consumed by `StateMachine.apply`:
      {
        "case_id": "<id>",
        "verdicts": [<verdict-dict>, ...],
        "consensus_label": "<winning threat_label>",
        "consensus_confidence": <float>,
        "support": {<label>: <count>},
        "contributors": [<agent_id>, ...]
      }
    """
    verdicts = list(verdicts)
    if not verdicts:
        return {"case_id": None, "verdicts": [],
                "consensus_label": "Empty", "consensus_confidence": 0.0,
                "support": {}, "contributors": []}

    case_id = verdicts[0].case_id
    counts: dict[str, int] = defaultdict(int)
    conf_sums: dict[str, float] = defaultdict(float)
    contributors: list[str] = []

    for v in verdicts:
        label = v.threat_label.strip() or "Unknown"
        counts[label] += 1
        conf_sums[label] += float(v.confidence)
        contributors.append(v.agent_id)

    # winner: highest count, tiebreak by total confidence
    winner = max(counts, key=lambda k: (counts[k], conf_sums[k]))
    avg_conf = round(conf_sums[winner] / max(1, counts[winner]), 4)

    return {
        "case_id": case_id,
        "verdicts": [v.model_dump() for v in verdicts],
        "consensus_label": winner,
        "consensus_confidence": avg_conf,
        "support": dict(counts),
        "contributors": sorted(set(contributors)),
    }
