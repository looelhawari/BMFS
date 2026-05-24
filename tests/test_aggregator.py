from bmafs.consensus.aggregator import aggregate
from bmafs.consensus.messages import Verdict


def _v(agent: str, label: str, conf: float = 0.8) -> Verdict:
    return Verdict(case_id="c1", agent_id=agent, threat_label=label,
                   confidence=conf)


def test_aggregate_majority_wins():
    p = aggregate([
        _v("A0", "Mimikatz"), _v("A1", "Mimikatz"),
        _v("A2", "Mimikatz"), _v("A3", "Cobalt Strike"),
        _v("A4", "Benign"),
    ])
    assert p["consensus_label"] == "Mimikatz"
    assert p["support"]["Mimikatz"] == 3


def test_aggregate_tiebreak_by_confidence():
    p = aggregate([
        _v("A0", "X", 0.5), _v("A1", "X", 0.5),
        _v("A2", "Y", 0.95), _v("A3", "Y", 0.99),
    ])
    # tied counts (2 vs 2); higher confidence sum wins
    assert p["consensus_label"] == "Y"


def test_aggregate_empty():
    p = aggregate([])
    assert p["consensus_label"] == "Empty"
