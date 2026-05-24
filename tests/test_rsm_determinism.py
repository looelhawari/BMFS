"""RSM determinism: replaying the same log on five fresh state machines
yields identical state hashes."""
import json

from bmafs.rsm.case_log import LogEntry
from bmafs.rsm.state_machine import StateMachine


def _entry(seq: int, label: str, agent: str, iocs=None, mt=None, conf=0.7) -> LogEntry:
    proposal = {
        "case_id": "case-det",
        "verdicts": [{
            "case_id": "case-det",
            "agent_id": agent,
            "threat_label": label,
            "confidence": conf,
            "iocs": iocs or [],
            "mitre_techniques": mt or [],
        }],
    }
    digest = json.dumps(proposal, sort_keys=True)  # not the real digest, doesn't matter here
    return LogEntry(seq=seq, view=0, digest=digest,
                    evidence={"case_id": "case-det"},
                    proposal=proposal,
                    committed_at=1234.5)


def test_apply_is_deterministic_across_replicas():
    entries = [
        _entry(1, "Mimikatz", "A0", iocs=["lsass"], mt=["T1003.001"], conf=0.9),
        _entry(2, "Mimikatz", "A1", iocs=["sekurlsa"], mt=["T1003.001"], conf=0.85),
        _entry(3, "Cobalt Strike", "A2", iocs=["beacon"], mt=["T1071.001"], conf=0.8),
    ]
    machines = [StateMachine() for _ in range(5)]
    for m in machines:
        m.replay(entries)
    digests = {m.digest() for m in machines}
    assert len(digests) == 1, f"divergent state digests: {digests}"


def test_apply_order_independence_with_sort():
    """We replay in shuffled order and verify the final digest is still
    identical (StateMachine.replay sorts by seq)."""
    entries = [
        _entry(2, "X", "A1", iocs=["b"], mt=["T2"]),
        _entry(1, "X", "A0", iocs=["a"], mt=["T1"]),
        _entry(3, "Y", "A2", iocs=["c"], mt=["T3"]),
    ]
    a, b = StateMachine(), StateMachine()
    a.replay(entries)
    b.replay(list(reversed(entries)))
    assert a.digest() == b.digest()


def test_max_merge_confidence_is_stable():
    """Two entries for the same threat label: confidence should be max-merged
    deterministically regardless of arrival order."""
    e1 = _entry(1, "Mimikatz", "A0", conf=0.7)
    e2 = _entry(2, "Mimikatz", "A1", conf=0.9)
    a, b = StateMachine(), StateMachine()
    a.replay([e1, e2])
    b.replay([e2, e1])  # both should sort by seq
    assert a.digest() == b.digest()
    assert a.cases["case-det"].findings["Mimikatz"].confidence == 0.9
