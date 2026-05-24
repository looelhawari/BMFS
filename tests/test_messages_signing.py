"""HMAC signing/verification for envelopes."""
from bmafs.consensus.messages import (
    Heartbeat, PrePrepare, canonical_digest, sign, verify,
)


def test_canonical_digest_is_stable_under_key_reorder():
    a = {"b": 2, "a": 1, "c": [3, 1, 2]}
    b = {"a": 1, "c": [3, 1, 2], "b": 2}
    assert canonical_digest(a) == canonical_digest(b)


def test_sign_verify_roundtrip():
    payload = b"hello world"
    sig = sign(payload, key=b"secret")
    assert verify(payload, sig, key=b"secret")
    assert not verify(payload, sig, key=b"wrong")
    assert not verify(b"tampered", sig, key=b"secret")


def test_envelope_sign_and_verify():
    msg = Heartbeat(sender="A0", view=3, is_primary=False).signed()
    assert msg.verify()


def test_envelope_signature_detects_tampering():
    msg = Heartbeat(sender="A0", view=3, is_primary=False).signed()
    msg.sender = "A4"  # tamper after signing
    assert not msg.verify()


def test_pre_prepare_digest_matches_proposal():
    proposal = {"case_id": "x", "verdicts": [{"a": 1}]}
    digest = canonical_digest(proposal)
    msg = PrePrepare(
        sender="A0", view=0, seq=1, digest=digest, proposal=proposal,
    ).signed()
    # recomputing should match
    assert canonical_digest(msg.proposal) == msg.digest
    assert msg.verify()
