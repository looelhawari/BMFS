"""Wire format for every message that crosses the bus.

Design notes:
- All envelopes carry a `signature` (HMAC-SHA256). Real PBFT uses asymmetric
  digital signatures so a forged equivocation is non-repudiable; HMAC with a
  shared key only authenticates "from someone in the cluster" — sufficient
  for a teaching prototype, called out in DECISIONS.md / design doc §10.
- `canonical_digest` is the *only* function that should be used to compute
  digests for proposals. JSON ordering matters because the digest is what
  agents vote on.
- We use a tagged-union dispatch (`type` field) instead of pickle so
  messages remain language-agnostic and inspectable in Redis Streams.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Literal, Union

from pydantic import BaseModel, Field

from ..config import HMAC_SECRET


# --------------------------------------------------------------------------- #
# Domain payloads
# --------------------------------------------------------------------------- #
class Evidence(BaseModel):
    case_id: str
    artifact_type: Literal["memory_dump", "pcap", "file_sample", "log_snippet"]
    content: str
    metadata: dict = Field(default_factory=dict)


class Verdict(BaseModel):
    """A single agent's analysis output for one piece of evidence."""
    case_id: str
    agent_id: str
    threat_label: str
    confidence: float = Field(ge=0.0, le=1.0)
    iocs: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    reasoning: str = ""

    def similarity(self, other: "Verdict") -> float:
        """Lightweight similarity in [0, 1] used by followers to vote.

        Components (equally weighted):
          - same threat_label (lowercased): 0 or 1
          - IOC Jaccard
          - MITRE technique Jaccard
        """
        same_label = float(self.threat_label.lower().strip()
                           == other.threat_label.lower().strip())
        ioc_j = _jaccard(set(self.iocs), set(other.iocs))
        mt_j = _jaccard(set(self.mitre_techniques), set(other.mitre_techniques))
        return round((same_label + ioc_j + mt_j) / 3.0, 3)


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


# --------------------------------------------------------------------------- #
# Envelope base
# --------------------------------------------------------------------------- #
class Message(BaseModel):
    """Common envelope. Subclasses set `type` as a Literal."""
    type: str
    sender: str
    timestamp: float = Field(default_factory=time.time)
    signature: str | None = None

    def signing_payload(self) -> bytes:
        """Bytes used as input to the HMAC. Excludes the signature itself."""
        d = self.model_dump(exclude={"signature"})
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def signed(self, key: bytes = HMAC_SECRET) -> "Message":
        self.signature = sign(self.signing_payload(), key)
        return self

    def verify(self, key: bytes = HMAC_SECRET) -> bool:
        if not self.signature:
            return False
        return verify(self.signing_payload(), self.signature, key)


# --------------------------------------------------------------------------- #
# Concrete message types
# --------------------------------------------------------------------------- #
class Heartbeat(Message):
    type: Literal["heartbeat"] = "heartbeat"
    view: int = 0
    is_primary: bool = False


class EvidenceProposed(Message):
    """Orchestrator → cluster: 'analyze this artifact'."""
    type: Literal["evidence_proposed"] = "evidence_proposed"
    evidence: Evidence


class PrePrepare(Message):
    type: Literal["pre_prepare"] = "pre_prepare"
    view: int
    seq: int
    digest: str
    proposal: dict        # the verdict batch the primary is asking the group to ratify


class Prepare(Message):
    type: Literal["prepare"] = "prepare"
    view: int
    seq: int
    digest: str


class Commit(Message):
    type: Literal["commit"] = "commit"
    view: int
    seq: int
    digest: str


class Reply(Message):
    type: Literal["reply"] = "reply"
    seq: int
    result: dict


class RequestVote(Message):
    type: Literal["request_vote"] = "request_vote"
    term: int
    last_log_seq: int


class VoteGranted(Message):
    type: Literal["vote_granted"] = "vote_granted"
    term: int
    granted: bool
    voter: str
    candidate: str        # which candidate this vote is for


class NewView(Message):
    """Broadcast by a winning candidate to install itself as the primary."""
    type: Literal["new_view"] = "new_view"
    term: int            # Raft term
    view: int            # PBFT view (== term in our simplified mapping)
    leader: str


# --------------------------------------------------------------------------- #
# Control channel — used by the dashboard to remotely manipulate agents
# (inject Byzantine behavior, force a crash, force an election).
# --------------------------------------------------------------------------- #
class ControlMessage(Message):
    type: Literal["control"] = "control"
    target: str                       # agent_id, or "*" for all
    action: Literal["shutdown", "set_byzantine", "force_election", "ping"]
    args: dict = Field(default_factory=dict)


AnyMessage = Union[
    Heartbeat, EvidenceProposed,
    PrePrepare, Prepare, Commit, Reply,
    RequestVote, VoteGranted, NewView,
    ControlMessage,
]


# --------------------------------------------------------------------------- #
# Crypto + serialization
# --------------------------------------------------------------------------- #
def canonical_digest(payload: dict | list | str) -> str:
    """Stable SHA-256 over a JSON-serializable payload.

    Keys are sorted; whitespace is removed. THIS IS WHAT AGENTS VOTE ON —
    if two agents canonicalize the same proposal differently they'll never
    agree. Do not change this function without a migration story.
    """
    if isinstance(payload, (dict, list)):
        s = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False)
    else:
        s = str(payload)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def sign(payload: bytes, key: bytes = HMAC_SECRET) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify(payload: bytes, signature: str, key: bytes = HMAC_SECRET) -> bool:
    expected = sign(payload, key)
    return hmac.compare_digest(expected, signature)


_MESSAGE_TYPES: dict[str, type[Message]] = {
    "heartbeat":          Heartbeat,
    "evidence_proposed":  EvidenceProposed,
    "pre_prepare":        PrePrepare,
    "prepare":            Prepare,
    "commit":             Commit,
    "reply":              Reply,
    "request_vote":       RequestVote,
    "vote_granted":       VoteGranted,
    "new_view":           NewView,
    "control":            ControlMessage,
}


def parse_envelope(raw: str | bytes) -> Message:
    """Decode a JSON envelope into the right concrete subclass.

    Raises ValueError on unknown or malformed messages.
    """
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    obj = json.loads(raw)
    t = obj.get("type")
    cls = _MESSAGE_TYPES.get(t)
    if cls is None:
        raise ValueError(f"unknown message type: {t!r}")
    return cls.model_validate(obj)
