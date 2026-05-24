# BMAFS — Byzantine-Robust Multi-Agent LLM Forensic System

## Implementation Playbook (CCY3302 Distributed Systems Project)

> **Read this top-to-bottom before writing a single line of code.** This document is the source of truth. If you (future Claude or future Kareem) deviate from it, write down *why* in a `DECISIONS.md` so you don't lose the thread.

---

## 0. Context: What We're Building and Why

### 0.1 The pitch in one paragraph

A distributed system of **5 LLM-powered "forensic analyst" agents** that collaboratively investigate a security incident and produce a **court-admissible MITRE ATT&CK-mapped report**. The agents reach consensus via a simplified **PBFT-style protocol**, tolerate **f < n/3 Byzantine (hallucinating/poisoned) agents**, elect a **rotating coordinator via Raft-style election**, and maintain a **replicated append-only case log** — i.e., a Replicated State Machine.

This is a *prototype/simulation* designed to demonstrate every primitive from the CCY3302 syllabus, **not** a production system. The deliverable that gets graded is the design document + slides; the code is the *proof* the design works.

### 0.2 Why this maps perfectly to the six required DSS primitives

| Course primitive | How it shows up in BMAFS |
|---|---|
| **Infrastructure estimation** | 5 agent processes (could scale to dozens), 1 Redis bus, geographic dist. = N/A (single laptop, but argue cloud-deployed in design doc) |
| **Fault tolerance / failure model** | Byzantine (an agent hallucinates or is prompt-injected). Bound: f < n/3, so 5 agents tolerate 1 Byzantine |
| **Message ordering** | Total/atomic order on case-log commits (admissibility); causal order on agent debate messages; FIFO between any two agents |
| **Broadcasting** | Simplified PBFT 3-phase: pre-prepare → prepare → commit. Sync version uses bounded delay; async version uses timeouts + view changes |
| **Leader election** | Raft-style: timeout-triggered election, term numbers, majority votes, leader rotation on crash |
| **RSM** | Each agent replicates the deterministic case-log state machine: `apply(event) → state'` |

### 0.3 Who this document is for

A reader who has:
- Solid Python (asyncio, multiprocessing)
- Knows what an LLM API call looks like
- Has read about Raft and PBFT at a textbook level (CCY3302 lecture coverage is enough)
- Has Docker installed

If reader is a future Claude instance: read sections 0–3 fully, then jump to the day you need. Don't skip the **Pitfalls** sections.

---

## 1. System Architecture

### 1.1 Component diagram (textual)

```
┌─────────────────────────────────────────────────────────────────┐
│                        BMAFS Cluster                             │
│                                                                   │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌─────┐│
│  │ Agent A0 │  │ Agent A1 │  │ Agent A2 │  │ Agent A3 │  │ A4  ││
│  │ (Memory) │  │ (Network)│  │  (Files) │  │ (MITRE)  │  │(Aux)││
│  │ Claude   │  │ GPT-4o-m │  │  Gemini  │  │ Claude H │  │ ... ││
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘  └──┬──┘│
│       │             │             │             │            │   │
│       └─────────────┴─────────────┼─────────────┴────────────┘   │
│                                   │                               │
│                       ┌───────────▼────────────┐                  │
│                       │   Redis Message Bus     │                  │
│                       │  (pub/sub + streams)    │                  │
│                       └───────────┬────────────┘                  │
│                                   │                               │
│                       ┌───────────▼────────────┐                  │
│                       │   SQLite Replicated    │                  │
│                       │      Case Log         │                  │
│                       │   (one per agent)     │                  │
│                       └────────────────────────┘                  │
│                                                                   │
│  ┌─────────────────────────────────────────────────────────────┐│
│  │       Streamlit Observability Dashboard                      ││
│  │  · Live message flow  · Current leader  · Log state          ││
│  │  · Byzantine detection · Vote tallies  · Latency metrics     ││
│  └─────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────┘
```

### 1.2 Why each piece exists

- **5 agents, not 4**: PBFT needs n ≥ 3f+1 to tolerate f Byzantine. With f=1 we need n=4 minimum, but 5 gives us a comfortable margin and an odd number for tiebreaking in Raft elections. (Justify in design doc with the math.)
- **Different LLM providers per agent**: simulates *diversity* — a real-world defense against correlated failures (one LLM having a bad prompt-injection day shouldn't take down all 5). This is a defensible design choice.
- **Redis pub/sub + streams**: pub/sub gives FIFO between sender-receiver pairs naturally; streams give us a totally-ordered global event log we can use to *verify* total order claims.
- **SQLite per agent (not shared)**: each agent has its *own* replica of the case log. That's the whole point of an RSM — they should converge to the same state via consensus, not by sharing a database. **Do not be tempted to use a single shared DB; that defeats the project.**
- **Streamlit dashboard**: this is the *demo weapon*. When the prof watches a Byzantine agent get visibly outvoted in real time, you get full marks on the spot.

### 1.3 Data flow for one consensus round

1. **Trigger**: A new "evidence artifact" arrives (e.g., a fake memory dump string).
2. **Analysis phase**: Each agent independently calls its LLM with a role-specific prompt → produces a verdict (e.g., `{"threat": "Mimikatz", "confidence": 0.87, "iocs": [...]}`).
3. **Pre-prepare**: Leader broadcasts a *proposal*: "I propose we record this verdict batch as case-log entry #N."
4. **Prepare**: All agents validate the proposal against their *own* analysis. If consistent (or majority-aligned), they broadcast a `PREPARE(N)` message.
5. **Commit**: Once an agent sees 2f+1 prepares, it broadcasts `COMMIT(N)`.
6. **Apply**: Once an agent sees 2f+1 commits, it appends the entry to its local SQLite log → state updated.
7. **Reply**: Agents emit `REPLY(N)` to the orchestrator → dashboard shows ✅.

This is **not** real PBFT — it's a teaching simplification. Real PBFT has view changes, checkpoints, and a more nuanced primary-replica protocol. We mention this in the design doc with a "Limitations" section.

---

## 2. Tech Stack & Repo Layout

### 2.1 Stack (final, do not add to it)

| Component | Choice | Why |
|---|---|---|
| Language | Python 3.11+ | asyncio is mature, LLM SDKs all exist |
| Concurrency | `asyncio` + `multiprocessing` | One process per agent, asyncio inside |
| Message bus | Redis 7 (Docker) | pub/sub for messages, streams for total-order verification |
| Storage | SQLite (one file per agent) | Simple, file-based, no setup |
| LLM SDKs | `anthropic`, `openai`, `google-generativeai` | The three majors |
| Dashboard | Streamlit | Fastest path from data → visual |
| Container | Docker Compose | Easy spin-up, `docker compose up` and you're live |
| Testing | `pytest` + `pytest-asyncio` | Standard |
| Diagrams | `graphviz` + Excalidraw | For the Word doc and PPT |

### 2.2 Repo structure

```
bmafs/
├── README.md                    # 1-page overview + how to run
├── DECISIONS.md                 # log every design decision
├── docker-compose.yml           # Redis + 5 agents + dashboard
├── .env.example                 # API key templates
├── requirements.txt
│
├── bmafs/
│   ├── __init__.py
│   ├── config.py                # Roles, LLM providers, timeouts, bounds
│   │
│   ├── agent/
│   │   ├── __init__.py
│   │   ├── base.py              # Abstract Agent class
│   │   ├── memory_analyst.py    # Volatility-flavored prompts
│   │   ├── network_analyst.py   # PCAP-flavored prompts
│   │   ├── file_analyst.py      # Magic-numbers / hashes
│   │   ├── mitre_mapper.py      # ATT&CK technique mapping
│   │   └── byzantine.py         # Mixin: corrupts the agent's output
│   │
│   ├── llm/
│   │   ├── __init__.py
│   │   ├── client.py            # Unified interface
│   │   ├── anthropic_client.py
│   │   ├── openai_client.py
│   │   └── gemini_client.py
│   │
│   ├── consensus/
│   │   ├── __init__.py
│   │   ├── messages.py          # Message types, schemas
│   │   ├── pbft.py              # Simplified PBFT 3-phase
│   │   ├── raft_election.py     # Leader election
│   │   └── view_change.py       # On leader timeout
│   │
│   ├── rsm/
│   │   ├── __init__.py
│   │   ├── state_machine.py     # Deterministic apply()
│   │   ├── case_log.py          # SQLite append-only log
│   │   └── snapshots.py         # Periodic checkpointing
│   │
│   ├── network/
│   │   ├── __init__.py
│   │   ├── bus.py               # Redis pub/sub wrapper
│   │   ├── ordering.py          # FIFO/causal/total verifiers
│   │   └── faults.py            # Inject delays, drops, partitions
│   │
│   ├── orchestrator/
│   │   ├── __init__.py
│   │   ├── runner.py            # Spawns agents, fires evidence
│   │   └── scenarios.py         # Demo scenarios (honest, 1-byz, 2-byz, leader-crash)
│   │
│   └── dashboard/
│       ├── __init__.py
│       └── app.py               # Streamlit dashboard
│
├── data/
│   ├── evidence/                # Synthetic memory dumps, PCAPs (just .txt)
│   └── mitre_attack.json        # Cached ATT&CK technique data
│
├── tests/
│   ├── test_pbft_safety.py      # Safety: no two agents commit different values for same seq#
│   ├── test_pbft_liveness.py    # Liveness: progress with f Byzantine
│   ├── test_byzantine_bound.py  # Confirm system fails at f >= n/3
│   ├── test_leader_election.py
│   └── test_rsm_determinism.py
│
└── docs/
    ├── design_document.md       # The graded Word doc, in markdown first
    ├── slides_outline.md        # PPT outline
    └── diagrams/                # Architecture, message-flow, failure scenarios
```

### 2.3 Lines-of-code budget (rough)

- Agent base + 4 specialists: **~400 LOC**
- LLM client wrappers: **~250 LOC**
- PBFT consensus: **~500 LOC**
- Raft election: **~300 LOC**
- RSM + case log: **~200 LOC**
- Network/bus: **~200 LOC**
- Orchestrator + scenarios: **~200 LOC**
- Dashboard: **~250 LOC**
- Tests: **~400 LOC**

**Total: ~2700 LOC.** Tight but feasible for one focused week. If solo and time-boxed: drop dashboard (-250) and gemini client (-80), use mocked LLM responses for half the tests (-100). Lands around 2270 LOC.

---

## 3. Day-by-Day Plan

> **Rule:** end every day with a *runnable* state. Even a stub that prints "hello from agent A0" is better than half-finished plumbing.

### Day 1 — Foundation

**Goal:** One agent can call one LLM and return a structured verdict.

**Morning (3h):**
- [ ] `git init` the repo, copy structure from §2.2
- [ ] `requirements.txt` with `anthropic`, `openai`, `google-generativeai`, `redis`, `pydantic`, `streamlit`, `python-dotenv`
- [ ] `.env.example` with 3 API key slots
- [ ] `docker-compose.yml` skeleton — just Redis for now
- [ ] `config.py`: dataclasses for `AgentConfig`, `ClusterConfig`, with the 5 agent roles and their LLM provider mapping

**Afternoon (4h):**
- [ ] `bmafs/llm/client.py` — `LLMClient` ABC with `async def analyze(prompt: str) -> dict`
- [ ] Implement `anthropic_client.py` first (you have the API key habit). Use `claude-haiku-4-5-20251001` for cheap dev.
- [ ] `bmafs/agent/base.py`:
  ```python
  class Agent(ABC):
      def __init__(self, agent_id: str, role: str, llm: LLMClient):
          self.id = agent_id
          self.role = role
          self.llm = llm

      @abstractmethod
      def system_prompt(self) -> str: ...

      async def analyze(self, evidence: dict) -> Verdict:
          prompt = self._build_prompt(evidence)
          raw = await self.llm.analyze(prompt)
          return Verdict.parse(raw, agent_id=self.id)
  ```
- [ ] `bmafs/agent/memory_analyst.py` — concrete subclass with a Volatility-flavored system prompt
- [ ] Quick smoke test: `python -m bmafs.agent.memory_analyst` runs, hits the API, returns a Verdict

**End of day 1 checkpoint:** running `python scripts/smoke.py` analyzes one fake evidence string with one agent and prints a verdict JSON.

**Pitfalls Day 1:**
- Do **not** optimize prompts yet. You'll iterate later. Use a basic prompt that returns valid JSON.
- Do **not** add OpenAI/Gemini yet. Get one provider working end-to-end first.
- LLM JSON parsing is fragile. Use a `try/except` and force-retry on parse failure (max 2). Use response-format JSON mode where the SDK supports it.

### Day 2 — Multi-agent message bus (no consensus yet)

**Goal:** 5 agents run as separate processes, send/receive messages via Redis, and each can read its own and others' verdicts.

**Morning (3h):**
- [ ] Add Redis to `docker-compose.yml`, verify it runs (`docker compose up redis`)
- [ ] `bmafs/network/bus.py`:
  ```python
  class MessageBus:
      async def publish(self, channel: str, msg: Message) -> None: ...
      async def subscribe(self, channel: str) -> AsyncIterator[Message]: ...
      async def append_to_stream(self, stream: str, msg: Message) -> str: ...  # for total order
  ```
- [ ] `bmafs/consensus/messages.py` — Pydantic models for every message type:
  - `EvidenceProposed(seq, evidence, sender)`
  - `Verdict(seq, agent_id, threat, confidence, iocs, raw_text)`
  - `PrePrepare(view, seq, digest, sender)`
  - `Prepare(view, seq, digest, sender)`
  - `Commit(view, seq, digest, sender)`
  - `Reply(seq, result, sender)`
  - `RequestVote(term, candidate, last_log_idx)` (for Raft)
  - `VoteGranted(term, voter, granted)`

**Afternoon (4h):**
- [ ] Implement OpenAI + Gemini clients (parallel pattern from anthropic_client.py)
- [ ] `bmafs/orchestrator/runner.py` — spawns 5 agent processes via `multiprocessing.Process`, each with its own Redis connection
- [ ] Each agent on startup: subscribes to `cluster.broadcast` and `cluster.<agent_id>` channels
- [ ] Heartbeat loop: every 1s each agent publishes `{"type": "heartbeat", "id": self.id, "ts": now}` to `cluster.heartbeat`
- [ ] Smoke test: `docker compose up` brings up Redis + 5 agents, each prints heartbeats from the other 4

**End of day 2 checkpoint:** `docker compose up` runs. All 5 agents alive, exchanging heartbeats. Logs show all 5 see all 5.

**Pitfalls Day 2:**
- Redis Docker timing — agents need to wait for Redis. Add a retry loop with backoff in `bus.py`.
- Don't forget message *signing* — for the design doc you claim cryptographic auth. Implement HMAC with a shared key (toy crypto, fine for prototype). Real PBFT needs digital sigs but mention this as a known simplification.

### Day 3 — Simplified PBFT consensus

**Goal:** All 5 agents agree on a single value (a verdict) for a single sequence number. Inject one Byzantine agent and show the other 4 still commit the right value.

**Morning (4h):**
- [ ] `bmafs/consensus/pbft.py` — implement state machine:
  ```python
  class PBFTNode:
      def __init__(self, agent_id, peers, bus, log):
          self.id = agent_id
          self.peers = peers          # all agent ids
          self.f = (len(peers) - 1) // 3
          self.view = 0
          self.is_primary = lambda: self.peers[self.view % len(peers)] == self.id
          self.seq = 0
          self.prepare_votes = defaultdict(set)  # (view,seq,digest) -> {voter ids}
          self.commit_votes = defaultdict(set)
          self.committed = set()      # seq numbers we've committed locally

      async def on_evidence(self, evidence):
          if not self.is_primary(): return
          self.seq += 1
          digest = sha256(canonical(evidence))
          await self.broadcast(PrePrepare(self.view, self.seq, digest, self.id, evidence))

      async def on_pre_prepare(self, msg):
          # validate: from primary? digest matches?
          if msg.sender != self.peers[msg.view % len(self.peers)]: return
          # local analysis to ensure proposal looks right
          await self.broadcast(Prepare(msg.view, msg.seq, msg.digest, self.id))

      async def on_prepare(self, msg):
          self.prepare_votes[(msg.view, msg.seq, msg.digest)].add(msg.sender)
          if len(self.prepare_votes[(msg.view, msg.seq, msg.digest)]) >= 2*self.f + 1:
              await self.broadcast(Commit(msg.view, msg.seq, msg.digest, self.id))

      async def on_commit(self, msg):
          self.commit_votes[(msg.view, msg.seq, msg.digest)].add(msg.sender)
          if (len(self.commit_votes[(msg.view, msg.seq, msg.digest)]) >= 2*self.f + 1
              and msg.seq not in self.committed):
              self.committed.add(msg.seq)
              self.log.append(msg.seq, msg.digest, self.evidence_for[msg.seq])
  ```
- [ ] Wire `PBFTNode` into each agent's main loop

**Afternoon (3h):**
- [ ] `bmafs/agent/byzantine.py` — mixin that corrupts outputs:
  ```python
  class ByzantineMixin:
      def corrupt(self, verdict: Verdict) -> Verdict:
          # flip threat to "benign", swap IOCs, etc.
          ...
  ```
- [ ] Add `BYZANTINE=true` env var → if set, agent applies corruption before broadcasting
- [ ] Test scenario: spawn 5 agents, mark A4 as Byzantine, fire one piece of evidence, verify A0–A3 all commit the same correct verdict
- [ ] Test the limit: mark A3 and A4 as Byzantine (f=2, but 3f+1=7 > 5, so safety should break) — show that consensus either stalls or commits inconsistently. **This is the most important demo for the prof.**

**End of day 3 checkpoint:** `python scripts/scenario_one_byzantine.py` shows 5 agents, 1 lying, all 4 honest agents commit the correct verdict.

**Pitfalls Day 3:**
- **Off-by-one on the f bound.** With n=5: f = (5-1)/3 = 1. Quorum size 2f+1 = 3. Don't accidentally use 2f+1 = 5.
- **Digest mismatch loops.** If two agents independently analyze and produce slightly different verdicts, their digests differ → no quorum forms. Solution: leader's verdict is *the* proposal, others vote on whether it's *acceptable* (within a similarity threshold) rather than identical. This is a deliberate design choice — document it.
- **Race conditions in vote counting.** Use locks or asyncio.Lock around `prepare_votes` and `commit_votes`.

### Day 4 — Leader election + RSM persistence

**Goal:** Kill the leader mid-flight, watch a new leader get elected, watch consensus resume. Logs persist across restarts.

**Morning (4h):**
- [ ] `bmafs/consensus/raft_election.py`:
  - Term numbers, election timeouts (randomized 1.5s–3s), vote requests, vote replies
  - Triggered when an agent doesn't receive a heartbeat from the primary within timeout
  - On winning: broadcast `NEW_VIEW(term, leader_id)`; all agents update `view` accordingly
- [ ] Wire election into PBFT: when election completes, `view` increments and primary changes
- [ ] `view_change.py` (simplified): on view change, in-flight proposals at the old leader are aborted; new leader re-proposes from the next uncommitted seq

**Afternoon (3h):**
- [ ] `bmafs/rsm/case_log.py`:
  ```python
  class CaseLog:
      def __init__(self, db_path: str):
          self.conn = sqlite3.connect(db_path)
          self.conn.execute("""
            CREATE TABLE IF NOT EXISTS log(
              seq INTEGER PRIMARY KEY,
              digest TEXT NOT NULL,
              evidence_json TEXT NOT NULL,
              verdict_json TEXT NOT NULL,
              committed_at REAL NOT NULL
            )""")

      def append(self, seq, digest, evidence, verdict): ...
      def latest_seq(self) -> int: ...
      def replay(self) -> list[Entry]: ...   # for restart recovery
  ```
- [ ] `bmafs/rsm/state_machine.py` — deterministic `apply(entry, state) -> state'`. State = `{case_id: {threats, iocs, mitre_techniques}}`. Test with a fixed input sequence: all 5 agents (running `replay()`) produce identical state.
- [ ] Scenario: kill the leader process mid-consensus → verify new leader elected within ~3s → consensus resumes → final state is correct.

**End of day 4 checkpoint:** `python scripts/scenario_leader_crash.py` works. Two SQLite files (one per surviving agent post-crash) have identical contents.

**Pitfalls Day 4:**
- **Split votes** in election: with n=5, you need 3 votes. If the network is partitioned 2-2-1, no one wins. Add randomized timeouts per Raft paper to break ties probabilistically.
- **Stale leaders**: an old leader that didn't see the election can still send `PrePrepare`. Filter by `term`/`view` — drop messages from stale views.
- **Determinism in `apply`**: do not use `dict` ordering (use `sorted()`), do not use `time.time()` inside apply (use the timestamp embedded in the entry).

### Day 5 — Dashboard + scenarios + polish

**Goal:** Visual demo. The prof watches the dashboard during your defense.

**Morning (3h):**
- [ ] `bmafs/dashboard/app.py` (Streamlit):
  - Top: cluster status (5 cards, green/red, current leader highlighted)
  - Middle: live message stream (scrolling list, color-coded by type)
  - Bottom-left: vote tallies for current consensus round (bar charts: prepares received, commits received)
  - Bottom-right: current case log (all 5 SQLite files, side-by-side, should match)
- [ ] Streamlit reads from Redis streams (the totally-ordered audit log)
- [ ] Auto-refresh every 1s

**Afternoon (4h):**
- [ ] Polish all 4 demo scenarios in `bmafs/orchestrator/scenarios.py`:
  1. **Happy path** — 5 honest agents agree on a verdict
  2. **One Byzantine** — A4 lies, system commits correctly (f=1 within bound)
  3. **Two Byzantine** — A3 + A4 lie, system fails to commit (f=2 exceeds bound) — proves the bound is tight
  4. **Leader crash** — kill leader during consensus, new leader elected, consensus completes
- [ ] Each scenario: a script that brings up the cluster, fires a specific evidence sequence, asserts expected outcome, prints a clean PASS/FAIL table
- [ ] Record a screen capture of each scenario for the slides (use OBS or QuickTime)

**End of day 5 checkpoint:** All 4 scenarios green. Screen recordings saved to `docs/recordings/`.

**Pitfalls Day 5:**
- Don't add features. Polish only.
- Streamlit auto-refresh has memory leaks at long runs — if your demo is >5 min, restart between scenarios.

### Day 6 — Documentation (the actually graded part)

**Goal:** Word doc + PPT done. Use the running system as evidence.

**Morning (4h):**
- [ ] `docs/design_document.md` — write in markdown first, convert to .docx via Pandoc at the end. Sections:
  1. Executive summary (1 page)
  2. System overview + architecture diagram
  3. Infrastructure estimation (5 agents now, scale to 50+ via hierarchical consensus citing SWARM+ 2025)
  4. Failure model + f bound math (Byzantine, n ≥ 3f+1, 5 ≥ 4 ✓)
  5. Message ordering: FIFO at Redis level, causal in agent debates, total-order on case-log commits via PBFT
  6. Broadcasting protocol — sync version (bounded delay assumption, simpler quorum), async version (timeouts, view changes)
  7. Leader election algorithm — Raft, term numbers, randomized timeouts, majority vote
  8. RSM design — deterministic apply, replicated SQLite logs, snapshot-based recovery
  9. Empirical results — table of 4 scenarios, latency, message complexity O(n²)
  10. Limitations + future work (real digital sigs, view-change protocol, dynamic membership, post-quantum)
  11. References — cite SwarmRaft (IEEE IoT 2025), SelectVote BFT (Sensors Nov 2025), PTEE-BFT (J. Field Robotics 2025), Basilic, Flexible BFT, Raft, original PBFT (Castro-Liskov 1999)

**Afternoon (3h):**
- [ ] `docs/slides_outline.md` — PPT structure, 18–22 slides:
  1. Title + team
  2. Problem statement (multi-agent LLM systems are a new class of distributed system; no existing BFT framework targets them)
  3. Why this isn't Dropbox/Kafka (1 slide of differentiation)
  4. Architecture (the diagram from §1.1)
  5. Failure model + f bound (with the math)
  6. Message ordering — 3 small diagrams (FIFO, causal, total)
  7. Broadcasting — sync vs async, side by side
  8. Leader election flow — sequence diagram
  9. RSM — apply diagram
  10. Live demo — embed the 4 recordings (or run live if the room has internet)
  11. Results table
  12. Limitations + roadmap
  13. References
  14. Q&A
- [ ] Generate the PPT itself — use the `pptx` skill, follow it, don't free-style

**End of day 6 checkpoint:** design_document.docx and slides.pptx generated and proofread.

### Day 7 — Buffer / oral defense rehearsal

**Goal:** Be unshakeable in the oral exam.

- [ ] Print the design doc, mark sections with sticky notes
- [ ] Practice answering: "Why PBFT and not Paxos?" "What if 2 agents are Byzantine?" "Why this f bound?" "What's the message complexity?" "Why do you call this a Replicated State Machine?" "What's the difference between FIFO and causal in your system?"
- [ ] Rehearse the live demo at least twice
- [ ] Pre-fill API key credit / verify cluster boots clean
- [ ] Sleep

---

## 4. Detailed Specifications

### 4.1 Message schemas (Pydantic)

```python
from pydantic import BaseModel
from typing import Literal

class Message(BaseModel):
    type: str
    sender: str
    timestamp: float
    signature: str | None = None  # HMAC-SHA256(payload, shared_key)

class Evidence(BaseModel):
    case_id: str
    artifact_type: Literal["memory_dump", "pcap", "file_sample", "log_snippet"]
    content: str            # the synthetic evidence text
    metadata: dict

class Verdict(BaseModel):
    type: Literal["verdict"] = "verdict"
    sender: str
    case_id: str
    threat_label: str       # "Mimikatz", "Cobalt Strike", "Benign", ...
    confidence: float       # 0.0 - 1.0
    iocs: list[str]
    mitre_techniques: list[str]   # ["T1003.001", ...]
    reasoning: str
    timestamp: float

class PrePrepare(Message):
    type: Literal["pre_prepare"] = "pre_prepare"
    view: int
    seq: int
    digest: str             # sha256 of the proposal
    proposal: dict          # the verdict batch being proposed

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

class RequestVote(Message):
    type: Literal["request_vote"] = "request_vote"
    term: int
    last_log_seq: int

class VoteGranted(Message):
    type: Literal["vote_granted"] = "vote_granted"
    term: int
    granted: bool
```

### 4.2 Agent role prompts (templates)

**Memory Analyst:**
```
You are a memory forensics analyst. Given a (synthetic) memory dump description,
identify suspicious processes, injected DLLs, network artifacts, and suggest
malware family. Output JSON ONLY:
{
  "threat_label": "<string>",
  "confidence": <0..1>,
  "iocs": ["<string>", ...],
  "mitre_techniques": ["T#####", ...],
  "reasoning": "<brief>"
}
```
Repeat similar for the other 3 specialists.

### 4.3 The f bound math (put this verbatim in the design doc)

> Let n = total agents, f = max Byzantine. PBFT safety requires that any two quorums of size 2f+1 intersect in at least f+1 honest agents. Therefore:
>
> 2(2f+1) − n ≥ f+1 ⟹ n ≥ 3f+1
>
> With n=5: 5 ≥ 3f+1 ⟹ f ≤ 4/3 ⟹ **f = 1**.
>
> System guarantees safety (agreement) and liveness (termination under partial synchrony) when at most 1 agent is Byzantine. We empirically validate by running scenario 3 (f=2) and showing the system fails to commit, confirming the bound is tight.

### 4.4 Sync vs async broadcast (the section that wins points)

**Synchronous setting** (assume Δ-bounded delay):
- Primary sends PrePrepare at time t. All honest agents receive by t+Δ.
- Prepare phase completes by t+2Δ. Commit by t+3Δ. Total: O(Δ) latency.
- Quorum size: 2f+1 (suffices because messages can't be "lost" forever).
- Failure detection: trivial — if no PrePrepare in 2Δ, primary is faulty.

**Asynchronous setting** (no delay bound):
- FLP impossibility: deterministic consensus in pure async with even one crash failure is impossible.
- Workaround: partial synchrony (eventual delay bound, GST). PBFT operates here.
- Primary timeout triggers view change. View-change protocol uses `view-change` messages from 2f+1 agents to elect a new primary safely.
- Liveness only after GST; safety always.
- Quorum sizes still 2f+1, but the *time* to form them is unbounded.

This is the kind of bullet the prof loves. **Memorize this distinction for the oral.**

### 4.5 Byzantine corruption modes (`byzantine.py`)

Implement at least 3 modes (set via env var `BYZANTINE_MODE`):
1. **Silent** — drop all outgoing messages (omission failure, weakest)
2. **Liar** — return inverted verdicts (correct threat → "benign")
3. **Equivocator** — send conflicting prepares to different peers (the *real* Byzantine threat)

Document all three, demo at least mode 2 in the live scenarios.

### 4.6 Determinism rules for `apply()`

The case-log state machine must be deterministic — every honest replica reaches identical state from identical input log. Rules:
- No wall-clock calls inside `apply`. Use `entry.timestamp`.
- No iteration over `dict` without `sorted()`.
- No randomness, no UUIDs generated inside `apply`. Pre-generate them in the proposal.
- No external API calls inside `apply`. The LLM call already happened during analysis; `apply` only writes the agreed verdict to the log.

### 4.7 Test plan

| Test | Asserts |
|---|---|
| `test_pbft_safety` | Run 100 rounds with 5 agents, 1 Byzantine; no two committed entries at same seq differ |
| `test_pbft_liveness` | Same setup; all rounds complete within 30s |
| `test_byzantine_bound` | With f=2 (2 Byz of 5), at least one round fails to commit OR commits inconsistently |
| `test_leader_election` | Kill leader during consensus; new leader elected within 5s; final state correct |
| `test_rsm_determinism` | Replay same log on 5 fresh state machines; final state hashes identical |
| `test_message_ordering` | Producer sends 1000 messages; verify FIFO at receiver via sequence numbers |

---

## 5. Common Pitfalls (Read Before Each Day)

1. **Scope creep.** No real Volatility integration. No real PCAPs. No real STIX feeds. Synthetic evidence files only.
2. **LLM nondeterminism breaks consensus.** Two agents running the same prompt return *different* verdicts. Solution: leader's verdict is *the* proposal; followers vote on *acceptability* not identity. (Document this trade-off — it's a honest engineering decision, not a bug.)
3. **API rate limits and costs.** Cap each scenario at ~10 LLM calls. Cache aggressively in dev. Keep all calls under $0.001 per call (use Haiku, GPT-4o-mini, Gemini Flash).
4. **Redis pub/sub is fire-and-forget.** A late-joining agent misses old messages. For demo determinism, use Redis Streams (`XADD` / `XREAD`) for the consensus channel — every agent reads from offset 0 on startup.
5. **Async / multiprocessing mixing.** `asyncio` event loops don't survive `fork`. Use `spawn` start method explicitly: `mp.set_start_method('spawn', force=True)`.
6. **Clock skew between processes.** Don't use wall-clock for ordering; use logical Lamport timestamps in `Message.timestamp` (or at least reconcile via the leader's clock).
7. **Pydantic v1 vs v2.** Pin to v2 in requirements.txt. Helps with strict JSON parsing.
8. **Streamlit on Docker.** It needs `--server.address 0.0.0.0`. Forgotten flag = "site can't be reached" rabbit hole.
9. **Sleeping on the Word doc.** The doc is graded, the code is just evidence. Budget at least one full day for writing.
10. **Don't oversell.** In the oral, when the prof asks "is this real PBFT?", say: *"It's a teaching simplification of PBFT. We omit view-change message logging, snapshot-based garbage collection, and use HMAC instead of digital signatures. We document these as limitations in §10 of the design doc."* This honesty earns more marks than overclaiming.

---

## 6. Demo Script for the Oral Exam (memorize)

> "What you're seeing is BMAFS — a 5-agent forensic investigation system. Each agent uses a different LLM and analyzes a different aspect of the evidence: memory, network, files, MITRE mapping, and an auxiliary judge.
>
> [Run scenario 1] In the happy path, all 5 agents independently analyze a synthetic memory dump, the leader proposes a consensus verdict, and after a 3-phase PBFT protocol the verdict is committed to all five replicated logs. Total order is preserved — every agent's case log has identical sequence.
>
> [Run scenario 2] Now I'll mark agent A4 as Byzantine — it'll lie about the threat. [Wait] As you can see, the other 4 agents form a quorum of 3, which exceeds 2f+1 = 3, and commit the correct verdict. A4's lies are visible in the dashboard but ignored.
>
> [Run scenario 3] Now I'll mark *two* agents as Byzantine — f=2. Our bound is f < n/3, so f=1 with n=5. With f=2, no quorum forms. [Wait] Notice: consensus stalls. This empirically confirms our theoretical bound is tight.
>
> [Run scenario 4] Finally, I'll kill the current leader mid-consensus. [kill -9] A Raft-style election triggers within 2 seconds, a new leader is elected, and the protocol resumes from the last committed sequence. Final state is consistent.
>
> Questions?"

---

## 7. References (use these in the design doc)

- Castro & Liskov, *Practical Byzantine Fault Tolerance*, OSDI 1999. (Foundational PBFT.)
- Ongaro & Ousterhout, *In Search of an Understandable Consensus Algorithm (Raft)*, USENIX ATC 2014.
- Lamport, *Time, Clocks, and the Ordering of Events*, CACM 1978. (Citation for causal/total order.)
- Fischer, Lynch, Paterson, *Impossibility of Distributed Consensus with One Faulty Process*, JACM 1985. (FLP — cite in async section.)
- Onyeashie et al., *SelectVote Byzantine Fault Tolerance for Evidence Custody*, MDPI Sensors, Nov 2025. (Direct precedent for forensic BFT.)
- Dev et al., *SwarmRaft: Leveraging Consensus for Robust Drone Swarm Coordination in GNSS-Degraded Environments*, IEEE IoT Journal, Aug 2025. (Recent applied BFT.)
- Wang et al., *Parallel Byzantine Fault Tolerance Consensus for Blockchain Secured Swarm Robots (PTEE-BFT)*, Journal of Field Robotics, July 2025.
- Ruan et al., *Reaching Agreement Among Reasoning LLM Agents*, NUS, Dec 2025. (Multi-agent LLM consensus framing.)
- Arora, *Consensus Is All You Need: Gossip-Based Reasoning Among Large Language Models*, arXiv 2025.
- Malkhi, Nayak, Ren, *Flexible Byzantine Fault Tolerance*, 2019. (For the Limitations section: alive-but-corrupt fault model.)
- Voron & Gramoli, *Basilic: Resilient Optimal Consensus Protocols With Benign and Deceitful Faults*, arXiv. (For richer fault model discussion.)

---

## 8. If Things Go Sideways (Triage)

- **Day 3 ends and PBFT doesn't work**: drop to 3 agents (n=3, f=0 — but you keep the 3-phase structure). Add a `LIMITATIONS.md` note. Still better than nothing.
- **Day 4 ends and Raft election doesn't work**: hard-code leader = A0. Skip leader-crash scenario. Dock yourself a few points but everything else still works.
- **Day 5 ends and no dashboard**: ship CLI-only logs. Use `rich` for colored output. Still demo-able.
- **Day 6 and the doc isn't done**: cut Future Work to bullet list. Ship the doc.
- **Day 7 and the cluster won't boot in the exam room**: have the screen recordings ready. Tell the prof: "Here's a recorded run from yesterday." Do not panic-debug live.

---

## 9. Definition of Done

- [ ] `docker compose up` brings up Redis + 5 agents + dashboard, all green
- [ ] All 4 scenarios pass via `pytest tests/`
- [ ] `design_document.docx` exists and addresses all 6 required primitives
- [ ] `slides.pptx` exists with architecture diagrams and message-flow visualizations
- [ ] Each team member can answer any of the 6 primitives in <60 seconds
- [ ] Screen recordings of all 4 scenarios saved as backup

---

*Last updated: drafting phase. Update DECISIONS.md whenever you deviate from this playbook.*
