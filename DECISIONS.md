# Design Decisions Log

> Record every deviation from `BMAFS_IMPLEMENTATION_PLAYBOOK.md` here, with date and rationale.

## 2026-05-04 — Initial implementation: LLM provider mix changed to Groq-only

**Playbook §2.1 specified** Anthropic + OpenAI + Gemini SDKs as the three LLM providers, one per agent role.

**We now use** the Groq API exclusively, with the following model assignments across the 5 agents:

| Agent | Role             | Model                                    | Why                                  |
|-------|------------------|------------------------------------------|--------------------------------------|
| A0    | Memory analyst   | `openai/gpt-oss-120b`                   | Largest reasoning model — memory analysis is the heaviest task |
| A1    | Network analyst  | `openai/gpt-oss-20b`                    | Smaller model, similar family — diversity *within* GPT-OSS lineage |
| A2    | File analyst     | `meta-llama/llama-4-scout-17b-16e-instruct` | Different family entirely — Llama-4 |
| A3    | MITRE mapper     | `qwen/qwen3-32b`                         | Different family entirely — Qwen-3 |
| A4    | Auxiliary judge  | `openai/gpt-oss-120b`                   | Tiebreaker — strongest reasoning model again |

**Why:** project budget mandates a single provider. Groq still supports the *diversity argument* (3 distinct model families: GPT-OSS, Llama-4, Qwen-3) which is the actual defensible design property. We document this as "intra-provider model diversity" in the design doc — weaker than cross-provider but still defensible.

**Trade-off acknowledged:** if Groq itself has an outage, the entire cluster goes down. In a real deployment we'd fan out across providers. We note this in the Limitations section.

**Implementation:** all models are reachable through the official `groq` Python SDK with the same chat.completions interface. Tool-use is supported on all four models per the Groq feature matrix as of 2026-05-04.

### Update 2026-05-04 (later that day): five models, per-agent keys

User provided 6 distinct API keys spanning 5 models (the original 4 plus `llama-3.3-70b-versatile`). Final mapping:

| Agent | Role             | Model                                        | Key slot |
|-------|------------------|----------------------------------------------|----------|
| A0    | Memory analyst   | `openai/gpt-oss-120b`                       | `GROQ_API_KEY_A0` |
| A1    | Network analyst  | `openai/gpt-oss-20b`                        | `GROQ_API_KEY_A1` |
| A2    | File analyst     | `meta-llama/llama-4-scout-17b-16e-instruct` | `GROQ_API_KEY_A2` |
| A3    | MITRE mapper     | `qwen/qwen3-32b`                             | `GROQ_API_KEY_A3` |
| A4    | Auxiliary judge  | `llama-3.3-70b-versatile`                    | `GROQ_API_KEY_A4` |

Per-agent keys are resolved by `bmafs.config.groq_api_key_for(agent_id)`: agent-specific env var first, shared `GROQ_API_KEY` fallback. This spreads rate-limit pressure across 5 separate Groq accounts — important on the free tier where each key has its own RPM/TPM quota.

Diversity argument is now stronger: 5 distinct models from 4 families (GPT-OSS, Llama-4, Qwen-3, Llama-3.3). Verified end-to-end: `python -m bmafs.orchestrator.scenarios --real-llm happy_path` produces a converged commit across all 5 replicas using all 5 real models.

---

## 2026-05-04 — PBFT primary == Raft-elected leader (not round-robin)

**Playbook §1.2 implied** that the PBFT primary rotates by view number (the standard Castro-Liskov text says `primary = view mod n`).

**We bind it to the Raft-elected leader instead.** When `RaftElection._become_leader` fires, the resulting `NewView` carries `leader=<elected agent>`, and `PBFTNode.view_change_to` stores that as `current_primary`. PBFT's pre-prepare validity check uses `current_primary` rather than `cluster.primary_for_view(view)`.

**Why:** with both layers active and disagreeing, the cluster goes into livelock — Raft elects A4 as leader at term=1 but PBFT thinks A1 is the primary at view=1 (because `1 % 5 = 1`), so A4's PrePrepares get rejected as "from non-primary," nothing commits, view-change watcher fires another election, etc. Binding them ends the disagreement.

**Trade-off acknowledged:** real PBFT can use round-robin because its view-change protocol also dictates the new primary deterministically. We use Raft-style election (cheaper to implement and explain in the report) and accept that the primary identity is non-deterministic across runs. We document this in design doc §10 ("Limitations").

---

## 2026-05-04 — View-change watcher backs off while a candidate election is in flight

**Playbook §3 Day-4 specified** that on PBFT phase timeout, the agent triggers an election.

**We added back-off:** `ViewChangeWatcher` now skips its nudge if the election is already a CANDIDATE, or if it nudged within the last `2 * election_timeout_max_s` (5 seconds with the current timing).

**Why:** without the back-off, the watcher rewound `_last_heartbeat_at` every 0.5s. The election layer interpreted that as "fire another election immediately" and never let any candidate reach the vote-collection window. Result: 200+ failed election rounds, no leader.

---

## 2026-05-04 — VoteGranted carries an explicit `candidate` field

**Playbook §4.1 message schema** defined `VoteGranted(term, voter, granted)` — no candidate field.

**We added `candidate: str`.** Without it, candidate A could count a `VoteGranted(term=N, voter=B, granted=True)` that B actually meant for candidate C. Multiple candidates in the same term ALL believed they had majority and tried to install themselves as leader.

**Implementation impact:** `VoteGranted` envelopes now include `candidate`; `_on_vote_granted` filters on `msg.candidate == self.agent_id`. Trivial change, fixes the split-vote livelock.

---

## 2026-05-04 — Bus subscriptions registered synchronously, iterated asynchronously

The original `MessageBus.subscribe(channel)` was a single async generator. Subscribers race with publishers: messages published before the subscriber's first `__anext__` are dropped because the queue isn't in `_subscribers` yet.

**Fix:** added `register_subscription(channel)` which synchronously creates the queue and adds it to `_subscribers`, then returns the async iterator. `AgentRunner.start()` registers all five channel subscriptions before any task runs, so the very first message published after `start()` is buffered, not lost.

---

## Test-suite results (final)

| Suite                       | Tests | Pass | Notes                                  |
|-----------------------------|-------|------|----------------------------------------|
| `test_aggregator.py`        | 3     | 3    | Majority/tiebreak/empty                |
| `test_byzantine_bound.py`   | 2     | 2    | f=3 breaks liveness; f=1 tolerated     |
| `test_leader_election.py`   | 1     | 1    | Kill primary → election → resume       |
| `test_message_ordering.py`  | 5     | 5    | FIFO, total-order, in-mem bus          |
| `test_messages_signing.py`  | 5     | 5    | HMAC + canonical digest stability      |
| `test_pbft_liveness.py`     | 2     | 2    | Silent + liar Byzantine, both tolerated|
| `test_pbft_safety.py`       | 2     | 2    | Single-round + 3-round agreement       |
| `test_rsm_determinism.py`   | 3     | 3    | Replay-order independence + max-merge  |
| **Total**                   | **23**| **23**| 100% green; runs in ~50s offline      |

All four demo scenarios PASS end-to-end via `python -m bmafs.orchestrator.scenarios all`.
