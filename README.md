<div align="center">

# BMAFS

### Byzantine-Robust Multi-Agent LLM Forensic System

Five LLM forensic analysts. Distinct model families. Mutual distrust by design.
They reach consensus on a threat verdict — even when some of them lie, crash, or go silent.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED.svg?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![Tests](https://img.shields.io/badge/tests-23%20passing-brightgreen.svg)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#license)

</div>

---

## What is this?

BMAFS is a research-grade distributed system that puts five specialist LLM agents — each running a **different model family** — into a virtual SOC. They each examine the same piece of digital evidence (memory dump, PCAP, suspicious file, MITRE technique candidate, second-opinion judgment) and then have to **agree on one verdict**.

The catch: they don't trust each other. Any of them might be Byzantine — lying, crashing, equivocating, or just silent. The system has to keep working anyway.

It's built on three classical distributed-systems pillars:

| Pillar | Paper | Where it lives |
|---|---|---|
| **PBFT consensus** (3-phase, `f < n/3`) | Castro & Liskov, 1999 | [`bmafs/consensus/pbft.py`](bmafs/consensus/pbft.py) |
| **Raft-style leader election** | Ongaro & Ousterhout, 2014 | [`bmafs/consensus/raft_election.py`](bmafs/consensus/raft_election.py) |
| **Replicated State Machine** | Schneider, 1990 | [`bmafs/rsm/state_machine.py`](bmafs/rsm/state_machine.py) |

Plus modern bits: HMAC-signed Redis pub/sub bus, FIFO + total-order verifiers, per-agent SQLite case logs, and a live FastAPI + WebSocket dashboard.

> Built for **CCY3302 — Distributed Systems**. Full design rationale and day-by-day plan in [BMAFS_IMPLEMENTATION_PLAYBOOK.md](BMAFS_IMPLEMENTATION_PLAYBOOK.md). Every deviation from the playbook is logged in [DECISIONS.md](DECISIONS.md).

---

## Architecture

```
        ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐
        │ A0 Memory│  │A1 Network│  │ A2 Files │  │ A3 MITRE │  │  A4 Aux  │
        │ gpt-oss  │  │ gpt-oss  │  │  llama-4 │  │  qwen-3  │  │  llama-3 │
        │   120b   │  │   20b    │  │   scout  │  │   32b    │  │  70b ver │
        └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘
             │             │             │             │             │
             └─────────────┴──── Redis pub/sub + streams ─────────────┘
                                       │
                              ┌────────┴────────┐
                              │ SQLite log per  │
                              │ agent (RSM)     │
                              └─────────────────┘
```

**Why five different models?** Model diversity as a fault-tolerance strategy. If a single prompt-injection pattern can fool one model family, it likely can't fool four. Each agent also uses its own API key, spreading rate-limit pressure across distinct accounts.

---

## Quick start

### Option A — Offline (no API keys, no Docker)

Best for tests, CI, and a fast sanity check. Uses an in-process bus and a deterministic mock LLM.

```powershell
pip install -r requirements.txt
python -m pytest tests/                          # 23/23 pass in ~50s
python -m bmafs.orchestrator.scenarios all       # all 4 demo scenarios pass
```

### Option B — Full Docker cluster (the real demo)

7 containers — Redis + 5 agents + dashboard — on a private Docker network. This is what you want to show.

```powershell
cp .env.example .env
# paste your 5 per-agent Groq keys (see below)

docker compose up --build -d
# dashboard at http://localhost:8501
```

Fire evidence at the live cluster and watch consensus play out:

```powershell
python scripts/fire_evidence.py mimikatz --watch --show-replicas
python scripts/fire_evidence.py cobalt   --watch
python scripts/fire_evidence.py macro    --watch
python scripts/fire_evidence.py lateral  --watch
```

`--watch` tails the Redis audit stream and prints every PRE-PREPARE / PREPARE / COMMIT message live. `--show-replicas` dumps each agent's SQLite digest — they should match exactly across all 5.

Full step-by-step in [RUNNING.md](RUNNING.md).

### Option C — In-process scenarios with real LLMs

Fastest way to see Groq-powered consensus without Docker:

```powershell
python -m bmafs.orchestrator.scenarios --real-llm happy_path
python -m bmafs.orchestrator.scenarios --real-llm leader_crash
```

---

## Per-agent API keys

Each agent gets its own Groq key so per-key rate limits don't bottleneck the cluster. In `.env`:

```dotenv
GROQ_API_KEY_A0=gsk_...   # → openai/gpt-oss-120b                       (memory)
GROQ_API_KEY_A1=gsk_...   # → openai/gpt-oss-20b                        (network)
GROQ_API_KEY_A2=gsk_...   # → meta-llama/llama-4-scout-17b-16e-instruct (file)
GROQ_API_KEY_A3=gsk_...   # → qwen/qwen3-32b                            (mitre)
GROQ_API_KEY_A4=gsk_...   # → llama-3.3-70b-versatile                   (judge)
GROQ_API_KEY=gsk_...      # shared fallback for scripts
```

Resolution order: `GROQ_API_KEY_<AGENT>` first, then the shared `GROQ_API_KEY`. Missing all of them? The code falls back to a deterministic mock LLM so tests still pass.

---

## Demo scenarios

Four scripted scenarios prove the protocol properties live:

| # | Scenario | What it demonstrates |
|---|---|---|
| **S1** | `happy_path` | 5 honest agents commit one verdict; all 5 replicas converge to the same hash |
| **S2** | `one_byzantine` | A4 lies; the other 4 still commit the correct verdict (safety under `f=1`) |
| **S3** | `two_byzantine` | 3 silent agents; consensus stalls (the `f < n/3` bound is tight) |
| **S4** | `leader_crash` | Primary killed mid-round; Raft election picks a new one; consensus resumes |

Each scenario runs in the in-process bus (`python -m bmafs.orchestrator.scenarios <name>`) or against the live Docker cluster (`scripts/fire_evidence.py`).

---

## Test suite

23 pytest tests, ~50s, no infrastructure required.

| File | What it covers |
|---|---|
| `test_pbft.py` | Safety: no two replicas commit different values for the same seq |
| `test_pbft.py` | Liveness: commits with `f=1` silent or `f=1` liar |
| `test_pbft.py` | Byzantine bound: stalls at `f=3`, commits at `f=1` |
| `test_raft_election.py` | Kill primary mid-flight → new primary elected → consensus resumes |
| `test_rsm.py` | Replay same log on 5 fresh state machines → byte-identical hashes |
| `test_message_ordering.py` | FIFO + total-order verifiers |
| `test_messages.py` | HMAC roundtrip + tamper detection |
| `test_aggregator.py` | Verdict majority + tiebreak rules |

```powershell
python -m pytest tests/ -v
```

---

## Key files

- [`bmafs/consensus/pbft.py`](bmafs/consensus/pbft.py) — 3-phase PBFT (pre-prepare, prepare, commit)
- [`bmafs/consensus/raft_election.py`](bmafs/consensus/raft_election.py) — Raft-style election with randomized timeouts
- [`bmafs/rsm/state_machine.py`](bmafs/rsm/state_machine.py) — deterministic `apply()` over the case log
- [`bmafs/network/bus.py`](bmafs/network/bus.py) — Redis pub/sub + streams wrapper, HMAC-signed
- [`bmafs/agent/byzantine.py`](bmafs/agent/byzantine.py) — silent, liar, equivocator Byzantine modes
- [`bmafs/orchestrator/scenarios.py`](bmafs/orchestrator/scenarios.py) — the four demo scripts
- [`bmafs/webui/server.py`](bmafs/webui/server.py) — FastAPI + WebSocket dashboard backend

Full project tree in [RUNNING.md §6](RUNNING.md#6-what-goes-where-quick-map).

---

## Team

Built by four undergraduates for CCY3302 — Distributed Systems.

| Member | Focus |
|---|---|
| **Ali Ayman** | Consensus protocol + Byzantine modes |
| **Ahmed Khaled** | Replicated state machine + SQLite log |
| **Kareem Hisham** | Network bus + dashboard + Docker orchestration |
| **Raghda Ashraf** | Agent prompts + MITRE mapping + LLM integration |

Supervised by **Prof. Mahmoud Shawky** — for pushing us to actually prove the bounds instead of hand-waving, and for trusting us to take it somewhere ambitious.

---

## References

The four papers we kept coming back to:

1. **Castro & Liskov (1999)** — *Practical Byzantine Fault Tolerance.* OSDI.
2. **Ongaro & Ousterhout (2014)** — *In Search of an Understandable Consensus Algorithm (Raft).* USENIX ATC.
3. **Fischer, Lynch & Paterson (1985)** — *Impossibility of Distributed Consensus with One Faulty Process.* JACM. *(the FLP result)*
4. **Schneider (1990)** — *Implementing Fault-Tolerant Services Using the State Machine Approach: A Tutorial.* ACM CSUR.

---

## License

MIT — academic project. See [LICENSE](LICENSE) if present, otherwise treat as MIT-style: use freely, no warranty.
