# Running BMAFS

Three ways to run this project, in order of effort:

| Mode | What you need | What it shows | Command |
|---|---|---|---|
| **A. Tests** | Python only | All 6 DSS primitives, 23 tests, no API cost | `pytest tests/` |
| **B. In-process scenarios** | Python + Groq keys (optional) | All 4 demo scenarios in one process | `python -m bmafs.orchestrator.scenarios all` |
| **C. Full Docker cluster** | Docker Desktop + Groq keys | True multi-process distributed system + live dashboard | `docker compose up --build` |

---

## 0. Prerequisites

- **Python 3.11+** (project tested on 3.12)
- **Groq API keys** — needed only for live LLM calls. Get them at <https://console.groq.com/keys>. The code falls back to a deterministic mock LLM when keys are missing, so tests work key-free.
- **Docker Desktop** — only for Mode C. Windows 11 needs WSL2; the Docker Desktop installer enables it for you.

Install Python deps once:

```powershell
pip install -r requirements.txt
```

---

## 1. Configure your API keys (only for Modes B-live and C)

Copy the template and edit:

```powershell
Copy-Item .env.example .env
notepad .env
```

Each agent uses its own key so per-key rate limits don't bottleneck the cluster:

```dotenv
GROQ_API_KEY_A0=gsk_...   # → openai/gpt-oss-120b           (memory analyst)
GROQ_API_KEY_A1=gsk_...   # → openai/gpt-oss-20b            (network analyst)
GROQ_API_KEY_A2=gsk_...   # → meta-llama/llama-4-scout-...  (file analyst)
GROQ_API_KEY_A3=gsk_...   # → qwen/qwen3-32b                (mitre mapper)
GROQ_API_KEY_A4=gsk_...   # → llama-3.3-70b-versatile       (auxiliary judge)
GROQ_API_KEY=gsk_...      # shared fallback for scripts
```

`.env` is gitignored — never commit real keys.

---

## 2. Mode A — Run the test suite (no Docker, no keys)

```powershell
pytest tests/ -v
```

Should show **23 passed in ~50s**. Tests use an in-process bus + the deterministic mock LLM, so they're fully reproducible and need no infrastructure.

What's covered:

- `test_pbft_safety` — no two replicas commit different values for the same seq
- `test_pbft_liveness` — system commits with f=1 silent or f=1 liar Byzantine
- `test_byzantine_bound` — system stalls at f=3 (bound is tight); succeeds at f=1
- `test_leader_election` — kill primary mid-flight, new primary elected, consensus resumes
- `test_rsm_determinism` — replaying same log on 5 fresh state machines yields identical hashes
- `test_message_ordering` — FIFO + total-order verifiers
- `test_messages_signing` — HMAC roundtrip + tamper detection
- `test_aggregator` — verdict majority/tiebreak

---

## 3. Mode B — In-process scenarios (no Docker)

Runs all 5 agents inside one Python process via the in-memory bus. Fastest way to see consensus in action.

### Mock LLMs (instant, deterministic):

```powershell
python -m bmafs.orchestrator.scenarios all
```

You'll see four scenarios run sequentially, each with a PASS/FAIL table:

1. `happy_path` — 5 honest agents commit one verdict; all replicas converge
2. `one_byzantine` — A4 lies; the other 4 honest agents still commit the right verdict
3. `two_byzantine` — 3 silent agents; consensus stalls (proves the bound)
4. `leader_crash` — kill the primary, watch a new one get elected, consensus resumes

### Real LLMs (calls Groq, costs API quota):

```powershell
python -m bmafs.orchestrator.scenarios --real-llm happy_path
python -m bmafs.orchestrator.scenarios --real-llm leader_crash
```

Each agent makes one real Groq call per evidence. You'll see verdicts like `Mimikatz`, `LSASS Credential Dumping`, etc. — slight wording variation across runs, but consensus always converges.

---

## 4. Mode C — Full Docker cluster (recommended for the live demo)

This is the "real" distributed setup: 7 separate containers (Redis + 5 agents + Streamlit dashboard) communicating over a Docker network.

### Boot:

```powershell
docker compose up --build -d
```

First build takes 3-5 min (downloads `python:3.11-slim`, installs deps). Subsequent boots are seconds.

### Verify all containers came up:

```powershell
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

Expected output — all 7 containers `Up`, with `bmafs-redis` on `:6379` and `bmafs-dashboard` on `:8501`.

### Open the demo console:

→ <http://localhost:8501>

You'll see a single-page app with six sections (sticky top nav scrolls between them):

1. **Hero** — title + animated 5-agent ring + "Run Live Simulator" CTA
2. **Architecture** — interactive diagram; click an agent for prompt + verdict details
3. **Live Simulator** — three-column layout:
   - **Left**: scenario picker, custom fault injection, network sliders, playback controls, container start/stop/restart per agent
   - **Center**: pentagonal agent ring with live message arrows flying between agents (driven by the WebSocket on `/ws/audit`); phase indicator above; quorum progress bar below
   - **Right**: selected-agent inspector, live log tail, message counters, replica convergence badge
4. **Scenarios** — four one-click cards (S1 Happy Path, S2 One Liar, S3 Bound Exceeded, S4 Leader Crash) with narration overlays
5. **Theory** — interactive `n ≥ 3f+1` proof, FLP/GST animation, quorum calculator
6. **Team** — three member cards with primitive ownership

**Keyboard shortcuts:** Space (pause/resume), → (step), R (reset), 1-4 (load scenario), ? (help)

### Fire evidence at the live cluster:

```powershell
# bundled cases
python scripts/fire_evidence.py mimikatz  --watch --show-replicas
python scripts/fire_evidence.py cobalt    --watch
python scripts/fire_evidence.py macro     --watch
python scripts/fire_evidence.py lateral   --watch

# custom one-off
python scripts/fire_evidence.py --content "lsass dumped via comsvcs.dll" --watch

# arbitrary file
python scripts/fire_evidence.py --file path\to\evidence.txt --watch

# list bundled cases
python scripts/fire_evidence.py --list
```

`--watch` tails the Redis audit stream until the cluster commits, printing each PRE-PREPARE / COMMIT / REPLY message as it lands.

`--show-replicas` reads each replica's local SQLite log and prints its digest — should be identical across all 5 (proves RSM convergence).

### Tail container logs:

```powershell
docker logs -f bmafs-a0           # one specific agent
docker logs -f bmafs-dashboard    # dashboard server
docker compose logs -f            # everything, multiplexed
```

### Stop the cluster:

```powershell
# stop containers, keep replica data on disk for next run
docker compose down

# stop AND wipe replica data (clean slate next boot)
docker compose down
Remove-Item data\replicas\*.sqlite*
```

---

## 5. Troubleshooting

### Docker

| Symptom | Fix |
|---|---|
| `docker: command not found` after install | Add to PATH: `$env:Path = 'D:\Program Files\Docker\Docker\resources\bin;' + $env:Path` |
| `failed to connect to docker API` | Docker Desktop GUI isn't running. Launch it from the Start menu. |
| `docker: unknown command: docker compose` | Compose plugin path not registered. Use the binary directly: `& "D:\Program Files\Docker\Docker\resources\cli-plugins\docker-compose.exe" ...` |
| WSL2 errors during install | Reboot Windows after Docker Desktop install — WSL2 features need a reboot to activate. |

### Cluster

| Symptom | Fix |
|---|---|
| Webui shows red WebSocket dot | Backend can't reach Redis or just starting up — wait ~5s, refresh. Check `docker logs bmafs-webui`. |
| Webui buttons "Restart agent" do nothing | Docker socket not mounted. Verify `//var/run/docker.sock:/var/run/docker.sock` in `docker-compose.yml` and that Docker Desktop is running. |
| Agents stuck in election loop | Wipe stale replica data: `Remove-Item data\replicas\*.sqlite*` then `docker compose restart` |
| `fire_evidence.py` says `0 subscribers received` | Agent containers haven't subscribed yet. Wait 5s after `docker compose up`, retry. |
| Replicas show different digests | Investigate immediately — this is a safety violation. Check `docker logs bmafs-aN` for each agent. |

### LLM

| Symptom | Fix |
|---|---|
| `LLMError: groq retries exhausted` | Check the key for that agent (`echo $env:GROQ_API_KEY_A0`); verify quota at <https://console.groq.com/limits> |
| All agents emitting `[mock-...]` reasoning | No `GROQ_API_KEY_*` set, or `--mock-llm` flag passed. Check `.env`. |
| Slow consensus (>10s per round) | Real LLMs are network-bound. Cold-start latency from Groq can be ~3-5s. Subsequent rounds are faster. |

---

## 6. What goes where (quick map)

```
DSS/
├── BMAFS_IMPLEMENTATION_PLAYBOOK.md   ← original spec (read first)
├── README.md                          ← short overview
├── RUNNING.md                         ← THIS FILE
├── DECISIONS.md                       ← every deviation from the playbook + why
│
├── docker-compose.yml                 ← Mode C topology
├── Dockerfile                         ← agent / dashboard image
├── requirements.txt                   ← Python deps
├── .env.example                       ← copy to .env, paste keys
│
├── bmafs/
│   ├── config.py                      ← cluster roster, models, timing knobs
│   ├── agent/                         ← 5 specialist analyst classes + Byzantine modes
│   ├── consensus/                     ← PBFT 3-phase + Raft election
│   ├── rsm/                           ← deterministic state machine + SQLite case log
│   ├── network/                       ← Redis bus + ordering verifiers + fault injector
│   ├── llm/                           ← Groq SDK wrapper + offline mock
│   ├── orchestrator/                  ← per-process runner + 4 demo scenarios
│   └── webui/                         ← FastAPI demo console (HTML/CSS/JS + REST + WS)
│       ├── server.py                  ← FastAPI app: REST + WebSocket bridge
│       └── static/                    ← single-page app (index.html, style.css, app.js)
│
├── scripts/
│   ├── smoke.py                       ← single agent + single LLM call
│   └── fire_evidence.py               ← inject evidence into the live cluster
│
├── data/
│   ├── evidence/                      ← 4 bundled synthetic evidence files
│   ├── mitre_attack.json              ← cached ATT&CK technique reference
│   └── replicas/                      ← per-agent SQLite case logs (gitignored)
│
└── tests/                             ← 23 pytest tests, ~50s to run
```

---

## 7. End-to-end demo recipe (for the oral exam)

```powershell
# 1. Wipe state for a clean run
docker compose down
Remove-Item data\replicas\*.sqlite*

# 2. Boot the cluster
docker compose up --build -d

# 3. Open the dashboard
Start-Process http://localhost:8501

# 4. Wait ~10s for agents to subscribe, then fire each scenario
python scripts/fire_evidence.py mimikatz --watch --show-replicas
python scripts/fire_evidence.py cobalt   --watch --show-replicas
python scripts/fire_evidence.py macro    --watch --show-replicas
python scripts/fire_evidence.py lateral  --watch --show-replicas

# 5. Demonstrate fault tolerance: kill one agent, fire again
docker stop bmafs-a4
python scripts/fire_evidence.py mimikatz --watch --show-replicas
# the remaining 4 commit (election picks a new primary if A4 was the leader)

# 6. Show the test suite passing
docker stop bmafs-a4
pytest tests/ -v

# 7. Stop everything
docker compose down
```

That's the full demo loop. ~5 minutes if the build is already cached.
