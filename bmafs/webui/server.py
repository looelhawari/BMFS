"""FastAPI bridge between the BMAFS Redis bus, Docker, and the web UI.

This server is the single backend the SPA in `bmafs/webui/static/` talks to.
It owns three responsibilities:

  1. Read-side: tail the Redis audit stream + pub/sub channels and expose
     them via REST and a WebSocket so the dashboard can render live activity.
  2. Write-side: publish HMAC-signed envelopes (Evidence / Control) onto the
     bus so the operator can drive the cluster from the browser.
  3. Lifecycle: poke the Docker daemon to start/stop/restart per-agent
     containers and to surface their current container status.

Run:
    uvicorn bmafs.webui.server:app --host 0.0.0.0 --port 8501
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from bmafs.config import CHANNELS, CLUSTER, REDIS_URL, TIMING, replica_db_path
from bmafs.consensus.messages import (
    ControlMessage,
    Evidence,
    EvidenceProposed,
    parse_envelope,
)

log = logging.getLogger("bmafs.webui")

STATIC_DIR = Path(__file__).resolve().parent / "static"
BYZANTINE_KEY_FMT = "bmafs:byzantine:{agent_id}"
HEARTBEAT_LOOKBACK = 200          # how many recent audit entries to scan for cluster state
WS_INITIAL_BACKFILL = 50          # messages replayed to a new WS client
DOCKER_NAME_FMT = "bmafs-{}"      # container name convention used by docker-compose


# --------------------------------------------------------------------------- #
# Lazy singletons
# --------------------------------------------------------------------------- #
_redis_client = None              # set by `_get_redis()`
_redis_lock = asyncio.Lock()
_docker_client = None             # set by `_get_docker()`
_start_time: float = time.time()


async def _get_redis():
    """Lazily create + memoize a single redis.asyncio client.

    A single connection pool is shared across all requests; each WebSocket
    creates its own pubsub object on top of this pool.
    """
    global _redis_client
    if _redis_client is not None:
        return _redis_client
    async with _redis_lock:
        if _redis_client is None:
            from redis import asyncio as aioredis
            _redis_client = aioredis.from_url(
                REDIS_URL, encoding="utf-8", decode_responses=True,
            )
    return _redis_client


def _get_docker():
    """Lazily create + memoize the Docker SDK client.

    Raises RuntimeError if Docker isn't reachable; callers must catch that
    and surface `{"ok": false, "error": ...}`.
    """
    global _docker_client
    if _docker_client is not None:
        return _docker_client
    import docker  # local import — keeps `docker` optional at import time
    _docker_client = docker.from_env()
    return _docker_client


# --------------------------------------------------------------------------- #
# Lifespan
# --------------------------------------------------------------------------- #
@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("bmafs.webui starting (redis=%s, static=%s)", REDIS_URL, STATIC_DIR)
    yield
    # Best-effort cleanup; ignore everything since we're shutting down.
    global _redis_client
    if _redis_client is not None:
        try:
            await _redis_client.aclose()
        except Exception:  # pragma: no cover
            pass
        _redis_client = None


app = FastAPI(title="BMAFS WebUI", version="1.0", lifespan=lifespan)

# CORS: dev-only wildcard. Fine for the demo since the only client is the
# co-hosted SPA; tighten if this is ever exposed beyond localhost.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static SPA (mounted only if the directory exists so unit-importing this
# module from outside the repo doesn't blow up).
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def root() -> RedirectResponse:
    return RedirectResponse(url="/static/index.html")


# --------------------------------------------------------------------------- #
# Helpers — audit stream parsing & cluster-state derivation
# --------------------------------------------------------------------------- #
def _parse_payload(raw: Any) -> Optional[dict]:
    """Decode a single audit-stream `payload` field into a dict.

    Returns None on malformed entries so callers can just skip.
    """
    if raw is None:
        return None
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return json.loads(raw)
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


async def _recent_audit(limit: int = HEARTBEAT_LOOKBACK) -> list[tuple[str, dict]]:
    """Read the last `limit` entries from the audit stream, oldest-first.

    Returns a list of (entry_id, message_dict). Empty on Redis error.
    """
    try:
        client = await _get_redis()
        # XREVRANGE returns newest-first; we flip back to oldest-first below.
        entries = await client.xrevrange(CHANNELS.audit, count=limit)
    except Exception as e:
        log.warning("audit read failed: %s", e)
        return []
    out: list[tuple[str, dict]] = []
    for entry_id, fields in entries:
        msg = _parse_payload(fields.get("payload"))
        if msg is not None:
            out.append((entry_id, msg))
    out.reverse()
    return out


def _derive_cluster_state(messages: list[dict]) -> dict:
    """Walk recent messages to find: most-recent view/term/primary, plus the
    set of agents that emitted a heartbeat recently enough to be 'alive'.

    Heartbeats are the canonical source of truth. NewView messages are also
    considered, because a brand-new leader publishes its term/view there.
    """
    now = time.time()
    last_hb_at: dict[str, float] = {}
    last_hb_msg: dict[str, dict] = {}
    view = 0
    term = 0
    primary: Optional[str] = None

    for m in messages:
        t = m.get("type")
        ts = float(m.get("timestamp") or 0.0)
        if t == "heartbeat":
            sender = m.get("sender")
            if not sender:
                continue
            if ts >= last_hb_at.get(sender, 0.0):
                last_hb_at[sender] = ts
                last_hb_msg[sender] = m
            mv = int(m.get("view") or 0)
            if mv >= view:
                view = mv
                if m.get("is_primary"):
                    primary = sender
        elif t == "new_view":
            mv = int(m.get("view") or 0)
            mt = int(m.get("term") or 0)
            if mv >= view:
                view = mv
                primary = m.get("leader") or primary
            if mt >= term:
                term = mt

    # Fall back to the round-robin primary for the current view if no
    # heartbeat has self-identified as the leader yet.
    if primary is None and CLUSTER.n > 0:
        try:
            primary = CLUSTER.primary_for_view(view)
        except Exception:
            primary = None

    # term defaults to view in our simplified Raft<->PBFT mapping.
    if term == 0:
        term = view

    return {
        "view": view,
        "primary": primary,
        "term": term,
        "last_hb_at": last_hb_at,
        "last_hb_msg": last_hb_msg,
        "now": now,
    }


def _container_status(agent_id: str) -> str:
    """Best-effort container status for `bmafs-<agent_id_lower>`.

    Returns one of: "running" | "exited" | ... | "missing" | "unknown".
    """
    name = DOCKER_NAME_FMT.format(agent_id.lower())
    try:
        client = _get_docker()
    except Exception:
        return "unknown"
    try:
        c = client.containers.get(name)
        return c.status or "unknown"
    except Exception as e:
        # docker.errors.NotFound or any auth/connection issue
        msg = str(e).lower()
        if "not found" in msg or "no such container" in msg:
            return "missing"
        return "unknown"


async def _byzantine_mode(agent_id: str) -> str:
    """Read the operator-set byzantine mode from Redis. Default 'none'."""
    try:
        client = await _get_redis()
        v = await client.get(BYZANTINE_KEY_FMT.format(agent_id=agent_id))
        return v if v else "none"
    except Exception:
        return "none"


# --------------------------------------------------------------------------- #
# Request models
# --------------------------------------------------------------------------- #
class FireRequest(BaseModel):
    case_id: Optional[str] = None
    content: str
    artifact_type: str = Field(default="memory_dump")


class ControlRequest(BaseModel):
    target: str
    action: str
    args: dict = Field(default_factory=dict)


# --------------------------------------------------------------------------- #
# REST: /api/cluster
# --------------------------------------------------------------------------- #
@app.get("/api/cluster")
async def get_cluster() -> dict:
    audit = await _recent_audit(HEARTBEAT_LOOKBACK)
    state = _derive_cluster_state([m for _, m in audit])

    agents_out: list[dict] = []
    for cfg in CLUSTER.agents:
        last_hb_ts = state["last_hb_at"].get(cfg.agent_id, 0.0)
        alive = (state["now"] - last_hb_ts) <= TIMING.heartbeat_dead_after_s \
            if last_hb_ts > 0 else False
        hb = state["last_hb_msg"].get(cfg.agent_id) or {}
        agent_view = int(hb.get("view") or state["view"])
        agents_out.append({
            "id": cfg.agent_id,
            "role": cfg.role,
            "model": cfg.model,
            "container": DOCKER_NAME_FMT.format(cfg.agent_id.lower()),
            "container_status": _container_status(cfg.agent_id),
            "alive": alive,
            "is_primary": cfg.agent_id == state["primary"],
            "view": agent_view,
            "byzantine_mode": await _byzantine_mode(cfg.agent_id),
        })

    return {
        "n": CLUSTER.n,
        "f": CLUSTER.f,
        "quorum": CLUSTER.quorum,
        "view": state["view"],
        "primary": state["primary"],
        "term": state["term"],
        "agents": agents_out,
    }


# --------------------------------------------------------------------------- #
# REST: /api/audit
# --------------------------------------------------------------------------- #
@app.get("/api/audit")
async def get_audit(
    limit: int = 200,
    types: str = "",
    sender: str = "",
    since_id: str = "",
) -> list[dict]:
    """Page through the audit stream with optional filters.

    `since_id` lets the SPA poll incrementally without re-fetching history.
    """
    type_filter = {t for t in (s.strip() for s in types.split(",")) if t}
    sender_filter = {s for s in (x.strip() for x in sender.split(",")) if s}

    try:
        client = await _get_redis()
        if since_id:
            # Start strictly after `since_id`. Redis treats min/max as
            # inclusive; "(<id>" means exclusive.
            entries = await client.xrange(CHANNELS.audit,
                                          min=f"({since_id}",
                                          max="+",
                                          count=limit)
        else:
            entries = await client.xrevrange(CHANNELS.audit, count=limit)
            entries = list(reversed(entries))
    except Exception as e:
        log.warning("audit query failed: %s", e)
        return []

    out: list[dict] = []
    for entry_id, fields in entries:
        msg = _parse_payload(fields.get("payload"))
        if msg is None:
            continue
        if type_filter and msg.get("type") not in type_filter:
            continue
        if sender_filter and msg.get("sender") not in sender_filter:
            continue
        msg["_entry_id"] = entry_id
        out.append(msg)
    return out


# --------------------------------------------------------------------------- #
# REST: /api/replicas
# --------------------------------------------------------------------------- #
def _read_replica(agent_id: str) -> dict:
    """Open one replica DB read-only and pull the full log.

    Designed to never raise: a missing DB returns `exists=false`, a locked
    DB returns `exists=true` with rows=[] and a warning.
    """
    p = replica_db_path(agent_id)
    if not p.exists():
        return {
            "agent_id": agent_id,
            "exists": False,
            "latest_seq": 0,
            "rows": [],
            "digest_hash": "",
        }

    rows: list[dict] = []
    warning: Optional[str] = None
    try:
        # URI mode + ?mode=ro is the canonical "open without acquiring a
        # write lock" SQLite trick. Even better, it works while the agent
        # is actively writing thanks to WAL.
        uri = f"file:{p}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            cur = conn.execute(
                "SELECT seq, view, digest, evidence_json, proposal_json, "
                "committed_at FROM log ORDER BY seq ASC"
            )
            for seq, view, digest, ev_json, prop_json, committed_at in cur.fetchall():
                proposal = _safe_json_loads(prop_json) or {}
                evidence = _safe_json_loads(ev_json) or {}
                # Verdicts live inside the proposal; evidence carries case_id.
                verdicts = proposal.get("verdicts") or []
                case_id = (proposal.get("case_id")
                           or evidence.get("case_id")
                           or "")
                rows.append({
                    "seq": seq,
                    "view": view,
                    "digest": digest,
                    "case_id": case_id,
                    "verdicts": verdicts,
                    "committed_at": committed_at,
                })
        finally:
            conn.close()
    except sqlite3.Error as e:
        warning = f"sqlite: {e}"
    except Exception as e:  # pragma: no cover - defensive
        warning = f"error: {e}"

    digest_payload = json.dumps(
        [(r["seq"], r["digest"]) for r in rows], sort_keys=True
    ).encode("utf-8")
    digest_hash = hashlib.sha256(digest_payload).hexdigest()

    out = {
        "agent_id": agent_id,
        "exists": True,
        "latest_seq": rows[-1]["seq"] if rows else 0,
        "rows": rows,
        "digest_hash": digest_hash,
    }
    if warning:
        out["warning"] = warning
    return out


def _safe_json_loads(s: str | None) -> Any:
    if s is None:
        return None
    try:
        return json.loads(s)
    except (ValueError, TypeError):
        return None


@app.get("/api/replicas")
async def get_replicas() -> list[dict]:
    return [_read_replica(aid) for aid in CLUSTER.agent_ids]


# --------------------------------------------------------------------------- #
# REST: /api/fire
# --------------------------------------------------------------------------- #
@app.post("/api/fire")
async def post_fire(req: FireRequest) -> dict:
    case_id = req.case_id or f"web-{int(time.time())}"
    valid_types = {"memory_dump", "pcap", "file_sample", "log_snippet"}
    if req.artifact_type not in valid_types:
        raise HTTPException(
            status_code=400,
            detail=f"artifact_type must be one of {sorted(valid_types)}",
        )
    try:
        msg = EvidenceProposed(
            sender="webui",
            evidence=Evidence(
                case_id=case_id,
                artifact_type=req.artifact_type,  # type: ignore[arg-type]
                content=req.content,
                metadata={"source": "webui"},
            ),
        ).signed()
        client = await _get_redis()
        subs = await client.publish(CHANNELS.evidence, msg.model_dump_json())
        return {"ok": True, "case_id": case_id, "subscribers": int(subs),
                "error": None}
    except Exception as e:
        log.exception("fire failed")
        return {"ok": False, "case_id": case_id, "subscribers": 0,
                "error": str(e)}


# --------------------------------------------------------------------------- #
# REST: /api/control
# --------------------------------------------------------------------------- #
@app.post("/api/control")
async def post_control(req: ControlRequest) -> dict:
    valid_actions = {"shutdown", "set_byzantine", "force_election", "ping"}
    if req.action not in valid_actions:
        raise HTTPException(
            status_code=400,
            detail=f"action must be one of {sorted(valid_actions)}",
        )
    try:
        msg = ControlMessage(
            sender="webui",
            target=req.target,
            action=req.action,  # type: ignore[arg-type]
            args=req.args,
        ).signed()
        client = await _get_redis()
        subs = await client.publish(CHANNELS.control, msg.model_dump_json())

        # set_byzantine carries persistent state; mirror it into Redis so
        # /api/cluster can report the current mode without watching the bus.
        if req.action == "set_byzantine":
            mode = str(req.args.get("mode", "none"))
            targets = (CLUSTER.agent_ids
                       if req.target == "*" else (req.target,))
            for aid in targets:
                try:
                    await client.set(BYZANTINE_KEY_FMT.format(agent_id=aid), mode)
                except Exception:
                    pass

        return {"ok": True, "subscribers": int(subs), "error": None}
    except Exception as e:
        log.exception("control failed")
        return {"ok": False, "subscribers": 0, "error": str(e)}


# --------------------------------------------------------------------------- #
# REST: /api/container/{name}/{action}
# --------------------------------------------------------------------------- #
@app.post("/api/container/{name}/{action}")
async def post_container(name: str, action: str) -> dict:
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=400,
                            detail="action must be start|stop|restart")
    try:
        client = _get_docker()
        c = client.containers.get(name)
        if action == "start":
            c.start()
        elif action == "stop":
            c.stop(timeout=2)
        else:
            c.restart(timeout=2)
        # Reload to pick up the new status post-action.
        try:
            c.reload()
        except Exception:
            pass
        return {"ok": True, "status": c.status or "unknown", "error": None}
    except Exception as e:
        log.warning("container %s/%s failed: %s", name, action, e)
        return {"ok": False, "status": "unknown", "error": str(e)}


# --------------------------------------------------------------------------- #
# REST: /api/health
# --------------------------------------------------------------------------- #
@app.get("/api/health")
async def get_health() -> dict:
    redis_ok = False
    docker_ok = False
    try:
        client = await _get_redis()
        await client.ping()
        redis_ok = True
    except Exception:
        pass
    try:
        client = _get_docker()
        client.ping()
        docker_ok = True
    except Exception:
        pass
    return {
        "redis": redis_ok,
        "docker": docker_ok,
        "uptime_s": round(time.time() - _start_time, 3),
    }


# --------------------------------------------------------------------------- #
# WebSocket: /ws/audit
# --------------------------------------------------------------------------- #
# Channels we relay. CHANNELS.audit is the stream name, but it's also published
# on as a pub/sub topic by some emitters; subscribing here is harmless.
_PUBSUB_CHANNELS = (
    CHANNELS.broadcast,
    CHANNELS.consensus,
    CHANNELS.election,
    CHANNELS.heartbeat,
    CHANNELS.evidence,
    CHANNELS.control,
    CHANNELS.audit,
)


@app.websocket("/ws/audit")
async def ws_audit(ws: WebSocket) -> None:
    await ws.accept()
    pubsub = None
    try:
        # 1) Backfill: send the last N audit messages so a freshly-loaded
        #    UI has context immediately, before any new pubsub event lands.
        try:
            backfill = await _recent_audit(WS_INITIAL_BACKFILL)
            for entry_id, msg in backfill:
                msg = dict(msg)
                msg["_entry_id"] = entry_id
                await ws.send_text(json.dumps(msg))
        except Exception as e:
            log.warning("ws backfill failed: %s", e)

        # 2) Live: subscribe to all relevant channels with a per-client
        #    pubsub object so different clients don't share state.
        try:
            client = await _get_redis()
            pubsub = client.pubsub()
            await pubsub.subscribe(*_PUBSUB_CHANNELS)
        except Exception as e:
            log.warning("ws subscribe failed: %s", e)
            await ws.close(code=1011)
            return

        # `get_message` with a timeout lets us cooperatively check for
        # disconnects without spinning the event loop.
        while True:
            try:
                raw = await pubsub.get_message(
                    ignore_subscribe_messages=True, timeout=1.0,
                )
            except Exception as e:
                log.warning("ws pubsub read error: %s", e)
                break
            if raw is None:
                # Liveness probe — if the socket is dead this raises and we
                # bail out of the loop cleanly.
                try:
                    await ws.send_text("")
                except Exception:
                    break
                continue
            data = raw.get("data")
            if data is None:
                continue
            msg = _parse_payload(data)
            if msg is None:
                continue
            try:
                await ws.send_text(json.dumps(msg))
            except Exception:
                break
    except WebSocketDisconnect:
        pass
    except Exception as e:  # pragma: no cover - defensive
        log.warning("ws handler crashed: %s", e)
    finally:
        if pubsub is not None:
            try:
                await pubsub.unsubscribe(*_PUBSUB_CHANNELS)
            except Exception:
                pass
            try:
                await pubsub.close()
            except Exception:
                pass
        try:
            await ws.close()
        except Exception:
            pass


__all__ = ["app"]
