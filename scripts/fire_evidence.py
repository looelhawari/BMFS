"""Fire one piece of evidence into the *live* Docker cluster.

Connects directly to the Redis instance the agents are subscribed to,
publishes an HMAC-signed `EvidenceProposed` envelope, and (with --watch)
tails the audit stream until the cluster commits the resulting round.

Examples (Windows PowerShell):

    # one of the four bundled cases
    python scripts/fire_evidence.py mimikatz
    python scripts/fire_evidence.py cobalt
    python scripts/fire_evidence.py macro
    python scripts/fire_evidence.py lateral

    # custom evidence text, watch until commit
    python scripts/fire_evidence.py --content "lsass dumped via comsvcs.dll" --watch

    # arbitrary file
    python scripts/fire_evidence.py --file data/evidence/case01_memory_dump.txt --watch

    # list available bundled cases
    python scripts/fire_evidence.py --list
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

# Run-from-anywhere: add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bmafs.config import CHANNELS, CLUSTER, REDIS_URL, replica_db_path
from bmafs.consensus.messages import (
    Evidence, EvidenceProposed, parse_envelope,
)


CASES = {
    "mimikatz": {
        "artifact_type": "memory_dump",
        "file": "data/evidence/case01_memory_dump.txt",
        "fallback_content": (
            "lsass.exe accessed by suspicious process; mimikatz "
            "sekurlsa::logonpasswords pattern observed"
        ),
        "description": "LSASS credential-dumping memory snapshot",
    },
    "cobalt": {
        "artifact_type": "pcap",
        "file": "data/evidence/case02_pcap_summary.txt",
        "fallback_content": (
            "HTTPS beacon to update.contoso-microsft.com on 443/tcp, "
            "30s jitter, malleable C2 profile"
        ),
        "description": "Cobalt Strike beacon PCAP summary",
    },
    "macro": {
        "artifact_type": "file_sample",
        "file": "data/evidence/case03_file_sample.txt",
        "fallback_content": (
            "invoice_q2_2026.docm with AutoOpen macro spawning "
            "powershell -nop -w hidden -enc <base64>"
        ),
        "description": "Macro-based phishing document",
    },
    "lateral": {
        "artifact_type": "log_snippet",
        "file": "data/evidence/case04_log_snippet.txt",
        "fallback_content": (
            "EID 4624 type=10 svc_backup; EID 4663 access lsass.exe; "
            "EID 1102 audit log cleared; EID 7045 service installed"
        ),
        "description": "Lateral-movement Windows event-log snippet",
    },
}


def _load_evidence(args: argparse.Namespace) -> tuple[str, str]:
    """Returns (artifact_type, content)."""
    if args.content:
        return args.artifact_type, args.content
    if args.file:
        return args.artifact_type, Path(args.file).read_text(encoding="utf-8")
    case = CASES[args.case]
    p = Path(__file__).resolve().parent.parent / case["file"]
    if p.exists():
        return case["artifact_type"], p.read_text(encoding="utf-8")
    return case["artifact_type"], case["fallback_content"]


async def _publish(redis_url: str, msg: EvidenceProposed) -> None:
    import redis.asyncio as aioredis
    client = aioredis.from_url(redis_url, encoding="utf-8", decode_responses=True)
    try:
        n = await client.publish(CHANNELS.evidence, msg.model_dump_json())
        print(f"  published to {CHANNELS.evidence} ({n} subscriber(s) received)")
    finally:
        await client.aclose()


async def _watch_audit(redis_url: str, case_id: str, deadline_s: float) -> int:
    """Tail the audit stream until we see a Commit for our case, or timeout.

    Returns the seq number that committed (0 if never).
    """
    import redis.asyncio as aioredis
    client = aioredis.from_url(redis_url, encoding="utf-8", decode_responses=True)

    start = time.time()
    last_id = "$"   # only new entries
    committed_seqs: set[int] = set()
    print(f"  watching audit stream for case_id={case_id!r}…")
    try:
        while time.time() - start < deadline_s:
            entries = await client.xread({CHANNELS.audit: last_id},
                                         block=1500, count=50)
            if not entries:
                continue
            for _stream_name, events in entries:
                for entry_id, fields in events:
                    last_id = entry_id
                    raw = fields.get("payload")
                    if not raw:
                        continue
                    try:
                        msg = parse_envelope(raw)
                    except Exception:
                        continue
                    t = getattr(msg, "type", "")
                    if t == "pre_prepare" and msg.proposal.get("case_id") == case_id:
                        print(f"    [PRE-PREPARE] view={msg.view} seq={msg.seq} "
                              f"by {msg.sender} digest={msg.digest[:10]}…")
                    elif t == "commit":
                        committed_seqs.add(msg.seq)
                        print(f"    [COMMIT] view={msg.view} seq={msg.seq} "
                              f"by {msg.sender}")
                    elif t == "reply":
                        print(f"    [REPLY] seq={msg.seq} by {msg.sender}")
                        # Once we've seen at least quorum-many commits for the
                        # latest seq, the round is effectively finalized.
                        if len(committed_seqs) >= CLUSTER.quorum:
                            return max(committed_seqs)
        return max(committed_seqs) if committed_seqs else 0
    finally:
        await client.aclose()


def _summarize_replicas() -> None:
    """Print the latest seq + state digest of each replica's SQLite log.
    Useful even when running against the local docker bind-mount
    (`./data/replicas` is mounted into every container)."""
    import sqlite3
    print("\nReplica convergence:")
    print(f"  {'agent':<6} {'latest_seq':<11} {'rows':<5} digest_hash")
    for aid in CLUSTER.agent_ids:
        p = replica_db_path(aid)
        if not p.exists():
            print(f"  {aid:<6} {'(no file)':<11}")
            continue
        try:
            conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
            cur = conn.execute("SELECT seq, digest FROM log ORDER BY seq")
            rows = cur.fetchall()
            conn.close()
        except sqlite3.Error as e:
            print(f"  {aid:<6} ERROR {e}")
            continue
        latest = rows[-1][0] if rows else 0
        import hashlib
        h = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()[:16]
        print(f"  {aid:<6} {latest:<11} {len(rows):<5} {h}")


async def _amain(args: argparse.Namespace) -> int:
    artifact_type, content = _load_evidence(args)
    case_id = args.case_id or f"live-{int(time.time())}"
    msg = EvidenceProposed(
        sender="cli-fire-evidence",
        evidence=Evidence(
            case_id=case_id,
            artifact_type=artifact_type,
            content=content,
            metadata={"source": "fire_evidence.py", "case_alias": args.case},
        ),
    ).signed()

    print(f"\nFiring evidence:")
    print(f"  case_id       = {case_id}")
    print(f"  artifact_type = {artifact_type}")
    print(f"  redis         = {args.redis_url}")
    print(f"  payload bytes = {len(content)}")
    if args.case in CASES:
        print(f"  (case alias)  = {CASES[args.case]['description']}")
    print()

    await _publish(args.redis_url, msg)

    if args.watch:
        committed_seq = await _watch_audit(args.redis_url, case_id,
                                           deadline_s=args.timeout)
        if committed_seq:
            print(f"\n  [OK] committed at seq={committed_seq}")
        else:
            print(f"\n  [TIMEOUT] no commit observed within {args.timeout:.0f}s")

    if args.show_replicas:
        _summarize_replicas()
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Inject evidence into the live BMAFS Docker cluster.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("case", nargs="?", default="mimikatz",
                   choices=list(CASES.keys()) + ["custom"],
                   help="Bundled scenario alias (default: mimikatz)")
    p.add_argument("--list", action="store_true",
                   help="List bundled scenarios and exit")
    p.add_argument("--file", help="Path to a custom evidence text file")
    p.add_argument("--content", help="Inline evidence content (overrides --file)")
    p.add_argument("--artifact-type", default="memory_dump",
                   choices=["memory_dump", "pcap", "file_sample", "log_snippet"],
                   help="Used only for --file/--content (default: memory_dump)")
    p.add_argument("--case-id", help="Explicit case_id (default: live-<unix-ts>)")
    p.add_argument("--redis-url", default=REDIS_URL,
                   help=f"Redis URL (default: {REDIS_URL})")
    p.add_argument("--watch", "-w", action="store_true",
                   help="Tail the audit stream until commit")
    p.add_argument("--timeout", type=float, default=30.0,
                   help="Watch timeout in seconds (default: 30)")
    p.add_argument("--show-replicas", action="store_true",
                   help="After firing, print each replica's log digest")
    return p


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    if args.list:
        print("Bundled scenarios:")
        for k, v in CASES.items():
            print(f"  {k:<10}  {v['description']}")
        return 0

    return asyncio.run(_amain(args))


if __name__ == "__main__":
    sys.exit(main())
