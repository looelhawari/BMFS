"""Per-replica append-only case log backed by SQLite.

This is the on-disk side of the Replicated State Machine. Each agent owns
its own SQLite file under `data/replicas/caselog_<agent_id>.sqlite`. Two
honest agents that have committed the same set of sequence numbers MUST
have byte-identical log contents (up to wall-clock `committed_at`, which
we exclude from the determinism hash).

The log is intentionally simple: append-only, no in-place updates, no
transactions across rows. Recovery on restart is `replay()`-then-resume.
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..consensus.messages import canonical_digest


@dataclass(frozen=True)
class LogEntry:
    seq: int
    view: int
    digest: str
    evidence: dict[str, Any]
    proposal: dict[str, Any]
    committed_at: float

    def to_row(self) -> tuple:
        return (
            self.seq, self.view, self.digest,
            json.dumps(self.evidence, sort_keys=True),
            json.dumps(self.proposal, sort_keys=True),
            self.committed_at,
        )

    @classmethod
    def from_row(cls, row: tuple) -> "LogEntry":
        return cls(
            seq=row[0], view=row[1], digest=row[2],
            evidence=json.loads(row[3]),
            proposal=json.loads(row[4]),
            committed_at=row[5],
        )


class CaseLog:
    """Thin SQLite wrapper. Single-writer (the agent itself); concurrent
    readers (e.g. the dashboard) use a fresh connection."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS log (
        seq           INTEGER PRIMARY KEY,
        view          INTEGER NOT NULL,
        digest        TEXT    NOT NULL,
        evidence_json TEXT    NOT NULL,
        proposal_json TEXT    NOT NULL,
        committed_at  REAL    NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_log_view ON log(view);
    """

    def __init__(self, db_path: str | Path) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False is fine: we never share connections; readers
        # open their own. WAL gives us reader/writer concurrency.
        self.conn = sqlite3.connect(str(self.path), isolation_level=None,
                                    check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(self.SCHEMA)

    # --------------------------------------------------------------------- #
    # Writes
    # --------------------------------------------------------------------- #
    def append(self, *, seq: int, view: int, digest: str,
               evidence: dict, proposal: dict,
               committed_at: float | None = None) -> LogEntry:
        if committed_at is None:
            committed_at = time.time()
        entry = LogEntry(seq, view, digest, evidence, proposal, committed_at)
        self.conn.execute(
            "INSERT INTO log VALUES (?, ?, ?, ?, ?, ?)",
            entry.to_row(),
        )
        return entry

    def truncate_after(self, seq: int) -> None:
        """Discard entries strictly greater than `seq`. Used by view-change
        recovery when an aborted proposal made it onto disk somewhere."""
        self.conn.execute("DELETE FROM log WHERE seq > ?", (seq,))

    # --------------------------------------------------------------------- #
    # Reads
    # --------------------------------------------------------------------- #
    def latest_seq(self) -> int:
        cur = self.conn.execute("SELECT COALESCE(MAX(seq), 0) FROM log")
        return cur.fetchone()[0]

    def get(self, seq: int) -> LogEntry | None:
        cur = self.conn.execute("SELECT * FROM log WHERE seq = ?", (seq,))
        row = cur.fetchone()
        return LogEntry.from_row(row) if row else None

    def has(self, seq: int) -> bool:
        cur = self.conn.execute("SELECT 1 FROM log WHERE seq = ?", (seq,))
        return cur.fetchone() is not None

    def replay(self) -> list[LogEntry]:
        cur = self.conn.execute("SELECT * FROM log ORDER BY seq ASC")
        return [LogEntry.from_row(r) for r in cur.fetchall()]

    def all_digests(self) -> list[tuple[int, str]]:
        cur = self.conn.execute("SELECT seq, digest FROM log ORDER BY seq ASC")
        return list(cur.fetchall())

    def determinism_hash(self) -> str:
        """Hash the (seq, digest) sequence — independent of wall-clock fields.
        Two honest replicas MUST produce the same hash after the same commits."""
        return canonical_digest([list(t) for t in self.all_digests()])

    def close(self) -> None:
        self.conn.close()
