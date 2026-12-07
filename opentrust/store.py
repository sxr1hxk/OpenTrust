"""SQLite persistence with append-only evidence and parameterized SQL."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .scoring import score


def timestamp() -> str:
    return datetime.now(UTC).isoformat()


class Store:
    """SQLite repository; each operation owns and closes its connection.

    In-memory databases use a shared-cache URI and keeper connection so
    separate operations see the same database.
    """

    def __init__(self, path: str | None = None):
        requested_path = path or os.getenv("OPENTRUST_DATABASE", "./opentrust.db")
        self._uri = requested_path == ":memory:"
        self.path = (
            f"file:opentrust-{uuid4().hex}?mode=memory&cache=shared"
            if self._uri else requested_path
        )
        self._keeper = (
            sqlite3.connect(self.path, uri=True, check_same_thread=False)
            if self._uri else None
        )
        if not self._uri:
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.init()

    @contextmanager
    def connect(self):
        db = sqlite3.connect(
            self.path, timeout=10, uri=self._uri, check_same_thread=False
        )
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def close(self) -> None:
        """Release the keeper connection used by shared in-memory databases."""
        if self._keeper is not None:
            self._keeper.close()
            self._keeper = None

    def init(self) -> None:
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS indicators (
                    id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    score REAL NOT NULL DEFAULT 0, level TEXT NOT NULL DEFAULT 'low',
                    UNIQUE(type, value)
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    id INTEGER PRIMARY KEY,
                    indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
                    source TEXT NOT NULL, confidence REAL NOT NULL, tags TEXT NOT NULL,
                    reference TEXT, note TEXT, observed_at TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_indicator ON evidence(indicator_id);
                CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type);
                CREATE INDEX IF NOT EXISTS idx_indicators_updated ON indicators(updated_at DESC);
            """)

    @staticmethod
    def _evidence(db: sqlite3.Connection, indicator_id: int) -> list[dict]:
        rows = db.execute(
            "SELECT * FROM evidence WHERE indicator_id=? ORDER BY id", (indicator_id,)
        ).fetchall()
        return [dict(row) | {"tags": json.loads(row["tags"])} for row in rows]

    def _get_row(self, db: sqlite3.Connection, kind: str, value: str):
        row = db.execute(
            "SELECT * FROM indicators WHERE type=? AND value=?", (kind, value)
        ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["evidence"] = self._evidence(db, row["id"])
        item["assessment"] = score(item["evidence"])
        return item

    def upsert(self, kind, value, source, confidence, tags, reference=None, note=None):
        stamp = timestamp()
        with self.connect() as db:
            db.execute("""
                INSERT INTO indicators(type,value,created_at,updated_at) VALUES(?,?,?,?)
                ON CONFLICT(type,value) DO UPDATE SET updated_at=excluded.updated_at
            """, (kind, value, stamp, stamp))
            row = db.execute(
                "SELECT id FROM indicators WHERE type=? AND value=?", (kind, value)
            ).fetchone()
            db.execute("""
                INSERT INTO evidence(
                    indicator_id,source,confidence,tags,reference,note,observed_at,created_at
                ) VALUES(?,?,?,?,?,?,?,?)
            """, (row["id"], source, confidence, json.dumps(tags), reference, note, stamp, stamp))
            assessment = score(self._evidence(db, row["id"]))
            db.execute(
                "UPDATE indicators SET score=?,level=?,updated_at=? WHERE id=?",
                (assessment["score"], assessment["level"], stamp, row["id"]),
            )
            return self._get_row(db, kind, value)

    def get(self, kind, value):
        with self.connect() as db:
            return self._get_row(db, kind, value)

    def list(self, kind=None, limit=50):
        with self.connect() as db:
            if kind:
                rows = db.execute(
                    "SELECT * FROM indicators WHERE type=? ORDER BY updated_at DESC,id DESC LIMIT ?",
                    (kind, limit),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM indicators ORDER BY updated_at DESC,id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(row) for row in rows]

    def count(self, kind=None):
        with self.connect() as db:
            if kind:
                row = db.execute(
                    "SELECT COUNT(*) AS total FROM indicators WHERE type=?", (kind,)
                ).fetchone()
            else:
                row = db.execute("SELECT COUNT(*) AS total FROM indicators").fetchone()
            return int(row["total"])
