"""SQLite persistence with append-only evidence and hash-chained audit events."""
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .scoring import score


def timestamp() -> str:
    return datetime.now(UTC).isoformat()


class Store:
    """SQLite repository; each operation owns and closes its connection."""

    def __init__(self, path: str | None = None):
        requested_path = path or os.getenv("OPENTRUST_DATABASE", "./opentrust.db")
        self._uri = requested_path == ":memory:"
        self.path = (f"file:opentrust-{uuid4().hex}?mode=memory&cache=shared"
                     if self._uri else str(Path(requested_path).expanduser()))
        self._keeper = (sqlite3.connect(self.path, uri=True, check_same_thread=False)
                        if self._uri else None)
        if not self._uri:
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self.init()

    def _score(self, evidence: list[dict]) -> dict:
        trusted_sources = {
            source.strip().casefold()
            for source in os.getenv("OPENTRUST_TRUSTED_SOURCES", "").split(",")
            if source.strip()
        }
        return score(evidence, trusted_sources=trusted_sources)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10, uri=self._uri, check_same_thread=False)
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

    def ping(self) -> None:
        with self.connect() as db:
            db.execute("SELECT 1").fetchone()

    def close(self) -> None:
        if self._keeper is not None:
            self._keeper.close()
            self._keeper = None

    def init(self) -> None:
        with self.connect() as db:
            if not self._uri:
                db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 5:
                raise RuntimeError(
                    f"database schema version {version} is newer than this OpenTrust release"
                )
            if version < 1:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS indicators (
                        id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL,
                        created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                        score REAL NOT NULL DEFAULT 0, level TEXT NOT NULL DEFAULT 'low',
                        UNIQUE(type, value)
                    )
                """)
                db.execute("""
                    CREATE TABLE IF NOT EXISTS evidence (
                        id INTEGER PRIMARY KEY,
                        indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
                        source TEXT NOT NULL, confidence REAL NOT NULL, tags TEXT NOT NULL,
                        reference TEXT, note TEXT, observed_at TEXT NOT NULL, created_at TEXT NOT NULL
                    )
                """)
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_evidence_indicator ON evidence(indicator_id)"
                )
                db.execute("CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type)")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_indicators_updated ON indicators(updated_at DESC)"
                )
                db.execute("PRAGMA user_version=1")
            if version < 2:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY,
                        occurred_at TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        object_type TEXT NOT NULL,
                        object_id INTEGER NOT NULL,
                        details TEXT NOT NULL,
                        previous_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL UNIQUE
                    )
                """)
                db.execute("""
                    CREATE TRIGGER IF NOT EXISTS audit_events_no_update
                    BEFORE UPDATE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END
                """)
                db.execute("""
                    CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
                    BEFORE DELETE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END
                """)
                db.execute("PRAGMA user_version=2")
            if version < 3:
                db.execute("""
                    CREATE TRIGGER IF NOT EXISTS evidence_no_update
                    BEFORE UPDATE ON evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'evidence records are append-only');
                    END
                """)
                db.execute("""
                    CREATE TRIGGER IF NOT EXISTS evidence_no_delete
                    BEFORE DELETE ON evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'evidence records are append-only');
                    END
                """)
                db.execute("PRAGMA user_version=3")
            if version < 4:
                db.execute(
                    "ALTER TABLE evidence ADD COLUMN source_verified INTEGER NOT NULL DEFAULT 0"
                )
                db.execute("PRAGMA user_version=4")
            if version < 5:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS api_keys (
                        id INTEGER PRIMARY KEY,
                        name TEXT NOT NULL,
                        key_hash TEXT NOT NULL UNIQUE,
                        role TEXT NOT NULL CHECK(role IN ('read','write','read_write','admin','feed')),
                        source TEXT,
                        created_at TEXT NOT NULL,
                        revoked_at TEXT,
                        CHECK(
                            (role='feed' AND source IS NOT NULL)
                            OR (role!='feed' AND source IS NULL)
                        )
                    )
                """)
                db.execute("""
                    CREATE TRIGGER IF NOT EXISTS api_keys_no_update
                    BEFORE UPDATE ON api_keys
                    WHEN NEW.name IS NOT OLD.name
                      OR NEW.key_hash IS NOT OLD.key_hash
                      OR NEW.role IS NOT OLD.role
                      OR NEW.source IS NOT OLD.source
                      OR NEW.created_at IS NOT OLD.created_at
                      OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at)
                    BEGIN
                        SELECT RAISE(ABORT, 'API key records are immutable except revocation');
                    END
                """)
                db.execute("""
                    CREATE TRIGGER IF NOT EXISTS api_keys_no_delete
                    BEFORE DELETE ON api_keys
                    BEGIN
                        SELECT RAISE(ABORT, 'API key records are append-only');
                    END
                """)
                db.execute("PRAGMA user_version=5")

    @staticmethod
    def _evidence_digest(row: sqlite3.Row, include_source_verified: bool = False) -> str:
        evidence = {
            "indicator_id": row["indicator_id"],
            "source": row["source"],
            "confidence": row["confidence"],
            "tags": json.loads(row["tags"]),
            "reference": row["reference"],
            "note": row["note"],
            "observed_at": row["observed_at"],
            "created_at": row["created_at"],
        }
        if include_source_verified:
            evidence["source_verified"] = bool(row["source_verified"])
        canonical = json.dumps(
            evidence, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _event_payload(
        occurred_at: str,
        event_type: str,
        actor: str,
        object_type: str,
        object_id: int,
        details: str,
        previous_hash: str,
    ) -> str:
        return json.dumps(
            [occurred_at, event_type, actor, object_type, object_id, details, previous_hash],
            ensure_ascii=False,
            separators=(",", ":"),
        )

    @classmethod
    def _append_audit_event(
        cls,
        db: sqlite3.Connection,
        event_type: str,
        actor: str,
        object_type: str,
        object_id: int,
        details: dict,
    ) -> None:
        occurred_at = timestamp()
        details_json = json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        previous = db.execute(
            "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else "0" * 64
        payload = cls._event_payload(
            occurred_at, event_type, actor, object_type, object_id, details_json, previous_hash
        )
        event_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        db.execute(
            """INSERT INTO audit_events(
                occurred_at,event_type,actor,object_type,object_id,details,previous_hash,event_hash
            ) VALUES(?,?,?,?,?,?,?,?)""",
            (occurred_at, event_type, actor, object_type, object_id, details_json,
             previous_hash, event_hash),
        )

    def verify_audit_chain(self) -> dict:
        unbound_events = 0
        with self.connect() as db:
            rows = db.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
            previous_hash = "0" * 64
            for checked, row in enumerate(rows, start=1):
                if row["previous_hash"] != previous_hash:
                    return {
                        "valid": False,
                        "complete": False,
                        "unbound_events": unbound_events,
                        "checked": checked - 1,
                        "failed_event_id": row["id"],
                    }
                payload = self._event_payload(
                    row["occurred_at"], row["event_type"], row["actor"], row["object_type"],
                    row["object_id"], row["details"], row["previous_hash"],
                )
                expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                if row["event_hash"] != expected_hash:
                    return {
                        "valid": False,
                        "complete": False,
                        "unbound_events": unbound_events,
                        "checked": checked,
                        "failed_event_id": row["id"],
                    }
                if row["event_type"] == "indicator.evidence_added":
                    try:
                        details = json.loads(row["details"])
                    except (TypeError, json.JSONDecodeError):
                        return {
                            "valid": False,
                            "complete": False,
                            "unbound_events": unbound_events,
                            "checked": checked,
                            "failed_event_id": row["id"],
                        }
                    if (
                        not isinstance(details, dict)
                        or not {"evidence_id", "type", "value_sha256"}.issubset(details)
                        or not isinstance(details["evidence_id"], int)
                        or not isinstance(details["type"], str)
                        or not isinstance(details["value_sha256"], str)
                    ):
                        return {
                            "valid": False,
                            "complete": False,
                            "unbound_events": unbound_events,
                            "checked": checked,
                            "failed_event_id": row["id"],
                        }
                    evidence = db.execute(
                        "SELECT * FROM evidence WHERE id=?", (details["evidence_id"],)
                    ).fetchone()
                    indicator = db.execute(
                        "SELECT type,value FROM indicators WHERE id=?", (row["object_id"],)
                    ).fetchone()
                    if (
                        evidence is None
                        or indicator is None
                        or evidence["indicator_id"] != row["object_id"]
                        or indicator["type"] != details["type"]
                        or hashlib.sha256(indicator["value"].encode("utf-8")).hexdigest()
                        != details["value_sha256"]
                    ):
                        return {
                            "valid": False,
                            "complete": False,
                            "unbound_events": unbound_events,
                            "checked": checked,
                            "failed_event_id": row["id"],
                        }
                    if "evidence_sha256" in details:
                        digest_version = details.get("evidence_digest_version", 1)
                        if (
                            not isinstance(digest_version, int)
                            or digest_version not in {1, 2}
                            or not isinstance(details["evidence_sha256"], str)
                        ):
                            return {
                                "valid": False,
                                "complete": False,
                                "unbound_events": unbound_events,
                                "checked": checked,
                                "failed_event_id": row["id"],
                            }
                        if self._evidence_digest(
                            evidence, include_source_verified=digest_version >= 2
                        ) != details["evidence_sha256"]:
                            return {
                                "valid": False,
                                "complete": False,
                                "unbound_events": unbound_events,
                                "checked": checked,
                                "failed_event_id": row["id"],
                            }
                    else:
                        # Schema-v2 events predate evidence-row digests. Their event
                        # chain remains verifiable, but their evidence payload is unbound.
                        unbound_events += 1
                previous_hash = row["event_hash"]
        return {
            "valid": True,
            "complete": unbound_events == 0,
            "unbound_events": unbound_events,
            "checked": len(rows),
            "failed_event_id": None,
        }

    def has_active_api_keys(self) -> bool:
        with self.connect() as db:
            row = db.execute(
                "SELECT 1 FROM api_keys WHERE revoked_at IS NULL LIMIT 1"
            ).fetchone()
        return row is not None

    def lookup_api_key(self, secret: str) -> dict | None:
        if not secret or not secret.isascii():
            return None
        key_hash = hashlib.sha256(secret.encode("ascii")).hexdigest()
        with self.connect() as db:
            row = db.execute(
                """SELECT id,name,role,source,created_at
                FROM api_keys WHERE key_hash=? AND revoked_at IS NULL""",
                (key_hash,),
            ).fetchone()
        return dict(row) if row else None

    def create_api_key(
        self,
        name: str,
        role: str,
        source: str | None = None,
        actor: str = "unknown",
    ) -> dict:
        if role not in {"read", "write", "read_write", "admin", "feed"}:
            raise ValueError("unsupported API key role")
        if role == "feed" and not source:
            raise ValueError("feed API keys require a source ID")
        if role != "feed" and source is not None:
            raise ValueError("only feed API keys may have a source ID")
        secret = secrets.token_urlsafe(48)
        key_hash = hashlib.sha256(secret.encode("ascii")).hexdigest()
        stamp = timestamp()
        with self.connect() as db:
            cursor = db.execute(
                """INSERT INTO api_keys(name,key_hash,role,source,created_at)
                VALUES(?,?,?,?,?)""",
                (name, key_hash, role, source, stamp),
            )
            key_id = int(cursor.lastrowid)
            self._append_audit_event(
                db,
                "api_key.created",
                actor,
                "api_key",
                key_id,
                {"name": name, "role": role, "source": source},
            )
        return {
            "id": key_id,
            "name": name,
            "role": role,
            "source": source,
            "created_at": stamp,
            "api_key": secret,
        }

    def list_api_keys(self) -> list[dict]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT id,name,role,source,created_at,revoked_at
                FROM api_keys ORDER BY id DESC"""
            ).fetchall()
        return [dict(row) for row in rows]

    def revoke_api_key(self, key_id: int, actor: str = "unknown") -> bool:
        with self.connect() as db:
            row = db.execute(
                """SELECT id,name,role,source FROM api_keys
                WHERE id=? AND revoked_at IS NULL""",
                (key_id,),
            ).fetchone()
            if row is None:
                return False
            stamp = timestamp()
            db.execute("UPDATE api_keys SET revoked_at=? WHERE id=?", (stamp, key_id))
            self._append_audit_event(
                db,
                "api_key.revoked",
                actor,
                "api_key",
                key_id,
                {"name": row["name"], "role": row["role"], "source": row["source"]},
            )
        return True

    def audit_checkpoint(self) -> dict:
        with self.connect() as db:
            row = db.execute(
                "SELECT id,event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return {
            "schema_version": 5,
            "event_id": int(row["id"]) if row else 0,
            "event_hash": row["event_hash"] if row else "0" * 64,
            "integrity": self.verify_audit_chain(),
        }

    def audit_checkpoint_matches(self, event_id: int, event_hash: str) -> bool:
        if event_id == 0:
            return event_hash == "0" * 64
        with self.connect() as db:
            row = db.execute(
                "SELECT event_hash FROM audit_events WHERE id=?", (event_id,)
            ).fetchone()
        return row is not None and row["event_hash"] == event_hash

    def audit_log(self, limit: int = 100) -> dict:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        events = []
        for row in reversed(rows):
            try:
                details = json.loads(row["details"])
            except (TypeError, json.JSONDecodeError):
                details = {"_corrupt": True}
            events.append(dict(row) | {"details": details})
        return {"events": events, "integrity": self.verify_audit_chain()}

    @staticmethod
    def _evidence(db: sqlite3.Connection, indicator_id: int) -> list[dict]:
        rows = db.execute("SELECT * FROM evidence WHERE indicator_id=? ORDER BY id",
                          (indicator_id,)).fetchall()
        return [dict(row) | {"tags": json.loads(row["tags"]), "source_verified": bool(row["source_verified"])} for row in rows]

    def _get_row(self, db: sqlite3.Connection, kind: str, value: str):
        row = db.execute("SELECT * FROM indicators WHERE type=? AND value=?",
                         (kind, value)).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["evidence"] = self._evidence(db, row["id"])
        item["assessment"] = self._score(item["evidence"])
        return item

    def upsert(
        self, kind, value, source, confidence, tags, reference=None, note=None, actor="unknown",
        source_verified=False,
    ):
        stamp = timestamp()
        with self.connect() as db:
            db.execute("""INSERT INTO indicators(type,value,created_at,updated_at)
                VALUES(?,?,?,?) ON CONFLICT(type,value)
                DO UPDATE SET updated_at=excluded.updated_at""", (kind, value, stamp, stamp))
            row = db.execute("SELECT id FROM indicators WHERE type=? AND value=?",
                             (kind, value)).fetchone()
            evidence_cursor = db.execute("""INSERT INTO evidence(
                indicator_id,source,confidence,tags,reference,note,observed_at,created_at,source_verified
                ) VALUES(?,?,?,?,?,?,?,?,?)""",
                (row["id"], source, confidence, json.dumps(tags), reference, note, stamp, stamp,
                 int(source_verified)))
            assessment = self._score(self._evidence(db, row["id"]))
            db.execute("UPDATE indicators SET score=?,level=?,updated_at=? WHERE id=?",
                       (assessment["score"], assessment["level"], stamp, row["id"]))
            evidence_row = db.execute(
                "SELECT * FROM evidence WHERE id=?", (evidence_cursor.lastrowid,)
            ).fetchone()
            self._append_audit_event(
                db,
                "indicator.evidence_added",
                actor,
                "indicator",
                row["id"],
                {
                    "evidence_id": evidence_cursor.lastrowid,
                    "type": kind,
                    "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                    "evidence_sha256": self._evidence_digest(
                        evidence_row, include_source_verified=True
                    ),
                    "evidence_digest_version": 2,
                },
            )
            return self._get_row(db, kind, value)

    def get(self, kind, value):
        with self.connect() as db:
            return self._get_row(db, kind, value)

    def list(self, kind=None, limit=50):
        with self.connect() as db:
            if kind:
                rows = db.execute("""SELECT * FROM indicators WHERE type=?
                    ORDER BY updated_at DESC,id DESC LIMIT ?""", (kind, limit)).fetchall()
            else:
                rows = db.execute("""SELECT * FROM indicators
                    ORDER BY updated_at DESC,id DESC LIMIT ?""", (limit,)).fetchall()
            return [dict(row) for row in rows]

    def count(self, kind=None):
        with self.connect() as db:
            if kind:
                row = db.execute("SELECT COUNT(*) AS total FROM indicators WHERE type=?",
                                 (kind,)).fetchone()
            else:
                row = db.execute("SELECT COUNT(*) AS total FROM indicators").fetchone()
            return int(row["total"])
