"""SQLite persistence with append-only evidence and parameterized SQL."""
import json,os,sqlite3
from datetime import datetime,timezone
from pathlib import Path
from .scoring import score

def timestamp(): return datetime.now(timezone.utc).isoformat()

class Store:
    def __init__(self,path=None):
        self.path=path or os.getenv("OPENTRUST_DATABASE","./opentrust.db")
        if self.path!=":memory:": Path(self.path).expanduser().resolve().parent.mkdir(parents=True,exist_ok=True)
        self.init()
    def connect(self):
        db=sqlite3.connect(self.path,timeout=10); db.row_factory=sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON"); return db
    def init(self):
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS indicators(id INTEGER PRIMARY KEY,type TEXT NOT NULL,value TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,score REAL NOT NULL DEFAULT 0,level TEXT NOT NULL DEFAULT 'low',UNIQUE(type,value));
            CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY,indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,source TEXT NOT NULL,confidence REAL NOT NULL,tags TEXT NOT NULL,reference TEXT,note TEXT,observed_at TEXT NOT NULL,created_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_evidence_indicator ON evidence(indicator_id);
            CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type);
            """)
    def evidence(self,db,iid):
        rows=db.execute("SELECT * FROM evidence WHERE indicator_id=? ORDER BY id",(iid,)).fetchall()
        return [dict(r)|{"tags":json.loads(r["tags"])} for r in rows]
    def get_row(self,db,kind,value):
        row=db.execute("SELECT * FROM indicators WHERE type=? AND value=?",(kind,value)).fetchone()
        if not row: return None
        item=dict(row); item["evidence"]=self.evidence(db,row["id"])
        item["assessment"]=score(item["evidence"]); return item
    def upsert(self,kind,value,source,confidence,tags,reference=None,note=None):
        stamp=timestamp()
        with self.connect() as db:
            db.execute("INSERT INTO indicators(type,value,created_at,updated_at) VALUES(?,?,?,?) ON CONFLICT(type,value) DO UPDATE SET updated_at=excluded.updated_at",(kind,value,stamp,stamp))
            row=db.execute("SELECT id FROM indicators WHERE type=? AND value=?",(kind,value)).fetchone()
            db.execute("INSERT INTO evidence(indicator_id,source,confidence,tags,reference,note,observed_at,created_at) VALUES(?,?,?,?,?,?,?,?)",(row["id"],source,confidence,json.dumps(tags),reference,note,stamp,stamp))
            result=score(self.evidence(db,row["id"]))
            db.execute("UPDATE indicators SET score=?,level=?,updated_at=? WHERE id=?",(result["score"],result["level"],stamp,row["id"]))
            return self.get_row(db,kind,value)
    def get(self,kind,value):
        with self.connect() as db: return self.get_row(db,kind,value)
    def list(self,kind=None,limit=50):
        with self.connect() as db:
            if kind: rows=db.execute("SELECT * FROM indicators WHERE type=? ORDER BY updated_at DESC LIMIT ?",(kind,limit)).fetchall()
            else: rows=db.execute("SELECT * FROM indicators ORDER BY updated_at DESC LIMIT ?",(limit,)).fetchall()
            return [dict(r) for r in rows]
