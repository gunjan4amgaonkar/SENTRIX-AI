"""SQLite persistence (stdlib sqlite3). Tables: evidence, entities, incidents, matches, analysis_results."""
from __future__ import annotations
import json, os, pathlib, sqlite3, threading, datetime as dt
from . import engine as E

DB_PATH = os.environ.get("SENTINEL_DB", str(E.ROOT / "server" / "sentinel.db"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, text TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entities(id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  type TEXT NOT NULL, cls TEXT NOT NULL, value TEXT NOT NULL, confidence REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ix_entities_value ON entities(type, value);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, category TEXT NOT NULL, date TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL,
  entities_json TEXT NOT NULL, indicators_json TEXT NOT NULL, dna_json TEXT NOT NULL, origin TEXT NOT NULL CHECK(origin IN ('synthetic','analyst')), score INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS matches(id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  incident_id TEXT NOT NULL, kind TEXT NOT NULL, confidence REAL NOT NULL);
CREATE TABLE IF NOT EXISTS analysis_results(evidence_id TEXT PRIMARY KEY REFERENCES evidence(id) ON DELETE CASCADE, score INTEGER NOT NULL, severity TEXT NOT NULL,
  category TEXT NOT NULL, dna TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL);
"""

class Store:
    def __init__(self, path: str = DB_PATH):
        if path != ":memory:": pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False); self.db.row_factory = sqlite3.Row; self.lock = threading.RLock()
        self.db.execute("PRAGMA foreign_keys=ON")
        with self.lock:
            self.db.executescript(SCHEMA)
            for r in E.SEED: self._upsert_incident(r)
            self.db.commit()

    @staticmethod
    def _now() -> str: return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    def _upsert_incident(self, r: dict):
        self.db.execute("INSERT OR REPLACE INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?)", (r["id"], r["category"], r["date"], r["severity"], r["message"], json.dumps(r["entities"]),
                        json.dumps(r["indicators"]), json.dumps(r["dna"]), r.get("origin", "synthetic"), int(r.get("score", 0))))

    @staticmethod
    def _inc(row) -> dict:
        return dict(id=row["id"], category=row["category"], date=row["date"], severity=row["severity"], message=row["message"], entities=json.loads(row["entities_json"]),
                    indicators=json.loads(row["indicators_json"]), dna=json.loads(row["dna_json"]), origin=row["origin"], score=row["score"])

    def incidents(self) -> list[dict]:
        with self.lock: return [self._inc(r) for r in self.db.execute("SELECT * FROM incidents ORDER BY date, id")]

    def add_incident(self, message: str, id: str | None = None, date: str | None = None) -> dict:
        with self.lock:
            n = self.db.execute("SELECT COUNT(*) FROM incidents WHERE origin='analyst'").fetchone()[0] + 1
            rec = E.make_record(id or f"ANL-{n:04d}", message, date or dt.date.today().isoformat(), "analyst")
            self._upsert_incident(rec); self.db.commit(); return rec

    def save_analysis(self, eid: str, text: str, result: dict):
        with self.lock:
            self.db.execute("DELETE FROM evidence WHERE id=?", (eid,))
            self.db.execute("INSERT INTO evidence VALUES(?,?,?)", (eid, text, self._now()))
            for e in result.get("entities", []): self.db.execute("INSERT INTO entities(evidence_id,type,cls,value,confidence) VALUES(?,?,?,?,?)", (eid, e["type"], e["cls"], e["value"], e["confidence"]))
            for m in result.get("matches", []): self.db.execute("INSERT INTO matches(evidence_id,incident_id,kind,confidence) VALUES(?,?,?,?)", (eid, m["id"], m["kind"], m["confidence"]))
            s = result["score"]; self.db.execute("INSERT INTO analysis_results VALUES(?,?,?,?,?,?,?)", (eid, s["total"], s["severity"], result["category"]["id"], result["dna"]["code"], json.dumps(result), self._now()))
            self.db.commit()

    def save_client(self, eid: str, text: str, slim: dict):
        """Persist a browser-side analysis summary (history sync)."""
        with self.lock:
            self.db.execute("DELETE FROM evidence WHERE id=?", (eid,)); self.db.execute("INSERT INTO evidence VALUES(?,?,?)", (eid, text, self._now()))
            for e in slim.get("entities", []): self.db.execute("INSERT INTO entities(evidence_id,type,cls,value,confidence) VALUES(?,?,?,?,?)", (eid, e.get("type", ""), E.CLS.get(e.get("type", ""), ""), e.get("value", ""), 1.0))
            for m in slim.get("matches", []): self.db.execute("INSERT INTO matches(evidence_id,incident_id,kind,confidence) VALUES(?,?,?,?)", (eid, m.get("id", ""), m.get("kind", ""), float(m.get("confidence", 0))))
            self.db.execute("INSERT INTO analysis_results VALUES(?,?,?,?,?,?,?)", (eid, int(slim.get("score", 0)), str(slim.get("severity", "LOW")), str(slim.get("category", "none")), "", json.dumps(slim), self._now()))
            self.db.commit()

    def history(self, limit: int = 200) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT e.id,e.text,e.created_at,a.score,a.severity,a.category,a.dna FROM evidence e JOIN analysis_results a ON a.evidence_id=e.id ORDER BY e.created_at DESC, e.rowid DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def delete(self, eid: str | None = None) -> int:
        with self.lock:
            c = self.db.execute("DELETE FROM evidence WHERE id=?", (eid,)) if eid else self.db.execute("DELETE FROM evidence")
            self.db.commit(); return c.rowcount

    def count(self) -> int:
        with self.lock: return self.db.execute("SELECT COUNT(*) FROM analysis_results").fetchone()[0]
