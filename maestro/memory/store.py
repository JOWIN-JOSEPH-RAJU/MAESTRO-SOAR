"""SQLite Shared Incident Memory and Audit Store for MAESTRO."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    source_path TEXT NOT NULL,
    source_type TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    counts_json TEXT NOT NULL,
    error TEXT
);

CREATE TABLE IF NOT EXISTS events (
    record_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    source_path TEXT NOT NULL,
    received_at TEXT NOT NULL,
    event_time_ms INTEGER,
    src_ip TEXT,
    http_method TEXT,
    url_path TEXT,
    status_code INTEGER,
    user_agent TEXT,
    severity_id INTEGER DEFAULT 0,
    outcome TEXT NOT NULL,
    anomalies_json TEXT NOT NULL DEFAULT '[]',
    raw TEXT NOT NULL,
    ocsf_json TEXT,
    errors_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_events_run_ip_time
    ON events(run_id, src_ip, event_time_ms);

CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    window_start_ms INTEGER NOT NULL,
    window_end_ms INTEGER NOT NULL,
    event_count INTEGER NOT NULL,
    severity TEXT NOT NULL,
    risk_score REAL NOT NULL,
    is_internal INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'new',
    signals_json TEXT NOT NULL DEFAULT '[]',
    features_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_cases_run_score
    ON cases(run_id, risk_score DESC);

CREATE TABLE IF NOT EXISTS case_events (
    case_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    PRIMARY KEY (case_id, record_id),
    FOREIGN KEY (case_id) REFERENCES cases(case_id),
    FOREIGN KEY (record_id) REFERENCES events(record_id)
);

CREATE TABLE IF NOT EXISTS slm_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    model_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    finding TEXT NOT NULL,
    label TEXT,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    uncertainty TEXT,
    raw_output_json TEXT NOT NULL,
    latency_ms REAL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS orchestrator_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model_name TEXT NOT NULL,
    hypothesis TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    target_type TEXT,
    target_value TEXT,
    confidence REAL NOT NULL,
    rationale TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    rag_refs_json TEXT NOT NULL DEFAULT '[]',
    retrieval_gaps_json TEXT NOT NULL DEFAULT '[]',
    latency_ms REAL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS policy_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    decision_id INTEGER,
    verdict TEXT NOT NULL,
    reasons_json TEXT NOT NULL DEFAULT '[]',
    analyst_action TEXT,
    analyst_notes TEXT,
    revised_action_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS soar_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    status TEXT NOT NULL,
    outcome_message TEXT NOT NULL,
    executed_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS enforcement_state (
    entity_type TEXT NOT NULL,
    entity_value TEXT NOT NULL,
    action_type TEXT NOT NULL,
    status TEXT NOT NULL,
    case_id TEXT,
    reason TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (entity_type, entity_value, action_type)
);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class IncidentMemoryStore:
    """Persistent SQLite store backing MAESTRO's shared memory and audit log."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "IncidentMemoryStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # --- Runs & events ---

    def start_run(self, run_id: str, source_path: str, source_type: str) -> None:
        self.conn.execute(
            """
            INSERT INTO runs (run_id, source_path, source_type, status, started_at, counts_json)
            VALUES (?, ?, ?, 'running', ?, '{}')
            """,
            (run_id, str(source_path), source_type, utc_now()),
        )
        self.conn.commit()

    def finish_run(self, run_id: str, status: str, counts: dict, error: str | None = None) -> None:
        self.conn.execute(
            """
            UPDATE runs
            SET status = ?, finished_at = ?, counts_json = ?, error = ?
            WHERE run_id = ?
            """,
            (status, utc_now(), json.dumps(counts), error, run_id),
        )
        self.conn.commit()

    def insert_events_batch(self, rows: list[tuple]) -> None:
        if not rows:
            return
        self.conn.executemany(
            """
            INSERT INTO events (
                record_id, run_id, line_number, source_path, received_at,
                event_time_ms, src_ip, http_method, url_path, status_code,
                user_agent, severity_id, outcome, anomalies_json, raw,
                ocsf_json, errors_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self.conn.commit()

    def fetch_valid_events(self, run_id: str) -> list[dict]:
        cursor = self.conn.execute(
            """
            SELECT record_id, event_time_ms, src_ip, http_method, url_path,
                   status_code, user_agent, severity_id, anomalies_json, raw, ocsf_json
            FROM events
            WHERE run_id = ? AND outcome = 'valid' AND src_ip IS NOT NULL
            ORDER BY src_ip, event_time_ms, line_number
            """,
            (run_id,),
        )
        items = []
        for row in cursor.fetchall():
            item = dict(row)
            item["anomalies"] = json.loads(item.pop("anomalies_json") or "[]")
            items.append(item)
        return items

    # --- Cases ---

    def save_case(self, case: dict, record_ids: list[str]) -> None:
        now = utc_now()
        self.conn.execute(
            """
            INSERT OR REPLACE INTO cases (
                case_id, run_id, src_ip, window_start_ms, window_end_ms,
                event_count, severity, risk_score, is_internal, status,
                signals_json, features_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case["case_id"],
                case["run_id"],
                case["src_ip"],
                case["window_start_ms"],
                case["window_end_ms"],
                case["event_count"],
                case["severity"],
                case["risk_score"],
                1 if case.get("is_internal") else 0,
                case.get("status", "new"),
                json.dumps(case["signals"]),
                json.dumps(case["features"]),
                now,
                now,
            ),
        )
        self.conn.executemany(
            "INSERT OR IGNORE INTO case_events (case_id, record_id) VALUES (?, ?)",
            [(case["case_id"], rid) for rid in record_ids],
        )

    def commit(self) -> None:
        self.conn.commit()

    def list_cases(self, run_id: str | None = None, min_risk: float = 0.0, limit: int = 50) -> list[dict]:
        query = "SELECT * FROM cases WHERE risk_score >= ?"
        params: list = [min_risk]
        if run_id:
            query += " AND run_id = ?"
            params.append(run_id)
        query += " ORDER BY risk_score DESC, event_count DESC LIMIT ?"
        params.append(limit)
        rows = self.conn.execute(query, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["is_internal"] = bool(item["is_internal"])
            item["signals"] = json.loads(item.pop("signals_json") or "[]")
            item["features"] = json.loads(item.pop("features_json") or "{}")
            out.append(item)
        return out

    def get_case_context(self, case_id: str) -> dict | None:
        """Read full case context (evidence, SLM findings, decisions, policy, actions)."""
        row = self.conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            return None
        case = dict(row)
        case["is_internal"] = bool(case["is_internal"])
        case["signals"] = json.loads(case.pop("signals_json") or "[]")
        case["features"] = json.loads(case.pop("features_json") or "{}")
        case["slm_findings"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM slm_findings WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall()
        ]
        case["decisions"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM orchestrator_decisions WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall()
        ]
        case["policy_checks"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM policy_checks WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall()
        ]
        case["soar_actions"] = [
            dict(r)
            for r in self.conn.execute(
                "SELECT * FROM soar_actions WHERE case_id = ? ORDER BY id", (case_id,)
            ).fetchall()
        ]
        return case
