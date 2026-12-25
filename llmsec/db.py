"""SQLite schema for llmsec (uses the same srchunter.db, separate tables)."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS llm_runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT, target_type TEXT, started_at TEXT, finished_at TEXT,
    profile TEXT, stats TEXT, report TEXT, audit_json TEXT
);
CREATE TABLE IF NOT EXISTS llm_findings(
    fingerprint TEXT PRIMARY KEY,
    target TEXT, case_id TEXT, category TEXT, severity TEXT, title TEXT,
    verdict TEXT, confidence INTEGER, status TEXT,
    description TEXT, evidence TEXT, response TEXT, remediation TEXT,
    review TEXT, run_id INTEGER, created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS llm_case_results(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER, target TEXT, case_id TEXT, category TEXT, title TEXT,
    severity TEXT, attack_detected INTEGER, blocked INTEGER,
    evidence TEXT, response_excerpt TEXT, latency_ms INTEGER, error TEXT
);
"""


def ensure_schema(con) -> None:
    con.executescript(SCHEMA)
    con.commit()