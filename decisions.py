import sqlite3
from contextlib import closing

from signins import DB_PATH

STATUSES = ("Investigating", "Closed as benign", "Escalated")
CONFIDENCE_LEVELS = ("Low", "Medium", "High")

SCHEMA = """
CREATE TABLE IF NOT EXISTS case_decisions (
    alert_id TEXT PRIMARY KEY REFERENCES alerts(alert_id),
    confidence TEXT NOT NULL CHECK(confidence IN ('Low', 'Medium', 'High')),
    reasoning TEXT NOT NULL CHECK(length(trim(reasoning)) > 0),
    updated_at TEXT NOT NULL
)
"""


def initialize_decisions(db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(SCHEMA)


def read_decision(alert_id, db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("""
            SELECT a.status, d.confidence, d.reasoning, d.updated_at
            FROM alerts a JOIN case_decisions d USING (alert_id)
            WHERE a.alert_id = ?
        """, (alert_id,)).fetchone()
        return dict(row) if row else None


def save_decision(alert_id, status, confidence, reasoning, db_path=DB_PATH):
    reasoning = reasoning.strip()
    if status not in STATUSES or confidence not in CONFIDENCE_LEVELS or not reasoning:
        raise ValueError("Choose a status and confidence level, and enter your reasoning.")

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        with conn:
            updated = conn.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ?", (status, alert_id)
            )
            if updated.rowcount != 1:
                raise ValueError("This alert is no longer available.")
            conn.execute("""
                INSERT INTO case_decisions (alert_id, confidence, reasoning, updated_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(alert_id) DO UPDATE SET
                    confidence = excluded.confidence,
                    reasoning = excluded.reasoning,
                    updated_at = excluded.updated_at
            """, (alert_id, confidence, reasoning))

