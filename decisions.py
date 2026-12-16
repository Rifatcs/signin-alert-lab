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
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(SCHEMA)
        conn.execute("""
            INSERT INTO case_activity (alert_id, occurred_at, kind, to_status)
            SELECT a.alert_id, NULL, 'created', 'New'
            FROM alerts a
            WHERE NOT EXISTS (
                SELECT 1 FROM case_activity h WHERE h.alert_id = a.alert_id AND h.kind = 'created'
            )
        """)
        conn.execute("""
            INSERT INTO case_activity (alert_id, occurred_at, kind, to_status, confidence, note)
            SELECT a.alert_id, d.updated_at, 'imported_decision', a.status, d.confidence, d.reasoning
            FROM alerts a JOIN case_decisions d USING (alert_id)
            WHERE NOT EXISTS (
                SELECT 1 FROM case_activity h WHERE h.alert_id = a.alert_id
                AND h.kind IN ('status_changed', 'decision', 'imported_decision')
            )
        """)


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
            conn.execute("BEGIN IMMEDIATE")
            alert = conn.execute("SELECT status FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if alert is None:
                raise ValueError("This alert is no longer available.")
            previous_status = alert[0]
            conn.execute("UPDATE alerts SET status = ? WHERE alert_id = ?", (status, alert_id))
            conn.execute("""
                INSERT INTO case_decisions (alert_id, confidence, reasoning, updated_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(alert_id) DO UPDATE SET
                    confidence = excluded.confidence,
                    reasoning = excluded.reasoning,
                    updated_at = excluded.updated_at
            """, (alert_id, confidence, reasoning))


            kind = "status_changed" if previous_status != status else "decision"
            conn.execute("""
                INSERT INTO case_activity
                    (alert_id, kind, from_status, to_status, confidence, note)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (alert_id, kind, previous_status, status, confidence, reasoning))


def add_note(alert_id, note, db_path=DB_PATH):
    note = note.strip()
    if not note:
        raise ValueError("Enter a note before saving.")
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        saved = conn.execute("""
            INSERT INTO case_activity (alert_id, kind, note)
            SELECT alert_id, 'note', ? FROM alerts WHERE alert_id = ?
        """, (note, alert_id))
        if saved.rowcount != 1:
            raise ValueError("This alert is no longer available.")


def read_activity(alert_id, db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT occurred_at, kind, from_status, to_status, confidence, note
            FROM case_activity
            WHERE alert_id = ?
            ORDER BY activity_id
        """, (alert_id,)).fetchall()
        return [dict(row) for row in rows]
