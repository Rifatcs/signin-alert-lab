import csv
import sqlite3
from contextlib import closing

from signins import DB_PATH, ROOT

EMAIL_PATH = ROOT / "synthetic-email-events.csv"
EMAIL_LOOKBACK_MINUTES = 60


def load_email_events(csv_path=EMAIL_PATH, db_path=DB_PATH):
    with csv_path.open(newline="", encoding="utf-8") as source:
        events = list(csv.DictReader(source))
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS email_events (
                event_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                recipient TEXT NOT NULL,
                sender TEXT NOT NULL,
                subject TEXT NOT NULL,
                event_type TEXT NOT NULL CHECK(event_type IN ('DELIVERED', 'PHISHING_REPORTED'))
            )
        """)
        conn.executemany("""
            INSERT INTO email_events VALUES
                (:event_id, :timestamp_utc, :recipient, :sender, :subject, :event_type)
            ON CONFLICT(event_id) DO NOTHING
        """, events)
        return conn.execute("SELECT COUNT(*) FROM email_events").fetchone()[0]


def read_timeline(alert_id, db_path=DB_PATH):
    """Combine alert evidence with same-account phishing reports before the first failure."""
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            WITH evidence AS (
                SELECT s.* FROM alert_evidence e
                JOIN signins s USING (event_id)
                WHERE e.alert_id = :alert_id
            ),
            first_failure AS (
                SELECT account, MIN(timestamp_utc) AS timestamp_utc
                FROM evidence
                WHERE outcome = 'FAILURE'
                GROUP BY account
            )
            SELECT event_id, timestamp_utc, 'Sign-in' AS source, outcome AS event,
                   account, device AS detail
            FROM evidence
            UNION ALL
            SELECT m.event_id, m.timestamp_utc, 'Email', 'Phishing reported',
                   m.recipient, m.subject || ' · Sender: ' || m.sender
            FROM email_events m
            JOIN first_failure f ON m.recipient = f.account
            WHERE m.event_type = 'PHISHING_REPORTED'
              AND m.timestamp_utc >= strftime('%Y-%m-%dT%H:%M:%SZ', f.timestamp_utc, :lookback)
              AND m.timestamp_utc < f.timestamp_utc
            ORDER BY timestamp_utc, event_id
        """, {"alert_id": alert_id, "lookback": f"-{EMAIL_LOOKBACK_MINUTES} minutes"}).fetchall()
        return [dict(row) for row in rows]

