import csv
import sqlite3
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "signins.sqlite3"
CSV_PATH = ROOT / "synthetic-signins.csv"
FAILURE_THRESHOLD = 3
WINDOW = timedelta(minutes=10)
RULE_ID = "SIGNIN-01"
VERIFIED_SETUP_WINDOW = timedelta(minutes=10)

SCHEMA = """
CREATE TABLE IF NOT EXISTS signins (
    event_id TEXT PRIMARY KEY,
    timestamp_utc TEXT NOT NULL,
    account TEXT NOT NULL,
    device TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE'))
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    trigger_event_id TEXT NOT NULL REFERENCES signins(event_id),
    status TEXT NOT NULL DEFAULT 'New'
);
CREATE TABLE IF NOT EXISTS case_activity (
    activity_id INTEGER PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
    occurred_at TEXT DEFAULT CURRENT_TIMESTAMP,
    kind TEXT NOT NULL CHECK(kind IN ('created', 'status_changed', 'decision', 'note', 'imported_decision')),
    from_status TEXT,
    to_status TEXT,
    confidence TEXT,
    note TEXT
);
CREATE INDEX IF NOT EXISTS case_activity_alert ON case_activity (alert_id, activity_id);
CREATE TRIGGER IF NOT EXISTS record_alert_creation
AFTER INSERT ON alerts
BEGIN
    INSERT INTO case_activity (alert_id, kind, to_status)
    VALUES (NEW.alert_id, 'created', NEW.status);
END;
CREATE TABLE IF NOT EXISTS alert_evidence (
    alert_id TEXT NOT NULL REFERENCES alerts(alert_id),
    event_id TEXT NOT NULL REFERENCES signins(event_id),
    PRIMARY KEY (alert_id, event_id)
);
"""


def has_recent_verified_setup(event, now):
    # This optional timestamp represents an account-and-device match from an approved setup record.
    setup_timestamp = event.get("verified_setup_utc", "")
    if not setup_timestamp:
        return False
    setup = datetime.fromisoformat(setup_timestamp.replace("Z", "+00:00"))
    if setup.utcoffset() != timedelta(0):
        raise ValueError("Verified setup timestamps must be in UTC.")
    return now - VERIFIED_SETUP_WINDOW <= setup <= now


def replay(
    csv_path=CSV_PATH, db_path=DB_PATH, *, use_verified_setup=True, require_assigned_device=True,
    allow_verified_shared_step_up=True
):
    """Replay the fixture in chronological order and persist any alerts."""
    with csv_path.open(newline="", encoding="utf-8") as source:
        events = list(csv.DictReader(source))
    events.sort(key=lambda event: (event["timestamp_utc"], event["event_id"]))
    if len({event["event_id"] for event in events}) != len(events):
        raise ValueError("Each synthetic event needs a unique ID.")

    known_devices = defaultdict(set)
    recent_failures = defaultdict(deque)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SCHEMA)
        with conn:
            conn.executemany("""
                INSERT INTO signins VALUES (:event_id, :timestamp_utc, :account, :device, :outcome)
                ON CONFLICT(event_id) DO NOTHING
            """, events)
            for event in events:
                now = datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))
                account = event["account"]
                device = event["device"]
                failures = recent_failures[account]
                devices = known_devices[account]
                while failures and failures[0][0] < now - WINDOW:
                    failures.popleft()

                if event["outcome"] == "FAILURE":
                    failures.append((now, event["event_id"]))
                    continue

                matched = devices and device not in devices and len(failures) >= FAILURE_THRESHOLD
                assignment = event.get("device_assignment")
                verified_shared_step_up = (
                    allow_verified_shared_step_up and assignment == "SHARED"
                    and event.get("step_up_result") == "PHISHING_RESISTANT_VERIFIED"
                )
                setup_exception = (
                    matched and use_verified_setup
                    and (not require_assigned_device or assignment == "ASSIGNED" or verified_shared_step_up)
                    and has_recent_verified_setup(event, now)
                )
                if matched and not setup_exception:
                    trigger_id = event["event_id"]
                    alert_id = f"{RULE_ID}-{trigger_id}"
                    conn.execute("""
                        INSERT INTO alerts (alert_id, rule_id, trigger_event_id)
                        VALUES (?, ?, ?) ON CONFLICT(alert_id) DO NOTHING
                    """, (alert_id, RULE_ID, trigger_id))
                    evidence = [event_id for _, event_id in failures] + [trigger_id]
                    conn.executemany("""
                        INSERT INTO alert_evidence VALUES (?, ?)
                        ON CONFLICT(alert_id, event_id) DO NOTHING
                    """, [(alert_id, event_id) for event_id in evidence])

                devices.add(device)
                failures.clear()


def read_queue(db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        count = conn.execute("SELECT COUNT(*) FROM signins").fetchone()[0]
        rows = conn.execute("""
            SELECT a.alert_id, a.status, a.trigger_event_id,
                   s.timestamp_utc, s.account, s.device
            FROM alerts a JOIN signins s ON s.event_id = a.trigger_event_id
            ORDER BY s.timestamp_utc DESC, a.alert_id
        """).fetchall()
        return count, [dict(row) for row in rows]


def read_evidence(alert_id, db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT s.event_id, s.timestamp_utc, s.device, s.outcome
            FROM alert_evidence e JOIN signins s USING (event_id)
            WHERE e.alert_id = ?
            ORDER BY s.timestamp_utc, s.event_id
        """, (alert_id,)).fetchall()
        return [dict(row) for row in rows]

