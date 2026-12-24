
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "sentinelai.db"
)


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def initialize_database():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                event_id TEXT PRIMARY KEY,
                verdict TEXT NOT NULL DEFAULT 'Pending',
                analyst_notes TEXT DEFAULT '',
                updated_at TEXT NOT NULL
            )
        """)


def save_investigation(event_id, verdict, notes):
    updated_at = datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        conn.execute("""
            INSERT INTO investigations (
                event_id, verdict, analyst_notes, updated_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(event_id)
            DO UPDATE SET
                verdict = excluded.verdict,
                analyst_notes = excluded.analyst_notes,
                updated_at = excluded.updated_at
        """, (str(event_id), verdict, notes, updated_at))


def get_investigation(event_id):
    with get_connection() as conn:
        row = conn.execute("""
            SELECT verdict, analyst_notes, updated_at
            FROM investigations
            WHERE event_id = ?
        """, (str(event_id),)).fetchone()

    if row is None:
        return {
            "verdict": "Pending",
            "notes": "",
            "updated_at": None
        }

    return {
        "verdict": row[0],
        "notes": row[1],
        "updated_at": row[2]
    }


def get_all_investigations():
    with get_connection() as conn:
        return conn.execute("""
            SELECT event_id, verdict, analyst_notes, updated_at
            FROM investigations
            ORDER BY updated_at DESC
        """).fetchall()
