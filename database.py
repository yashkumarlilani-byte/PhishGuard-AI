import json
import sqlite3
from pathlib import Path

DB_PATH = Path("phishguard.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                submitted_url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                indicators TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


def save_scan(result):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scans (submitted_url, verdict, risk_score, indicators)
            VALUES (?, ?, ?, ?)
            """,
            (
                result["submitted_url"],
                result["verdict"],
                int(result["risk_score"]),
                json.dumps(result.get("indicators", [])),
            ),
        )
        conn.commit()


def get_recent_scans(limit=15):
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, submitted_url, verdict, risk_score, indicators, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    scans = []
    for row in rows:
        scans.append(
            {
                "id": row["id"],
                "submitted_url": row["submitted_url"],
                "verdict": row["verdict"],
                "risk_score": row["risk_score"],
                "indicators": json.loads(row["indicators"]),
                "created_at": row["created_at"],
            }
        )
    return scans
