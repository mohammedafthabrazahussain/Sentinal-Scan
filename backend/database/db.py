"""
SQLite database layer for the Web Vulnerability Scanner.

Handles schema creation and provides small helper functions used by the
rest of the backend. Kept dependency-free (stdlib sqlite3 only) so the
project has no external DB server to stand up.
"""
import sqlite3
import json
import os
from contextlib import contextmanager

DB_PATH = os.path.join(os.path.dirname(__file__), "scanner.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_cursor(commit=False):
    conn = get_connection()
    cur = conn.cursor()
    try:
        yield cur
        if commit:
            conn.commit()
    finally:
        conn.close()


def init_db():
    with db_cursor(commit=True) as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now'))
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                started_at TEXT DEFAULT (datetime('now')),
                finished_at TEXT,
                duration_seconds REAL,
                pages_crawled INTEGER DEFAULT 0,
                security_score INTEGER,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                logs TEXT DEFAULT '[]',
                summary TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                vulnerability TEXT NOT NULL,
                severity TEXT NOT NULL,
                affected_url TEXT,
                description TEXT,
                impact TEXT,
                exploitation TEXT,
                recommendation TEXT,
                owasp_ref TEXT,
                status TEXT DEFAULT 'open',
                finding_type TEXT DEFAULT 'VULNERABILITY',
                confidence TEXT DEFAULT 'High',
                category TEXT,
                evidence TEXT,
                why_this_matters TEXT,
                validation_status TEXT,
                references_links TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            )
            """
        )

    # Database migration for existing tables: check for and add new columns if they do not exist
    with db_cursor(commit=True) as cur:
        cur.execute("PRAGMA table_info(findings)")
        columns = [row["name"] for row in cur.fetchall()]
        
        new_cols = {
            "finding_type": "TEXT DEFAULT 'VULNERABILITY'",
            "confidence": "TEXT DEFAULT 'High'",
            "category": "TEXT",
            "evidence": "TEXT",
            "why_this_matters": "TEXT",
            "validation_status": "TEXT",
            "references_links": "TEXT"
        }
        for col, col_type in new_cols.items():
            if col not in columns:
                cur.execute(f"ALTER TABLE findings ADD COLUMN {col} {col_type}")


    # seed a default demo user (username: admin / password: admin123)
    from werkzeug.security import generate_password_hash

    with db_cursor(commit=True) as cur:
        cur.execute("SELECT id FROM users WHERE username = ?", ("admin",))
        if not cur.fetchone():
            cur.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("admin", generate_password_hash("admin123")),
            )


def row_to_dict(row):
    if row is None:
        return None
    return dict(row)


def rows_to_list(rows):
    return [dict(r) for r in rows]


def dumps(obj):
    return json.dumps(obj)


def loads(s, default=None):
    if not s:
        return default
    try:
        return json.loads(s)
    except (TypeError, ValueError):
        return default
