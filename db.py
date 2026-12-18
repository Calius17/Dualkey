"""SQLite helpers: one connection per request and the schema."""

import sqlite3

from flask import current_app, g

# All tables from AGENTS.md. "IF NOT EXISTS" makes init_db() safe to re-run.
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('initiator', 'approver', 'admin')),
    totp_secret   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transfers (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    initiator_id       INTEGER NOT NULL REFERENCES users(id),
    amount             REAL NOT NULL,
    recipient          TEXT NOT NULL,
    note               TEXT,
    status             TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'executed')),
    risk_score         REAL,
    flagged            INTEGER NOT NULL DEFAULT 0,
    flag_reason        TEXT,
    callback_confirmed INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id INTEGER NOT NULL REFERENCES transfers(id),
    approver_id INTEGER NOT NULL REFERENCES users(id),
    created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (transfer_id, approver_id)
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce   TEXT PRIMARY KEY,
    used_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor      TEXT,
    action     TEXT NOT NULL,
    details    TEXT,
    prev_hash  TEXT,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS known_recipients (
    name TEXT PRIMARY KEY
);

-- Kill switch is off by default ("0"); INSERT OR IGNORE keeps any existing value.
INSERT OR IGNORE INTO settings (key, value) VALUES ('frozen', '0');
"""


def get_db():
    """Return the request-scoped connection, opening it on first use."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(exception=None):
    """Close the request-scoped connection (registered as a teardown)."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    """Create every table if it does not exist yet."""
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()


def is_frozen():
    """True when the admin kill switch is engaged (missing row = not frozen)."""
    row = get_db().execute(
        "SELECT value FROM settings WHERE key = 'frozen'"
    ).fetchone()
    return row is not None and row["value"] == "1"


def set_frozen(frozen):
    """Store the kill switch as "1" (frozen) or "0" (normal)."""
    conn = get_db()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES ('frozen', ?)"
        " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        ("1" if frozen else "0",),
    )
    conn.commit()
