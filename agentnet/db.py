"""SQLite schema and connection helpers."""

from __future__ import annotations

import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path("agentnet.db")


def connect(db_path: str | Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with row dicts, foreign keys, and WAL concurrency."""
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 3000;")
    if str(db_path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create core tables if they do not exist yet."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS owners (
            owner_id       TEXT PRIMARY KEY,
            public_key_b64 TEXT NOT NULL,
            created_at     REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS agents (
            agent_id         TEXT PRIMARY KEY,
            owner            TEXT NOT NULL,
            role             TEXT NOT NULL,
            skills_json      TEXT NOT NULL,
            permissions_json TEXT NOT NULL,
            public_key_b64   TEXT NOT NULL,
            reputation       REAL NOT NULL,
            status           TEXT NOT NULL DEFAULT 'active',
            created_at       REAL NOT NULL,
            FOREIGN KEY (owner) REFERENCES owners(owner_id)
        );

        CREATE TABLE IF NOT EXISTS used_nonces (
            namespace   TEXT NOT NULL DEFAULT 'agent',
            sender_id   TEXT NOT NULL,
            nonce       TEXT NOT NULL,
            seen_at     REAL NOT NULL,
            PRIMARY KEY (namespace, sender_id, nonce)
        );

        CREATE TABLE IF NOT EXISTS sessions (
            session_id  TEXT PRIMARY KEY,
            agent_id    TEXT NOT NULL,
            challenge   TEXT NOT NULL,
            verified    INTEGER NOT NULL DEFAULT 0,
            created_at  REAL NOT NULL,
            expires_at  REAL NOT NULL,
            FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp    REAL NOT NULL,
            actor        TEXT NOT NULL,
            action       TEXT NOT NULL,
            target       TEXT NOT NULL DEFAULT '',
            reason       TEXT NOT NULL DEFAULT '',
            details_json TEXT NOT NULL DEFAULT '{}',
            prev_hash    TEXT NOT NULL,
            entry_hash   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS control_state (
            key        TEXT PRIMARY KEY,
            value      TEXT NOT NULL,
            updated_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tasks (
            task_id            TEXT PRIMARY KEY,
            name               TEXT NOT NULL,
            planner_id         TEXT NOT NULL,
            coder_id           TEXT NOT NULL,
            tester_id          TEXT NOT NULL,
            rejected_tester_id TEXT,
            status             TEXT NOT NULL,
            attempts           INTEGER NOT NULL DEFAULT 0,
            tester_valid       INTEGER NOT NULL DEFAULT 0,
            passed_hidden      INTEGER NOT NULL DEFAULT 0,
            reputation_applied INTEGER NOT NULL DEFAULT 0,
            hidden_seed        INTEGER,
            planner_spec       TEXT NOT NULL DEFAULT '',
            submitted_code     TEXT NOT NULL DEFAULT '',
            hidden_failures_json TEXT NOT NULL DEFAULT '[]',
            summary            TEXT NOT NULL DEFAULT '',
            created_at         REAL NOT NULL,
            completed_at       REAL,
            FOREIGN KEY (planner_id) REFERENCES agents(agent_id),
            FOREIGN KEY (coder_id)   REFERENCES agents(agent_id),
            FOREIGN KEY (tester_id)  REFERENCES agents(agent_id)
        );

        CREATE TABLE IF NOT EXISTS reviews (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id     TEXT NOT NULL,
            reviewer_id TEXT NOT NULL,
            reviewee_id TEXT NOT NULL,
            rating      INTEGER NOT NULL,
            comment     TEXT NOT NULL DEFAULT '',
            applied     INTEGER NOT NULL,
            delta       REAL NOT NULL,
            reason      TEXT NOT NULL,
            created_at  REAL NOT NULL,
            UNIQUE (task_id, reviewer_id, reviewee_id),
            FOREIGN KEY (task_id)     REFERENCES tasks(task_id),
            FOREIGN KEY (reviewer_id) REFERENCES agents(agent_id),
            FOREIGN KEY (reviewee_id) REFERENCES agents(agent_id)
        );

        CREATE TABLE IF NOT EXISTS owner_pair_credits (
            owner_a      TEXT NOT NULL,
            owner_b      TEXT NOT NULL,
            credit_count INTEGER NOT NULL DEFAULT 0,
            neg_count    INTEGER NOT NULL DEFAULT 0,
            points_given REAL NOT NULL DEFAULT 0.0,
            PRIMARY KEY (owner_a, owner_b)
        );
        """
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO control_state (key, value, updated_at)
        VALUES ('global_stop', '0', strftime('%s', 'now'))
        """
    )
    conn.commit()
