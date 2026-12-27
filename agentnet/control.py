"""Human stop/resume control backed by SQLite so a second terminal can halt live tasks."""

from __future__ import annotations

import sqlite3
import time
from typing import Callable

from agentnet.audit import log_event
from agentnet.crypto import normalize_id
from agentnet.registry import get_agent


def is_global_stopped(conn: sqlite3.Connection) -> bool:
    """Return True if the global kill switch is active."""
    row = conn.execute(
        "SELECT value FROM control_state WHERE key = 'global_stop'"
    ).fetchone()
    return bool(row and row["value"] == "1")


def is_agent_stopped(conn: sqlite3.Connection, agent_id: str) -> bool:
    """Return True if global stop is active or this specific agent is stopped."""
    if is_global_stopped(conn):
        return True
    row = conn.execute(
        "SELECT status FROM agents WHERE agent_id = ?",
        (normalize_id(agent_id),),
    ).fetchone()
    return bool(row and row["status"] == "stopped")


def stop_agent(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    actor: str = "human",
    reason: str = "manual stop command",
) -> dict:
    """Stop one registered agent immediately and log the decision."""
    aid = normalize_id(agent_id)
    agent = get_agent(conn, aid)
    if agent is None:
        raise ValueError(f"Unknown agent '{aid}'.")
    conn.execute(
        "UPDATE agents SET status = 'stopped' WHERE agent_id = ?",
        (aid,),
    )
    conn.commit()
    log_event(conn, actor=actor, action="agent_stopped", target=aid, reason=reason)
    return {"agent_id": aid, "status": "stopped"}


def resume_agent(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    actor: str = "human",
    reason: str = "manual resume command",
) -> dict:
    """Re-enable a stopped agent and log the decision."""
    aid = normalize_id(agent_id)
    agent = get_agent(conn, aid)
    if agent is None:
        raise ValueError(f"Unknown agent '{aid}'.")
    conn.execute(
        "UPDATE agents SET status = 'active' WHERE agent_id = ?",
        (aid,),
    )
    conn.commit()
    log_event(conn, actor=actor, action="agent_resumed", target=aid, reason=reason)
    return {"agent_id": aid, "status": "active"}


def stop_all(
    conn: sqlite3.Connection,
    *,
    actor: str = "human",
    reason: str = "global stop command",
) -> dict:
    """Activate global stop and mark all agents stopped."""
    now = round(time.time(), 6)
    conn.execute(
        """
        INSERT INTO control_state (key, value, updated_at)
        VALUES ('global_stop', '1', ?)
        ON CONFLICT(key) DO UPDATE SET value = '1', updated_at = excluded.updated_at
        """,
        (now,),
    )
    conn.execute("UPDATE agents SET status = 'stopped'")
    conn.commit()
    log_event(conn, actor=actor, action="global_stopped", target="all", reason=reason, timestamp=now)
    return {"global_stop": True}


def resume_all(
    conn: sqlite3.Connection,
    *,
    actor: str = "human",
    reason: str = "global resume command",
) -> dict:
    """Clear global stop and mark all agents active."""
    now = round(time.time(), 6)
    conn.execute(
        """
        INSERT INTO control_state (key, value, updated_at)
        VALUES ('global_stop', '0', ?)
        ON CONFLICT(key) DO UPDATE SET value = '0', updated_at = excluded.updated_at
        """,
        (now,),
    )
    conn.execute("UPDATE agents SET status = 'active'")
    conn.commit()
    log_event(conn, actor=actor, action="global_resumed", target="all", reason=reason, timestamp=now)
    return {"global_stop": False}


def make_stop_checker(
    conn: sqlite3.Connection,
    active_agent_ids: Callable[[], list[str]] | None = None,
) -> Callable[[], bool]:
    """Build a callback that polls SQLite for global stop or any stopped active agent."""

    def _should_stop() -> bool:
        if is_global_stopped(conn):
            return True
        if active_agent_ids is not None:
            ids = active_agent_ids()
            if ids:
                placeholders = ",".join("?" for _ in ids)
                row = conn.execute(
                    f"SELECT 1 FROM agents WHERE agent_id IN ({placeholders}) AND status = 'stopped' LIMIT 1",
                    ids,
                ).fetchone()
                if row is not None:
                    return True
        return False

    return _should_stop
