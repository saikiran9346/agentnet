"""Agent profile registry (no private keys stored in the database)."""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from agentnet.audit import log_event

STARTING_REPUTATION = 30.0
VALID_STATUSES = ("active", "stopped")


def _row_to_agent(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "agent_id": row["agent_id"],
        "owner": row["owner"],
        "role": row["role"],
        "skills": json.loads(row["skills_json"]),
        "permissions": json.loads(row["permissions_json"]),
        "public_key_b64": row["public_key_b64"],
        "reputation": float(row["reputation"]),
        "status": row["status"],
        "created_at": float(row["created_at"]),
    }


def _clean_tags(values: list[str] | tuple[str, ...] | set[str]) -> list[str]:
    return sorted({str(v).strip().lower() for v in values if str(v).strip()})


def register_agent(
    conn: sqlite3.Connection,
    *,
    agent_id: str,
    owner: str,
    role: str,
    skills: list[str] | tuple[str, ...] | set[str],
    permissions: list[str] | tuple[str, ...] | set[str],
    public_key_b64: str,
    reputation: float = STARTING_REPUTATION,
) -> dict[str, Any]:
    """Register a new agent profile and log the action."""
    agent_id = agent_id.strip()
    owner = owner.strip()
    role = role.strip().lower()
    if not agent_id or not owner or not role or not public_key_b64.strip():
        raise ValueError("agent_id, owner, role, and public_key_b64 are required.")

    clean_skills = _clean_tags(skills)
    clean_perms = _clean_tags(permissions)
    now = round(time.time(), 6)

    try:
        conn.execute(
            """
            INSERT INTO agents
                (agent_id, owner, role, skills_json, permissions_json,
                 public_key_b64, reputation, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)
            """,
            (
                agent_id,
                owner,
                role,
                json.dumps(clean_skills),
                json.dumps(clean_perms),
                public_key_b64.strip(),
                float(reputation),
                now,
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"Agent '{agent_id}' is already registered.") from exc

    log_event(
        conn,
        actor="registry",
        action="register_agent",
        target=agent_id,
        reason=f"registered {role} owned by {owner}",
        details={"skills": clean_skills, "permissions": clean_perms, "reputation": float(reputation)},
        timestamp=now,
    )
    agent = get_agent(conn, agent_id)
    assert agent is not None
    return agent


def get_agent(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any] | None:
    """Fetch one agent profile by id, or None if missing."""
    row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    return _row_to_agent(row) if row else None


def list_agents(
    conn: sqlite3.Connection,
    *,
    role: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """List agent profiles with optional role and status filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if role is not None:
        clauses.append("role = ?")
        params.append(role.strip().lower())
    if status is not None:
        clauses.append("status = ?")
        params.append(status.strip().lower())

    sql = "SELECT * FROM agents"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY reputation DESC, agent_id ASC"
    return [_row_to_agent(r) for r in conn.execute(sql, params).fetchall()]


def has_permission(agent: dict[str, Any], permission: str) -> bool:
    """Return True if the agent profile grants the requested permission."""
    return permission.strip().lower() in agent.get("permissions", [])
