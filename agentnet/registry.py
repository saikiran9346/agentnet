"""Owner enrollment and agent profile registry (no private keys stored in SQLite)."""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from agentnet.audit import log_event
from agentnet.crypto import (
    generate_keypair,
    normalize_id,
    sign_owner_authorization,
    verify_owner_authorization,
)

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


def enroll_owner(
    conn: sqlite3.Connection,
    *,
    owner_id: str,
    public_key_b64: str,
) -> dict[str, Any]:
    """Operator-only action: enroll an owner's Ed25519 public key (case-insensitive ID)."""
    owner_id = normalize_id(owner_id)
    public_key_b64 = public_key_b64.strip()
    if not owner_id or not public_key_b64:
        raise ValueError("owner_id and public_key_b64 are required.")

    now = round(time.time(), 6)
    try:
        conn.execute(
            "INSERT INTO owners (owner_id, public_key_b64, created_at) VALUES (?, ?, ?)",
            (owner_id, public_key_b64, now),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"Owner '{owner_id}' is already enrolled.") from exc

    log_event(
        conn,
        actor="operator",
        action="enroll_owner",
        target=owner_id,
        reason="operator enrolled owner public key",
        timestamp=now,
    )
    return {"owner_id": owner_id, "public_key_b64": public_key_b64, "created_at": now}


def get_owner(conn: sqlite3.Connection, owner_id: str) -> dict[str, Any] | None:
    """Fetch one enrolled owner record (case-insensitive), or None."""
    row = conn.execute("SELECT * FROM owners WHERE owner_id = ?", (normalize_id(owner_id),)).fetchone()
    if row is None:
        return None
    return {
        "owner_id": row["owner_id"],
        "public_key_b64": row["public_key_b64"],
        "created_at": float(row["created_at"]),
    }


def list_owners(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """List enrolled owners."""
    rows = conn.execute("SELECT * FROM owners ORDER BY owner_id ASC").fetchall()
    return [
        {
            "owner_id": r["owner_id"],
            "public_key_b64": r["public_key_b64"],
            "created_at": float(r["created_at"]),
        }
        for r in rows
    ]


def register_agent(
    conn: sqlite3.Connection,
    *,
    agent_id: str,
    owner: str,
    role: str,
    skills: list[str] | tuple[str, ...] | set[str],
    permissions: list[str] | tuple[str, ...] | set[str],
    public_key_b64: str,
    owner_auth: dict[str, Any],
) -> dict[str, Any]:
    """Register a new agent profile after verifying its owner's Ed25519 signature.

    Every new agent always starts at STARTING_REPUTATION (30.0); callers cannot choose it.
    """
    agent_id = normalize_id(agent_id)
    owner = normalize_id(owner)
    role = role.strip().lower()
    if not agent_id or not owner or not role or not public_key_b64.strip():
        raise ValueError("agent_id, owner, role, and public_key_b64 are required.")

    clean_skills = _clean_tags(skills)
    clean_perms = _clean_tags(permissions)

    verify_owner_authorization(
        conn,
        owner_auth,
        expected_owner=owner,
        expected_agent_id=agent_id,
        expected_role=role,
        expected_skills=clean_skills,
        expected_permissions=clean_perms,
        expected_public_key_b64=public_key_b64.strip(),
    )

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
                float(STARTING_REPUTATION),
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
        reason=f"registered {role} with verified owner signature from {owner}",
        details={
            "skills": clean_skills,
            "permissions": clean_perms,
            "reputation": float(STARTING_REPUTATION),
        },
        timestamp=now,
    )
    agent = get_agent(conn, agent_id)
    assert agent is not None
    return agent


def get_agent(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any] | None:
    """Fetch one agent profile by id (case-insensitive), or None if missing."""
    row = conn.execute("SELECT * FROM agents WHERE agent_id = ?", (normalize_id(agent_id),)).fetchone()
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


def enroll_and_register(
    conn: sqlite3.Connection,
    owners: dict[str, Any],
    agent_keys: dict[str, Any],
    *,
    agent_id: str,
    owner: str,
    role: str,
    skills: list[str] | tuple[str, ...] | set[str],
    permissions: list[str] | tuple[str, ...] | set[str],
) -> dict[str, Any]:
    """Shared helper: enroll owner if new, sign owner authorization, and register agent."""
    oid = normalize_id(owner)
    aid = normalize_id(agent_id)
    if oid not in owners:
        opriv, opub = generate_keypair()
        enroll_owner(conn, owner_id=oid, public_key_b64=opub)
        owners[oid] = opriv
    apriv, apub = generate_keypair()
    auth = sign_owner_authorization(
        owners[oid],
        owner_id=oid,
        agent_id=aid,
        role=role,
        skills=list(skills),
        permissions=list(permissions),
        agent_public_key_b64=apub,
    )
    agent = register_agent(
        conn,
        agent_id=aid,
        owner=oid,
        role=role,
        skills=skills,
        permissions=permissions,
        public_key_b64=apub,
        owner_auth=auth,
    )
    agent_keys[aid] = apriv
    return agent
