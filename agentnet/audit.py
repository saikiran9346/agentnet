"""Append-only, hash-chained audit log for tamper evidence."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
import sqlite3
import time
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(
    prev_hash: str,
    timestamp: float,
    actor: str,
    action: str,
    target: str,
    reason: str,
    details_json: str,
) -> str:
    """Compute SHA-256 hash linking an audit row to the previous row."""
    payload = _canonical(
        {
            "prev_hash": prev_hash,
            "timestamp": round(float(timestamp), 6),
            "actor": actor,
            "action": action,
            "target": target,
            "reason": reason,
            "details_json": details_json,
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def latest_hash(conn: sqlite3.Connection) -> str:
    """Return the hash of the most recent audit row, or GENESIS_HASH if empty."""
    row = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return row["entry_hash"] if row else GENESIS_HASH


def log_event(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    target: str = "",
    reason: str = "",
    details: dict[str, Any] | None = None,
    timestamp: float | None = None,
) -> str:
    """Append a hash-chained event and return the new entry hash."""
    ts = round(time.time() if timestamp is None else float(timestamp), 6)
    details_json = _canonical(details or {})
    prev = latest_hash(conn)
    entry_hash = compute_entry_hash(
        prev_hash=prev,
        timestamp=ts,
        actor=actor,
        action=action,
        target=target,
        reason=reason,
        details_json=details_json,
    )
    conn.execute(
        """
        INSERT INTO audit_log
            (timestamp, actor, action, target, reason, details_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (ts, actor, action, target, reason, details_json, prev, entry_hash),
    )
    conn.commit()
    return entry_hash


def verify_chain(
    conn: sqlite3.Connection,
    expected_latest_hash: str | None = None,
) -> tuple[bool, str, str]:
    """Verify every hash link in audit_log.

    Returns (ok, message, current_latest_hash).
    """
    rows = conn.execute(
        """
        SELECT id, timestamp, actor, action, target, reason, details_json, prev_hash, entry_hash
        FROM audit_log
        ORDER BY id ASC
        """
    ).fetchall()

    prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != prev:
            return (
                False,
                f"Chain break at log id={row['id']}: prev_hash mismatch (possible delete or reorder).",
                latest_hash(conn),
            )
        expected = compute_entry_hash(
            prev_hash=row["prev_hash"],
            timestamp=row["timestamp"],
            actor=row["actor"],
            action=row["action"],
            target=row["target"],
            reason=row["reason"],
            details_json=row["details_json"],
        )
        if row["entry_hash"] != expected:
            return (
                False,
                f"Tampered entry at log id={row['id']}: entry_hash mismatch.",
                latest_hash(conn),
            )
        prev = row["entry_hash"]

    current = prev
    if expected_latest_hash is not None and current != expected_latest_hash:
        return (
            False,
            f"Tip hash mismatch: expected {expected_latest_hash}, found {current} (possible tail deletion or rewrite).",
            current,
        )

    return True, f"Audit chain OK ({len(rows)} entries).", current


def read_events(
    conn: sqlite3.Connection,
    *,
    task_id: str | None = None,
    agent_id: str | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Read audit events with optional task and agent filters."""
    rows = conn.execute(
        """
        SELECT id, timestamp, actor, action, target, reason, details_json, prev_hash, entry_hash
        FROM audit_log
        ORDER BY id ASC
        """
    ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        details = json.loads(row["details_json"])
        if task_id:
            in_target = row["target"] == task_id
            in_details = details.get("task_id") == task_id or details.get("ref") == task_id
            if not (in_target or in_details):
                continue
        if agent_id:
            in_actor = row["actor"] == agent_id
            in_target = row["target"] == agent_id
            in_details = agent_id in (
                details.get("planner"),
                details.get("coder"),
                details.get("tester"),
            )
            decisions = details.get("decisions")
            in_decisions = isinstance(decisions, list) and any(
                d.get("agent_id") == agent_id for d in decisions
            )
            if not (in_actor or in_target or in_details or in_decisions):
                continue
        results.append(
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "actor": row["actor"],
                "action": row["action"],
                "target": row["target"],
                "reason": row["reason"],
                "details": details,
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
            }
        )

    if limit is not None and limit > 0:
        results = results[-limit:]
    return results


def format_event_plain(event: dict[str, Any]) -> str:
    """Render one audit row as a plain English sentence."""
    ts_str = datetime.fromtimestamp(event["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
    actor = event["actor"]
    action = event["action"].replace("_", " ")
    target = event["target"]
    reason = event["reason"]
    sentence = f"[{ts_str}] #{event['id']} {actor} -> {action}"
    if target:
        sentence += f" ({target})"
    if reason:
        sentence += f": {reason}"
    return sentence
