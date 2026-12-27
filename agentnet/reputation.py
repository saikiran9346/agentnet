"""Plain-code reputation engine, review rules, and owner-pair credit/point caps.

Trust decisions here are deterministic Python rules — never LLM output.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any

from agentnet.audit import log_event
from agentnet.crypto import (
    SecurityError,
    get_verified_session_agent,
    normalize_id,
    verify_envelope,
)
from agentnet.registry import get_agent

MIN_REPUTATION = 0.0
MAX_REPUTATION = 100.0
MAX_CREDITS_PER_OWNER_PAIR = 3
MAX_NEG_REVIEWS_PER_OWNER_PAIR = 3
MAX_POINTS_PER_OWNER_PAIR = 12.0

# Verified task outcome deltas (always larger than review deltas).
CODER_PASS_DELTA = 10.0
CODER_FAIL_DELTA = -12.0
TESTER_VALID_PASS_DELTA = 5.0
TESTER_VALID_CAUGHT_FAIL_DELTA = 3.0
TESTER_INVALID_DELTA = -8.0
PLANNER_PASS_DELTA = 4.0
PLANNER_FAIL_DELTA = -1.0

# Review deltas (strictly smaller than hidden-test coder outcome).
REVIEW_POSITIVE_DELTA = 2.0
REVIEW_NEGATIVE_DELTA = -2.0

# Impersonation penalty (applied ONLY when sender identity is proven by a verified session).
IMPERSONATION_PENALTY = -15.0


class ReviewRejectedError(ValueError):
    """Raised when a review violates network trust rules."""


def _clamp(value: float) -> float:
    return round(max(MIN_REPUTATION, min(MAX_REPUTATION, float(value))), 2)


def _pair_key(owner_1: str, owner_2: str) -> tuple[str, str]:
    a, b = sorted((normalize_id(owner_1), normalize_id(owner_2)))
    return a, b


def get_pair_stats(conn: sqlite3.Connection, owner_1: str, owner_2: str) -> dict[str, Any]:
    """Return credit_count, neg_count, and points_given for an owner pair."""
    a, b = _pair_key(owner_1, owner_2)
    row = conn.execute(
        "SELECT credit_count, neg_count, points_given FROM owner_pair_credits WHERE owner_a = ? AND owner_b = ?",
        (a, b),
    ).fetchone()
    if row is None:
        return {"credit_count": 0, "neg_count": 0, "points_given": 0.0}
    return {
        "credit_count": int(row["credit_count"]),
        "neg_count": int(row["neg_count"]),
        "points_given": float(row["points_given"]),
    }


def get_pair_credits(conn: sqlite3.Connection, owner_1: str, owner_2: str) -> int:
    """Return how many positive credits have been counted between two owners (tasks + reviews)."""
    return get_pair_stats(conn, owner_1, owner_2)["credit_count"]


def _try_consume_positive_credit(
    conn: sqlite3.Connection,
    owner_1: str,
    owner_2: str,
    desired_points: float,
) -> tuple[float, int, float]:
    """Apply both the count cap (3) and total point cap (12.0) per owner pair.

    Returns (granted_points, new_credit_count, new_points_given).
    """
    a, b = _pair_key(owner_1, owner_2)
    stats = get_pair_stats(conn, a, b)
    remaining_points = round(MAX_POINTS_PER_OWNER_PAIR - stats["points_given"], 2)
    if stats["credit_count"] >= MAX_CREDITS_PER_OWNER_PAIR or remaining_points <= 0.0:
        return 0.0, stats["credit_count"], stats["points_given"]

    granted = round(min(float(desired_points), remaining_points), 2)
    new_count = stats["credit_count"] + 1
    new_points = round(stats["points_given"] + granted, 2)
    conn.execute(
        """
        INSERT INTO owner_pair_credits (owner_a, owner_b, credit_count, neg_count, points_given)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(owner_a, owner_b) DO UPDATE SET
            credit_count = excluded.credit_count,
            points_given = excluded.points_given
        """,
        (a, b, new_count, stats["neg_count"], new_points),
    )
    conn.commit()
    return granted, new_count, new_points


def _try_consume_negative_review(
    conn: sqlite3.Connection,
    owner_1: str,
    owner_2: str,
) -> tuple[bool, int]:
    """Limit negative reviews per owner pair to MAX_NEG_REVIEWS_PER_OWNER_PAIR."""
    a, b = _pair_key(owner_1, owner_2)
    stats = get_pair_stats(conn, a, b)
    if stats["neg_count"] >= MAX_NEG_REVIEWS_PER_OWNER_PAIR:
        return False, stats["neg_count"]
    new_neg = stats["neg_count"] + 1
    conn.execute(
        """
        INSERT INTO owner_pair_credits (owner_a, owner_b, credit_count, neg_count, points_given)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(owner_a, owner_b) DO UPDATE SET
            neg_count = excluded.neg_count
        """,
        (a, b, stats["credit_count"], new_neg, stats["points_given"]),
    )
    conn.commit()
    return True, new_neg


def adjust_reputation(
    conn: sqlite3.Connection,
    agent_id: str,
    delta: float,
    *,
    reason: str,
    actor: str = "reputation",
    target_ref: str = "",
) -> dict[str, Any]:
    """Apply a bounded reputation delta to an agent and log before/after values."""
    aid = normalize_id(agent_id)
    agent = get_agent(conn, aid)
    if agent is None:
        raise ValueError(f"Unknown agent '{aid}'.")
    before = agent["reputation"]
    after = _clamp(before + delta)
    applied_delta = round(after - before, 2)

    conn.execute(
        "UPDATE agents SET reputation = ? WHERE agent_id = ?",
        (after, aid),
    )
    conn.commit()
    log_event(
        conn,
        actor=actor,
        action="reputation_updated",
        target=aid,
        reason=f"{before:.1f} -> {after:.1f} ({applied_delta:+.1f}): {reason}",
        details={"before": before, "after": after, "delta": applied_delta, "ref": target_ref},
    )
    return {"agent_id": aid, "before": before, "after": after, "delta": applied_delta, "reason": reason}


def apply_task_reputation(conn: sqlite3.Connection, task_result: dict[str, Any]) -> list[dict[str, Any]]:
    """Update planner, coder, and tester(s) reputations from verified task outcomes ONCE per task.

    Positive credits between any owner pair share both MAX_CREDITS_PER_OWNER_PAIR (3)
    and MAX_POINTS_PER_OWNER_PAIR (12.0) with review credits.
    """
    if task_result.get("status") in ("stopped", "api_error") or task_result.get("interrupted"):
        reason = (
            "task halted by LLM API failure (not agent's fault); no reputation gained or lost"
            if task_result.get("status") == "api_error"
            else "task was interrupted by human stop; no reputation gained or lost"
        )
        log_event(
            conn,
            actor="reputation",
            action="reputation_skipped",
            target=task_result.get("task_id", ""),
            reason=reason,
        )
        return []

    task_id = task_result["task_id"]
    cur = conn.execute(
        "UPDATE tasks SET reputation_applied = 1 WHERE task_id = ? AND reputation_applied = 0",
        (task_id,),
    )
    conn.commit()
    if cur.rowcount == 0:
        log_event(
            conn,
            actor="reputation",
            action="reputation_already_applied",
            target=task_id,
            reason=f"ignored duplicate reputation update for {task_id}",
        )
        return []

    planner = task_result["planner"]
    coder = task_result["coder"]
    tester = task_result["tester"]
    passed_hidden = bool(task_result["passed_hidden"])
    rejected_testers = task_result.get("rejected_testers", [])
    changes: list[dict[str, Any]] = []

    def credit_for_pair(agent: dict[str, Any], other_owner: str, desired: float, label: str) -> dict[str, Any]:
        if agent["owner"] == other_owner:
            return adjust_reputation(
                conn,
                agent["agent_id"],
                0.0,
                reason=f"same-owner pair ({agent['owner']}) blocked for {label} on {task_id}",
                target_ref=task_id,
            )
        granted, count, pts = _try_consume_positive_credit(conn, agent["owner"], other_owner, desired)
        if granted <= 0.0:
            return adjust_reputation(
                conn,
                agent["agent_id"],
                0.0,
                reason=(
                    f"owner-pair cap reached for {agent['owner']}:{other_owner} "
                    f"(credits {count}/{MAX_CREDITS_PER_OWNER_PAIR}, points {pts:.1f}/{MAX_POINTS_PER_OWNER_PAIR:.1f})"
                ),
                target_ref=task_id,
            )
        note = " [point-capped]" if granted < desired else ""
        return adjust_reputation(
            conn,
            agent["agent_id"],
            granted,
            reason=(
                f"{label} on {task_id}{note} (pair {agent['owner']}:{other_owner} "
                f"credit {count}/{MAX_CREDITS_PER_OWNER_PAIR}, points {pts:.1f}/{MAX_POINTS_PER_OWNER_PAIR:.1f})"
            ),
            target_ref=task_id,
        )

    # 1. Penalize any tester caught submitting invalid/trivial tests.
    for bad_tester in rejected_testers:
        changes.append(
            adjust_reputation(
                conn,
                bad_tester["agent_id"],
                TESTER_INVALID_DELTA,
                reason=f"tester suite rejected on {task_id}",
                target_ref=task_id,
            )
        )

    # 2. Apply pass/fail deltas with shared pair caps on positive credits.
    if passed_hidden:
        changes.append(credit_for_pair(coder, planner["owner"], CODER_PASS_DELTA, "passed hidden tests"))
        partner_owner = tester["owner"] if tester["owner"] != planner["owner"] else coder["owner"]
        changes.append(credit_for_pair(planner, partner_owner, PLANNER_PASS_DELTA, "plan led to completed task"))
        if task_result.get("tester_valid"):
            changes.append(credit_for_pair(tester, coder["owner"], TESTER_VALID_PASS_DELTA, "valid tests on completed task"))
    else:
        changes.append(
            adjust_reputation(
                conn,
                coder["agent_id"],
                CODER_FAIL_DELTA,
                reason=f"failed hidden tests on {task_id}",
                target_ref=task_id,
            )
        )
        changes.append(
            adjust_reputation(
                conn,
                planner["agent_id"],
                PLANNER_FAIL_DELTA,
                reason=f"task {task_id} failed hidden tests",
                target_ref=task_id,
            )
        )
        if task_result.get("tester_valid"):
            changes.append(credit_for_pair(tester, coder["owner"], TESTER_VALID_CAUGHT_FAIL_DELTA, "valid tests on failed task"))
        elif all(bt["agent_id"] != tester["agent_id"] for bt in rejected_testers):
            changes.append(
                adjust_reputation(
                    conn,
                    tester["agent_id"],
                    TESTER_INVALID_DELTA,
                    reason=f"tester suite rejected on {task_id}",
                    target_ref=task_id,
                )
            )

    return changes


def submit_review(conn: sqlite3.Connection, review_envelope: dict[str, Any]) -> dict[str, Any]:
    """Process a signed peer review through strict deterministic trust rules."""
    body = verify_envelope(conn, review_envelope)
    if body["msg_type"] != "review":
        raise ReviewRejectedError("Envelope msg_type must be 'review'.")

    payload = body["payload"]
    reviewer_id = normalize_id(body["sender_id"])
    reviewee_id = normalize_id(payload.get("reviewee_id", ""))
    task_id = str(payload.get("task_id", "")).strip()
    comment = str(payload.get("comment", "")).strip()
    try:
        rating = int(payload["rating"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ReviewRejectedError("Review rating must be an integer (+1 or -1).") from exc

    if rating not in (-1, 1):
        raise ReviewRejectedError("Review rating must be +1 (good) or -1 (bad).")

    reviewer = get_agent(conn, reviewer_id)
    reviewee = get_agent(conn, reviewee_id)
    if reviewer is None or reviewee is None:
        raise ReviewRejectedError("Reviewer or reviewee does not exist.")

    def reject(reason: str) -> None:
        log_event(
            conn,
            actor=reviewer_id,
            action="review_rejected",
            target=reviewee_id,
            reason=reason,
            details={"task_id": task_id, "rating": rating},
        )
        raise ReviewRejectedError(reason)

    if reviewer_id == reviewee_id:
        reject("self-review blocked")

    task_row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if task_row is None:
        reject(f"review rejected: task '{task_id}' does not exist")
    if task_row["status"] != "completed":
        reject(f"review rejected: task '{task_id}' status is '{task_row['status']}', not 'completed'")

    participants = {task_row["planner_id"], task_row["coder_id"], task_row["tester_id"]}
    if reviewer_id not in participants or reviewee_id not in participants:
        reject(f"review rejected: both agents must have participated in '{task_id}'")

    if reviewer["owner"] == reviewee["owner"]:
        reject(f"same-owner review blocked (both owned by '{reviewer['owner']}')")

    dup = conn.execute(
        "SELECT 1 FROM reviews WHERE task_id = ? AND reviewer_id = ? AND reviewee_id = ?",
        (task_id, reviewer_id, reviewee_id),
    ).fetchone()
    if dup is not None:
        reject(f"duplicate review blocked for ({task_id}, {reviewer_id} -> {reviewee_id})")

    now = round(time.time(), 6)
    if rating > 0:
        granted, count, pts = _try_consume_positive_credit(
            conn, reviewer["owner"], reviewee["owner"], REVIEW_POSITIVE_DELTA
        )
        if granted <= 0.0:
            reason = (
                f"owner-pair cap reached for {reviewer['owner']}:{reviewee['owner']} "
                f"(credits {count}/{MAX_CREDITS_PER_OWNER_PAIR}, points {pts:.1f}/{MAX_POINTS_PER_OWNER_PAIR:.1f})"
            )
            conn.execute(
                """
                INSERT INTO reviews
                    (task_id, reviewer_id, reviewee_id, rating, comment, applied, delta, reason, created_at)
                VALUES (?, ?, ?, ?, ?, 0, 0.0, ?, ?)
                """,
                (task_id, reviewer_id, reviewee_id, rating, comment, reason, now),
            )
            conn.commit()
            log_event(
                conn,
                actor=reviewer_id,
                action="review_capped",
                target=reviewee_id,
                reason=reason,
                details={"task_id": task_id, "rating": rating},
                timestamp=now,
            )
            return {
                "applied": False,
                "capped": True,
                "delta": 0.0,
                "before": reviewee["reputation"],
                "after": reviewee["reputation"],
                "reason": reason,
            }
        delta = granted
        reason = (
            f"verified positive review on {task_id} "
            f"(pair {reviewer['owner']}:{reviewee['owner']} credit {count}/{MAX_CREDITS_PER_OWNER_PAIR}, "
            f"points {pts:.1f}/{MAX_POINTS_PER_OWNER_PAIR:.1f})"
        )
    else:
        allowed, neg_count = _try_consume_negative_review(conn, reviewer["owner"], reviewee["owner"])
        if not allowed:
            reason = (
                f"owner-pair negative review cap reached ({neg_count}/{MAX_NEG_REVIEWS_PER_OWNER_PAIR}) "
                f"for {reviewer['owner']}:{reviewee['owner']}"
            )
            conn.execute(
                """
                INSERT INTO reviews
                    (task_id, reviewer_id, reviewee_id, rating, comment, applied, delta, reason, created_at)
                VALUES (?, ?, ?, ?, ?, 0, 0.0, ?, ?)
                """,
                (task_id, reviewer_id, reviewee_id, rating, comment, reason, now),
            )
            conn.commit()
            log_event(
                conn,
                actor=reviewer_id,
                action="review_capped",
                target=reviewee_id,
                reason=reason,
                details={"task_id": task_id, "rating": rating},
                timestamp=now,
            )
            return {
                "applied": False,
                "capped": True,
                "delta": 0.0,
                "before": reviewee["reputation"],
                "after": reviewee["reputation"],
                "reason": reason,
            }
        delta = REVIEW_NEGATIVE_DELTA
        reason = (
            f"verified negative review on {task_id} "
            f"(pair {reviewer['owner']}:{reviewee['owner']} neg {neg_count}/{MAX_NEG_REVIEWS_PER_OWNER_PAIR})"
        )

    change = adjust_reputation(
        conn,
        reviewee_id,
        delta,
        reason=reason,
        actor=reviewer_id,
        target_ref=task_id,
    )
    conn.execute(
        """
        INSERT INTO reviews
            (task_id, reviewer_id, reviewee_id, rating, comment, applied, delta, reason, created_at)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (task_id, reviewer_id, reviewee_id, rating, comment, change["delta"], reason, now),
    )
    conn.commit()
    return {
        "applied": True,
        "capped": False,
        "delta": change["delta"],
        "before": change["before"],
        "after": change["after"],
        "reason": reason,
    }


def receive_authenticated_message(
    conn: sqlite3.Connection,
    envelope: dict[str, Any],
    *,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Verify an incoming signed envelope; penalize impersonation ONLY with a verified session.

    - If `session_id` is None, bad signatures or replays are rejected without blaming any agent.
    - If `session_id` is provided, the sender identity is read from the `sessions` table
      after a completed Ed25519 challenge-response handshake (never a caller-supplied string).
    """
    session_agent: str | None = None
    if session_id is not None:
        session_agent = get_verified_session_agent(conn, session_id)

    claimed = normalize_id(envelope.get("sender_id", "unknown")) if isinstance(envelope, dict) else "unknown"
    if session_agent is not None and session_agent != claimed:
        log_event(
            conn,
            actor=session_agent,
            action="impersonation_detected",
            target=claimed,
            reason=(
                f"verified session {session_id} ('{session_agent}') tried to send as '{claimed}'; "
                f"victim '{claimed}' NOT penalized"
            ),
        )
        penalty = adjust_reputation(
            conn,
            session_agent,
            IMPERSONATION_PENALTY,
            reason=f"proven impersonation attempt via session {session_id} against '{claimed}'",
            actor="security",
            target_ref=claimed,
        )
        raise SecurityError(
            f"Impersonation blocked: verified session '{session_agent}' claimed '{claimed}' "
            f"(penalized {penalty['before']:.1f} -> {penalty['after']:.1f})."
        )

    try:
        return verify_envelope(conn, envelope)
    except SecurityError as exc:
        if session_agent is not None:
            log_event(
                conn,
                actor=session_agent,
                action="impersonation_detected",
                target=claimed,
                reason=f"verified session {session_id} ('{session_agent}') sent invalid/replayed envelope: {exc}",
            )
            adjust_reputation(
                conn,
                session_agent,
                IMPERSONATION_PENALTY,
                reason=f"proven invalid/forged message via session {session_id} as '{claimed}'",
                actor="security",
                target_ref=claimed,
            )
        else:
            log_event(
                conn,
                actor="unidentified",
                action="impersonation_unattributed",
                target=claimed,
                reason=f"{exc} — attacker could not be identified; victim reputation unchanged",
            )
        raise
