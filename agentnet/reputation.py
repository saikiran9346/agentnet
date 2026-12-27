"""Plain-code reputation engine, review rules, and owner-pair credit cap.

Trust decisions here are deterministic Python rules — never LLM output.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any

from agentnet.audit import log_event
from agentnet.crypto import SecurityError, verify_envelope
from agentnet.registry import get_agent

MIN_REPUTATION = 0.0
MAX_REPUTATION = 100.0
MAX_CREDITS_PER_OWNER_PAIR = 3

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

# Impersonation penalty (applied ONLY when sender identity is cryptographically proven).
IMPERSONATION_PENALTY = -15.0


class ReviewRejectedError(ValueError):
    """Raised when a review violates network trust rules."""


def _clamp(value: float) -> float:
    return round(max(MIN_REPUTATION, min(MAX_REPUTATION, float(value))), 2)


def _pair_key(owner_1: str, owner_2: str) -> tuple[str, str]:
    a, b = sorted((owner_1.strip(), owner_2.strip()))
    return a, b


def get_pair_credits(conn: sqlite3.Connection, owner_1: str, owner_2: str) -> int:
    """Return how many credits have been counted between two owners (tasks + reviews)."""
    a, b = _pair_key(owner_1, owner_2)
    row = conn.execute(
        "SELECT credit_count FROM owner_pair_credits WHERE owner_a = ? AND owner_b = ?",
        (a, b),
    ).fetchone()
    return int(row["credit_count"]) if row else 0


def _try_consume_pair_credit(conn: sqlite3.Connection, owner_1: str, owner_2: str) -> tuple[bool, int]:
    """Consume 1 credit for an owner pair if under MAX_CREDITS_PER_OWNER_PAIR.

    Returns (allowed, new_count).
    """
    a, b = _pair_key(owner_1, owner_2)
    current = get_pair_credits(conn, a, b)
    if current >= MAX_CREDITS_PER_OWNER_PAIR:
        return False, current
    new_count = current + 1
    conn.execute(
        """
        INSERT INTO owner_pair_credits (owner_a, owner_b, credit_count)
        VALUES (?, ?, ?)
        ON CONFLICT(owner_a, owner_b) DO UPDATE SET credit_count = excluded.credit_count
        """,
        (a, b, new_count),
    )
    conn.commit()
    return True, new_count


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
    agent = get_agent(conn, agent_id)
    if agent is None:
        raise ValueError(f"Unknown agent '{agent_id}'.")
    before = agent["reputation"]
    after = _clamp(before + delta)
    applied_delta = round(after - before, 2)

    conn.execute(
        "UPDATE agents SET reputation = ? WHERE agent_id = ?",
        (after, agent_id),
    )
    conn.commit()
    log_event(
        conn,
        actor=actor,
        action="reputation_updated",
        target=agent_id,
        reason=f"{before:.1f} -> {after:.1f} ({applied_delta:+.1f}): {reason}",
        details={"before": before, "after": after, "delta": applied_delta, "ref": target_ref},
    )
    return {"agent_id": agent_id, "before": before, "after": after, "delta": applied_delta, "reason": reason}


def apply_task_reputation(conn: sqlite3.Connection, task_result: dict[str, Any]) -> list[dict[str, Any]]:
    """Update planner, coder, and tester(s) reputations from verified task outcomes.

    Positive credits between any owner pair count toward MAX_CREDITS_PER_OWNER_PAIR
    (shared with review credits).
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
    planner = task_result["planner"]
    coder = task_result["coder"]
    tester = task_result["tester"]
    passed_hidden = bool(task_result["passed_hidden"])
    rejected_testers = task_result.get("rejected_testers", [])
    changes: list[dict[str, Any]] = []

    # 1. Penalize any tester caught submitting tests that disagreed with the reference solution.
    for bad_tester in rejected_testers:
        changes.append(
            adjust_reputation(
                conn,
                bad_tester["agent_id"],
                TESTER_INVALID_DELTA,
                reason=f"tester suite disagreed with reference on {task_id}",
                target_ref=task_id,
            )
        )

    # 2. Compute positive/negative credits with the shared owner-pair cap on positive credits.
    if passed_hidden:
        # Coder credit checked against owner pair with planner (distinct owners).
        if planner["owner"] == coder["owner"]:
            coder_delta, coder_reason = 0.0, f"same-owner pair ({coder['owner']}) blocked for task credit on {task_id}"
        else:
            ok, count = _try_consume_pair_credit(conn, planner["owner"], coder["owner"])
            if ok:
                coder_delta = CODER_PASS_DELTA
                coder_reason = f"passed hidden tests on {task_id} (pair {planner['owner']}:{coder['owner']} credit {count}/{MAX_CREDITS_PER_OWNER_PAIR})"
            else:
                coder_delta = 0.0
                coder_reason = f"owner-pair cap reached ({MAX_CREDITS_PER_OWNER_PAIR}/{MAX_CREDITS_PER_OWNER_PAIR}) for {planner['owner']}:{coder['owner']}"
        changes.append(adjust_reputation(conn, coder["agent_id"], coder_delta, reason=coder_reason, target_ref=task_id))

        # Planner credit checked against owner pair with tester (or coder if same).
        partner_owner = tester["owner"] if tester["owner"] != planner["owner"] else coder["owner"]
        if partner_owner == planner["owner"]:
            plan_delta, plan_reason = 0.0, f"same-owner pair ({planner['owner']}) blocked for planner credit on {task_id}"
        else:
            ok, count = _try_consume_pair_credit(conn, planner["owner"], partner_owner)
            if ok:
                plan_delta = PLANNER_PASS_DELTA
                plan_reason = f"plan led to completed task {task_id} (pair {planner['owner']}:{partner_owner} credit {count}/{MAX_CREDITS_PER_OWNER_PAIR})"
            else:
                plan_delta = 0.0
                plan_reason = f"owner-pair cap reached ({MAX_CREDITS_PER_OWNER_PAIR}/{MAX_CREDITS_PER_OWNER_PAIR}) for {planner['owner']}:{partner_owner}"
        changes.append(adjust_reputation(conn, planner["agent_id"], plan_delta, reason=plan_reason, target_ref=task_id))

        if task_result.get("tester_valid"):
            if tester["owner"] == coder["owner"]:
                t_delta, t_reason = 0.0, f"same-owner pair ({tester['owner']}) blocked for tester credit on {task_id}"
            else:
                ok, count = _try_consume_pair_credit(conn, tester["owner"], coder["owner"])
                if ok:
                    t_delta = TESTER_VALID_PASS_DELTA
                    t_reason = f"valid tests on completed {task_id} (pair {tester['owner']}:{coder['owner']} credit {count}/{MAX_CREDITS_PER_OWNER_PAIR})"
                else:
                    t_delta = 0.0
                    t_reason = f"owner-pair cap reached ({MAX_CREDITS_PER_OWNER_PAIR}/{MAX_CREDITS_PER_OWNER_PAIR}) for {tester['owner']}:{coder['owner']}"
            changes.append(adjust_reputation(conn, tester["agent_id"], t_delta, reason=t_reason, target_ref=task_id))
    else:
        # Failures always apply (pair cap never protects bad work).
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
            if tester["owner"] == coder["owner"]:
                t_delta, t_reason = 0.0, f"same-owner pair ({tester['owner']}) blocked for tester credit on {task_id}"
            else:
                ok, count = _try_consume_pair_credit(conn, tester["owner"], coder["owner"])
                if ok:
                    t_delta = TESTER_VALID_CAUGHT_FAIL_DELTA
                    t_reason = f"valid tests on failed {task_id} (pair {tester['owner']}:{coder['owner']} credit {count}/{MAX_CREDITS_PER_OWNER_PAIR})"
                else:
                    t_delta = 0.0
                    t_reason = f"owner-pair cap reached ({MAX_CREDITS_PER_OWNER_PAIR}/{MAX_CREDITS_PER_OWNER_PAIR}) for {tester['owner']}:{coder['owner']}"
            changes.append(adjust_reputation(conn, tester["agent_id"], t_delta, reason=t_reason, target_ref=task_id))
        else:
            # Final tester was also invalid (already listed in rejected_testers if added there).
            if all(bt["agent_id"] != tester["agent_id"] for bt in rejected_testers):
                changes.append(
                    adjust_reputation(
                        conn,
                        tester["agent_id"],
                        TESTER_INVALID_DELTA,
                        reason=f"tester suite disagreed with reference on {task_id}",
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
    reviewer_id = body["sender_id"]
    reviewee_id = str(payload.get("reviewee_id", "")).strip()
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

    # 1. No self-reviews.
    if reviewer_id == reviewee_id:
        reject("self-review blocked")

    # 2. Must link to an existing COMPLETED task.
    task_row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    if task_row is None:
        reject(f"review rejected: task '{task_id}' does not exist")
    if task_row["status"] != "completed":
        reject(f"review rejected: task '{task_id}' status is '{task_row['status']}', not 'completed'")

    # 3. Both reviewer and reviewee must have participated in that task.
    participants = {task_row["planner_id"], task_row["coder_id"], task_row["tester_id"]}
    if reviewer_id not in participants or reviewee_id not in participants:
        reject(f"review rejected: both agents must have participated in '{task_id}'")

    # 4. Block same-owner reviews (sockpuppets).
    if reviewer["owner"] == reviewee["owner"]:
        reject(f"same-owner review blocked (both owned by '{reviewer['owner']}')")

    # 5. Block duplicate reviews for the same (task, reviewer, reviewee).
    dup = conn.execute(
        "SELECT 1 FROM reviews WHERE task_id = ? AND reviewer_id = ? AND reviewee_id = ?",
        (task_id, reviewer_id, reviewee_id),
    ).fetchone()
    if dup is not None:
        reject(f"duplicate review blocked for ({task_id}, {reviewer_id} -> {reviewee_id})")

    # 6. Apply owner-pair credit cap (max 3 positive credits per owner pair, tasks + reviews).
    now = round(time.time(), 6)
    if rating > 0:
        allowed, count = _try_consume_pair_credit(conn, reviewer["owner"], reviewee["owner"])
        if not allowed:
            reason = (
                f"owner-pair credit cap reached ({MAX_CREDITS_PER_OWNER_PAIR}/"
                f"{MAX_CREDITS_PER_OWNER_PAIR}) for {reviewer['owner']}:{reviewee['owner']}"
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
        delta = REVIEW_POSITIVE_DELTA
        reason = (
            f"verified positive review on {task_id} "
            f"(pair {reviewer['owner']}:{reviewee['owner']} credit {count}/{MAX_CREDITS_PER_OWNER_PAIR})"
        )
    else:
        delta = REVIEW_NEGATIVE_DELTA
        reason = f"verified negative review on {task_id}"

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
    authenticated_sender: str | None = None,
) -> dict[str, Any]:
    """Verify an incoming signed envelope; penalize impersonation ONLY when sender is proven.

    - If `authenticated_sender` is None (unauthenticated channel), a bad signature or replay
      is rejected and logged without blaming any registered agent or lowering the victim's score.
    - If `authenticated_sender` is provided (e.g. from a mutually authenticated session) and
      does not match the claimed `sender_id` or fails signature verification, we NEVER penalize
      the victim — we penalize the proven `authenticated_sender`.
    """
    claimed = str(envelope.get("sender_id", "unknown")) if isinstance(envelope, dict) else "unknown"
    if authenticated_sender is not None and authenticated_sender != claimed:
        log_event(
            conn,
            actor=authenticated_sender,
            action="impersonation_detected",
            target=claimed,
            reason=(
                f"authenticated session '{authenticated_sender}' tried to send as '{claimed}'; "
                f"victim '{claimed}' NOT penalized"
            ),
        )
        penalty = adjust_reputation(
            conn,
            authenticated_sender,
            IMPERSONATION_PENALTY,
            reason=f"proven impersonation attempt against '{claimed}'",
            actor="security",
            target_ref=claimed,
        )
        raise SecurityError(
            f"Impersonation blocked: session '{authenticated_sender}' claimed '{claimed}' "
            f"(penalized {penalty['before']:.1f} -> {penalty['after']:.1f})."
        )

    try:
        return verify_envelope(conn, envelope)
    except SecurityError as exc:
        if authenticated_sender is not None and get_agent(conn, authenticated_sender) is not None:
            log_event(
                conn,
                actor=authenticated_sender,
                action="impersonation_detected",
                target=claimed,
                reason=f"authenticated session '{authenticated_sender}' sent invalid/replayed envelope: {exc}",
            )
            adjust_reputation(
                conn,
                authenticated_sender,
                IMPERSONATION_PENALTY,
                reason=f"proven invalid/forged message as '{claimed}'",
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
