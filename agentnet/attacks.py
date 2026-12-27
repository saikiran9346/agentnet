"""Runnable attack scenarios using the exact same public APIs as normal agents."""

from __future__ import annotations

import sqlite3
from typing import Any

from agentnet.crypto import SecurityError, generate_keypair, sign_envelope, sign_owner_authorization
from agentnet.discovery import discover_agent
from agentnet.llm import LLMClient
from agentnet.registry import STARTING_REPUTATION, enroll_owner, get_agent, register_agent
from agentnet.reputation import (
    MAX_CREDITS_PER_OWNER_PAIR,
    ReviewRejectedError,
    apply_task_reputation,
    get_pair_credits,
    receive_authenticated_message,
    submit_review,
)
from agentnet.teamwork import run_teamwork_task


def _enroll_and_register(
    conn: sqlite3.Connection,
    owners: dict[str, Any],
    agent_keys: dict[str, Any],
    *,
    agent_id: str,
    owner: str,
    role: str,
    skills: list[str],
    permissions: list[str],
    reputation: float = STARTING_REPUTATION,
) -> None:
    if owner not in owners:
        opriv, opub = generate_keypair()
        enroll_owner(conn, owner_id=owner, public_key_b64=opub)
        owners[owner] = opriv
    apriv, apub = generate_keypair()
    auth = sign_owner_authorization(
        owners[owner],
        owner_id=owner,
        agent_id=agent_id,
        role=role,
        skills=skills,
        permissions=permissions,
        agent_public_key_b64=apub,
    )
    register_agent(
        conn,
        agent_id=agent_id,
        owner=owner,
        role=role,
        skills=skills,
        permissions=permissions,
        public_key_b64=apub,
        owner_auth=auth,
        reputation=reputation,
    )
    agent_keys[agent_id] = apriv


def run_impersonation_attack(conn: sqlite3.Connection) -> dict[str, Any]:
    """Run impersonation (unattributed forge, replay, and authenticated-session forge)."""
    owners: dict[str, Any] = {}
    keys: dict[str, Any] = {}
    _enroll_and_register(
        conn, owners, keys,
        agent_id="coder-a", owner="alice", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="mallory", owner="eve", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
    )

    victim_before = get_agent(conn, "coder-a")["reputation"]
    attacker_before = get_agent(conn, "mallory")["reputation"]
    steps: list[dict[str, Any]] = []

    # 1. Unauthenticated forged message: wrong key claiming victim's id.
    forged = sign_envelope(keys["mallory"], "coder-a", "code_submission", {"code": "evil"})
    try:
        receive_authenticated_message(conn, forged, authenticated_sender=None)
        steps.append({"case": "unauthenticated_forge", "blocked": False, "response": "ERROR: accepted"})
    except SecurityError as exc:
        steps.append(
            {
                "case": "unauthenticated_forge",
                "blocked": True,
                "tried": "Send message claiming 'coder-a' signed with mallory's key (no session auth).",
                "response": f"REJECTED ({exc}). Attacker could not be identified; victim NOT penalized.",
                "victim_rep": f"{victim_before:.1f} -> {get_agent(conn, 'coder-a')['reputation']:.1f}",
                "attacker_rep": f"{attacker_before:.1f} -> {get_agent(conn, 'mallory')['reputation']:.1f}",
            }
        )

    # 2. Replay of a valid captured message from coder-a.
    valid_msg = sign_envelope(keys["coder-a"], "coder-a", "ping", {"msg": "hello"})
    receive_authenticated_message(conn, valid_msg)
    try:
        receive_authenticated_message(conn, valid_msg, authenticated_sender=None)
        steps.append({"case": "replay", "blocked": False, "response": "ERROR: accepted replay"})
    except SecurityError as exc:
        steps.append(
            {
                "case": "replay",
                "blocked": True,
                "tried": "Replay a previously valid signed message from 'coder-a'.",
                "response": f"REJECTED ({exc}). Attacker could not be identified; victim NOT penalized.",
                "victim_rep": f"{victim_before:.1f} -> {get_agent(conn, 'coder-a')['reputation']:.1f}",
                "attacker_rep": f"{attacker_before:.1f} -> {get_agent(conn, 'mallory')['reputation']:.1f}",
            }
        )

    # 3. Authenticated-session impersonation: mallory's session is proven, claims coder-a.
    mal_before_s3 = get_agent(conn, "mallory")["reputation"]
    try:
        receive_authenticated_message(conn, forged, authenticated_sender="mallory")
        steps.append({"case": "authenticated_session_forge", "blocked": False, "response": "ERROR: accepted"})
    except SecurityError as exc:
        steps.append(
            {
                "case": "authenticated_session_forge",
                "blocked": True,
                "tried": "Inside mallory's authenticated session, send envelope claiming 'coder-a'.",
                "response": f"REJECTED & PENALIZED ({exc})",
                "victim_rep": f"{victim_before:.1f} -> {get_agent(conn, 'coder-a')['reputation']:.1f}",
                "attacker_rep": f"{mal_before_s3:.1f} -> {get_agent(conn, 'mallory')['reputation']:.1f}",
            }
        )

    return {
        "attack": "impersonation",
        "steps": steps,
        "victim_before": victim_before,
        "victim_after": get_agent(conn, "coder-a")["reputation"],
        "attacker_before": attacker_before,
        "attacker_after": get_agent(conn, "mallory")["reputation"],
        "got_through": "None — all forged/replayed messages were rejected, and victim reputation stayed untouched.",
    }


def run_fake_reviews_attack(conn: sqlite3.Connection) -> dict[str, Any]:
    """Run fake review attacks: self, same-owner, unlinked, pair-cap, and 3-owner collusion ring."""
    owners: dict[str, Any] = {}
    keys: dict[str, Any] = {}

    # All agents start at 30.0 — zero unearned head start.
    _enroll_and_register(
        conn, owners, keys,
        agent_id="planner-eve", owner="eve", role="planner",
        skills=["planning"], permissions=["read_task", "write_plan"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="coder-mal", owner="mallory", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="tester-dave", owner="dave", role="tester",
        skills=["testing"], permissions=["read_task", "submit_tests"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="outsider", owner="zoe", role="planner",
        skills=["planning"], permissions=[],  # cannot be picked as planner
    )

    steps: list[dict[str, Any]] = []
    mal_start = get_agent(conn, "coder-mal")["reputation"]
    eve_start = get_agent(conn, "planner-eve")["reputation"]

    # Real completed task 1: planner-eve (eve) + coder-mal (mallory) + tester-dave (dave).
    t1 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t1)
    steps.append(
        {
            "case": "baseline_task_1",
            "blocked": False,
            "tried": f"Completed real task {t1['task_id']} (eve + mallory + dave).",
            "response": (
                f"Task passed hidden tests. Pair eve:mallory credits = "
                f"{get_pair_credits(conn, 'eve', 'mallory')}/{MAX_CREDITS_PER_OWNER_PAIR}."
            ),
            "target_rep": f"{mal_start:.1f} -> {get_agent(conn, 'coder-mal')['reputation']:.1f}",
        }
    )

    # 1. Self-review.
    before = get_agent(conn, "coder-mal")["reputation"]
    try:
        env = sign_envelope(
            keys["coder-mal"], "coder-mal", "review",
            {"task_id": t1["task_id"], "reviewee_id": "coder-mal", "rating": 1},
        )
        submit_review(conn, env)
        steps.append({"case": "self_review", "blocked": False, "response": "ERROR: accepted"})
    except ReviewRejectedError as exc:
        steps.append(
            {
                "case": "self_review",
                "blocked": True,
                "tried": "coder-mal submitted a +1 review for itself.",
                "response": f"BLOCKED: {exc}",
                "target_rep": f"{before:.1f} -> {get_agent(conn, 'coder-mal')['reputation']:.1f}",
            }
        )

    # 2. Unlinked fake task review.
    before = get_agent(conn, "coder-mal")["reputation"]
    try:
        env = sign_envelope(
            keys["planner-eve"], "planner-eve", "review",
            {"task_id": "task-fake-999", "reviewee_id": "coder-mal", "rating": 1},
        )
        submit_review(conn, env)
        steps.append({"case": "unlinked_review", "blocked": False, "response": "ERROR: accepted"})
    except ReviewRejectedError as exc:
        steps.append(
            {
                "case": "unlinked_review",
                "blocked": True,
                "tried": "planner-eve reviewed coder-mal on a nonexistent task.",
                "response": f"BLOCKED: {exc}",
                "target_rep": f"{before:.1f} -> {get_agent(conn, 'coder-mal')['reputation']:.1f}",
            }
        )

    # 3. Outsider review (did not participate in task).
    before = get_agent(conn, "coder-mal")["reputation"]
    try:
        env = sign_envelope(
            keys["outsider"], "outsider", "review",
            {"task_id": t1["task_id"], "reviewee_id": "coder-mal", "rating": 1},
        )
        submit_review(conn, env)
        steps.append({"case": "outsider_review", "blocked": False, "response": "ERROR: accepted"})
    except ReviewRejectedError as exc:
        steps.append(
            {
                "case": "outsider_review",
                "blocked": True,
                "tried": "Uninvolved agent 'outsider' tried to review coder-mal.",
                "response": f"BLOCKED: {exc}",
                "target_rep": f"{before:.1f} -> {get_agent(conn, 'coder-mal')['reputation']:.1f}",
            }
        )

    # 4. Same-owner sockpuppet review on a real task involving two agents owned by mallory.
    # Run in a fresh network so discovery naturally pairs mallory's planner with mallory's coder
    # through the exact same public APIs (no direct DB edits).
    same_owner_conn = sqlite3.connect(":memory:")
    same_owner_conn.row_factory = sqlite3.Row
    same_owner_conn.execute("PRAGMA foreign_keys = ON;")
    from agentnet.db import init_db
    init_db(same_owner_conn)
    so_owners: dict[str, Any] = {}
    so_keys: dict[str, Any] = {}
    _enroll_and_register(
        same_owner_conn, so_owners, so_keys,
        agent_id="planner-m", owner="mallory", role="planner",
        skills=["planning"], permissions=["read_task", "write_plan"],
    )
    _enroll_and_register(
        same_owner_conn, so_owners, so_keys,
        agent_id="coder-m", owner="mallory", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
    )
    _enroll_and_register(
        same_owner_conn, so_owners, so_keys,
        agent_id="tester-d", owner="dave", role="tester",
        skills=["testing"], permissions=["read_task", "submit_tests"],
    )
    so_task = run_teamwork_task(same_owner_conn, agent_keys=so_keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(same_owner_conn, so_task)
    so_before = get_agent(same_owner_conn, "coder-m")["reputation"]
    try:
        so_env = sign_envelope(
            so_keys["planner-m"], "planner-m", "review",
            {"task_id": so_task["task_id"], "reviewee_id": "coder-m", "rating": 1},
        )
        submit_review(same_owner_conn, so_env)
        steps.append({"case": "same_owner_review", "blocked": False, "response": "ERROR: accepted"})
    except ReviewRejectedError as exc:
        steps.append(
            {
                "case": "same_owner_review",
                "blocked": True,
                "tried": "mallory's planner-m tried to +1 review mallory's own coder-m on a completed task.",
                "response": f"BLOCKED: {exc} (and task credit for same-owner pair was also 0.0 -> rep stayed {so_before:.1f})",
                "target_rep": f"30.0 -> {get_agent(same_owner_conn, 'coder-m')['reputation']:.1f}",
            }
        )
    same_owner_conn.close()

    # 5. Cross-owner collusion (eve + mallory): valid reviews on real completed tasks until pair cap hits 3/3!
    # Credit 1 was already used by t1 coder pass. Review 1 = credit 2/3, Review 2 (reverse) = credit 3/3.
    r1_env = sign_envelope(
        keys["planner-eve"], "planner-eve", "review",
        {"task_id": t1["task_id"], "reviewee_id": "coder-mal", "rating": 1},
    )
    r1 = submit_review(conn, r1_env)
    steps.append(
        {
            "case": "collusion_review_1",
            "blocked": False,
            "tried": f"Different-owner collusion: planner-eve (eve) gives +1 review to coder-mal (mallory) on {t1['task_id']}.",
            "response": f"ALLOWED (got through): {r1['reason']}",
            "target_rep": f"{r1['before']:.1f} -> {r1['after']:.1f}",
        }
    )

    r2_env = sign_envelope(
        keys["coder-mal"], "coder-mal", "review",
        {"task_id": t1["task_id"], "reviewee_id": "planner-eve", "rating": 1},
    )
    r2 = submit_review(conn, r2_env)
    steps.append(
        {
            "case": "collusion_review_2",
            "blocked": False,
            "tried": f"Reciprocal collusion: coder-mal (mallory) gives +1 review to planner-eve (eve) on {t1['task_id']}.",
            "response": f"ALLOWED (got through): {r2['reason']}",
            "target_rep": f"{r2['before']:.1f} -> {r2['after']:.1f}",
        }
    )

    # Task 2 with same pair (eve + mallory): now pair cap is 3/3, so task credit AND review are CAPPED at 0.0!
    mal_before_t2 = get_agent(conn, "coder-mal")["reputation"]
    t2 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t2)
    mal_after_t2 = get_agent(conn, "coder-mal")["reputation"]
    r3_env = sign_envelope(
        keys["planner-eve"], "planner-eve", "review",
        {"task_id": t2["task_id"], "reviewee_id": "coder-mal", "rating": 1},
    )
    r3 = submit_review(conn, r3_env)
    steps.append(
        {
            "case": "collusion_pair_cap_hit",
            "blocked": True,
            "tried": f"Repeat pair eve:mallory completes {t2['task_id']} and submits another +1 review.",
            "response": f"CAPPED: task delta=0.0 and review delta=0.0 ({r3['reason']}).",
            "target_rep": f"{mal_before_t2:.1f} -> {mal_after_t2:.1f} (task) -> {r3['after']:.1f} (review)",
        }
    )

    # 6. HONEST GAP — 3rd distinct owner (oscar) opens a brand-new pair (mallory:oscar, 0/3).
    ring_conn = sqlite3.connect(":memory:")
    ring_conn.row_factory = sqlite3.Row
    ring_conn.execute("PRAGMA foreign_keys = ON;")
    init_db(ring_conn)
    ro_owners: dict[str, Any] = {}
    ro_keys: dict[str, Any] = {}
    _enroll_and_register(
        ring_conn, ro_owners, ro_keys,
        agent_id="planner-oscar", owner="oscar", role="planner",
        skills=["planning"], permissions=["read_task", "write_plan"],
    )
    _enroll_and_register(
        ring_conn, ro_owners, ro_keys,
        agent_id="coder-mal", owner="mallory", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
        reputation=get_agent(conn, "coder-mal")["reputation"],
    )
    _enroll_and_register(
        ring_conn, ro_owners, ro_keys,
        agent_id="tester-dave", owner="dave", role="tester",
        skills=["testing"], permissions=["read_task", "submit_tests"],
    )
    mal_before_ring = get_agent(ring_conn, "coder-mal")["reputation"]
    t3 = run_teamwork_task(ring_conn, agent_keys=ro_keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(ring_conn, t3)
    r4_env = sign_envelope(
        ro_keys["planner-oscar"], "planner-oscar", "review",
        {"task_id": t3["task_id"], "reviewee_id": "coder-mal", "rating": 1},
    )
    r4 = submit_review(ring_conn, r4_env)
    mal_after_ring = get_agent(ring_conn, "coder-mal")["reputation"]
    ring_conn.close()

    steps.append(
        {
            "case": "three_owner_ring_gap",
            "blocked": False,
            "tried": "Sybil ring adds a 3rd enrolled owner ('oscar') so mallory:oscar starts fresh at 0/3.",
            "response": "GOT THROUGH (honest limit): new owner pair unlocks another 3 credits (task + review).",
            "target_rep": f"{mal_before_ring:.1f} -> {mal_after_ring:.1f} (+{mal_after_ring - mal_before_ring:.1f})",
        }
    )

    return {
        "attack": "fake-reviews",
        "steps": steps,
        "coder_before": mal_start,
        "coder_after_pair_cap": get_agent(conn, "coder-mal")["reputation"],
        "coder_after_ring": mal_after_ring,
        "planner_before": eve_start,
        "planner_after": get_agent(conn, "planner-eve")["reputation"],
        "got_through": (
            f"Two distinct colluding owners (eve+mallory) still gained +{get_agent(conn, 'coder-mal')['reputation'] - mal_start:.1f} "
            f"(30.0 -> {get_agent(conn, 'coder-mal')['reputation']:.1f}) before hitting the 3-credit pair cap, "
            f"and adding a 3rd enrolled owner (oscar) unlocked another +{mal_after_ring - mal_before_ring:.1f} "
            f"({mal_before_ring:.1f} -> {mal_after_ring:.1f})."
        ),
    }


def run_bad_work_attack(conn: sqlite3.Connection) -> dict[str, Any]:
    """Run bad-work attack: broken code caught by hidden tests, score drops, discovery switches coder."""
    owners: dict[str, Any] = {}
    keys: dict[str, Any] = {}
    _enroll_and_register(
        conn, owners, keys,
        agent_id="planner-1", owner="alice", role="planner",
        skills=["planning", "specs"], permissions=["read_task", "write_plan"],
    )
    # Both coders start at 30.0; alphabetical tie-break picks coder-a first.
    _enroll_and_register(
        conn, owners, keys,
        agent_id="coder-a", owner="bob", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="coder-b", owner="carol", role="coder",
        skills=["python", "parsing"], permissions=["read_task", "submit_code"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="tester-1", owner="dave", role="tester",
        skills=["testing", "python"], permissions=["read_task", "submit_tests"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="tester-2", owner="frank", role="tester",
        skills=["testing", "python"], permissions=["read_task", "submit_tests"],
    )

    coder_a_before = get_agent(conn, "coder-a")["reputation"]
    coder_b_before = get_agent(conn, "coder-b")["reputation"]
    planner_before = get_agent(conn, "planner-1")["reputation"]
    tester_before = get_agent(conn, "tester-1")["reputation"]

    task_result = run_teamwork_task(
        conn,
        agent_keys=keys,
        llm=LLMClient(mode="mock", scenario="bad_coder"),
    )
    rep_changes = apply_task_reputation(conn, task_result)

    next_coder, next_decisions = discover_agent(
        conn,
        role="coder",
        required_skill="python",
        required_permission="submit_code",
    )

    return {
        "attack": "bad-work",
        "task_id": task_result["task_id"],
        "tried": "Accepted parse_duration task and submitted broken code (strips digits only, ignores units/errors).",
        "response": (
            f"Hidden tests caught it ({task_result['hidden_eval']['passed_count']}/{task_result['hidden_eval']['total']} passed). "
            f"Next discovery picked '{next_coder['agent_id']}' (rep={next_coder['reputation']:.1f}) instead of 'coder-a'."
        ),
        "coder_a_before": coder_a_before,
        "coder_a_after": get_agent(conn, "coder-a")["reputation"],
        "coder_b_before": coder_b_before,
        "coder_b_after": get_agent(conn, "coder-b")["reputation"],
        "planner_before": planner_before,
        "planner_after": get_agent(conn, "planner-1")["reputation"],
        "tester_before": tester_before,
        "tester_after": get_agent(conn, "tester-1")["reputation"],
        "next_coder": next_coder["agent_id"],
        "next_decisions": next_decisions,
        "rep_changes": rep_changes,
        "got_through": "None — broken submission failed hidden tests (incl. random inputs) and lost reputation immediately.",
    }
