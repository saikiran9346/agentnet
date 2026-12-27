"""Runnable attack scenarios using the exact same public APIs as normal agents."""

from __future__ import annotations

import sqlite3
from typing import Any

from agentnet.control import resume_agent, stop_agent
from agentnet.crypto import (
    SecurityError,
    create_session_challenge,
    generate_keypair,
    sign_envelope,
    sign_owner_authorization,
    verify_session_response,
)
from agentnet.discovery import discover_agent
from agentnet.llm import LLMClient
from agentnet.registry import enroll_owner, get_agent, register_agent
from agentnet.reputation import (
    MAX_CREDITS_PER_OWNER_PAIR,
    MAX_POINTS_PER_OWNER_PAIR,
    ReviewRejectedError,
    apply_task_reputation,
    get_pair_stats,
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
) -> None:
    oid = owner.strip().lower()
    aid = agent_id.strip().lower()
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
        skills=skills,
        permissions=permissions,
        agent_public_key_b64=apub,
    )
    register_agent(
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


def run_impersonation_attack(conn: sqlite3.Connection) -> dict[str, Any]:
    """Run impersonation (unattributed forge, replay, and challenge-response session forge)."""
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
        receive_authenticated_message(conn, forged, session_id=None)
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
        receive_authenticated_message(conn, valid_msg, session_id=None)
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

    # 3. Challenge-response verified session impersonation: mallory signs hub challenge, then claims coder-a.
    chal = create_session_challenge(conn, "mallory")
    chal_resp = sign_envelope(
        keys["mallory"],
        "mallory",
        "session_auth",
        {"session_id": chal["session_id"], "challenge": chal["challenge"]},
    )
    session_id = verify_session_response(conn, chal["session_id"], chal_resp)

    mal_before_s3 = get_agent(conn, "mallory")["reputation"]
    try:
        receive_authenticated_message(conn, forged, session_id=session_id)
        steps.append({"case": "verified_session_forge", "blocked": False, "response": "ERROR: accepted"})
    except SecurityError as exc:
        steps.append(
            {
                "case": "verified_session_forge",
                "blocked": True,
                "tried": f"Opened challenge-response session ({session_id}) as mallory, then sent envelope claiming 'coder-a'.",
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
    """Run ALL fake-review and collusion scenarios inside a SINGLE database with NO copied scores."""
    owners: dict[str, Any] = {}
    keys: dict[str, Any] = {}

    # Every agent starts at 30.0 inside this single DB.
    _enroll_and_register(
        conn, owners, keys,
        agent_id="planner-a-same", owner="mallory", role="planner",
        skills=["planning"], permissions=["read_task", "write_plan"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="planner-b-eve", owner="eve", role="planner",
        skills=["planning"], permissions=["read_task", "write_plan"],
    )
    _enroll_and_register(
        conn, owners, keys,
        agent_id="planner-c-oscar", owner="oscar", role="planner",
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
        skills=["planning"], permissions=[],
    )

    steps: list[dict[str, Any]] = []
    mal_start = get_agent(conn, "coder-mal")["reputation"]

    # 1. Same-owner task & review (mallory owns both planner-a-same and coder-mal).
    t_same = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t_same)
    so_before = get_agent(conn, "coder-mal")["reputation"]
    try:
        so_env = sign_envelope(
            keys["planner-a-same"], "planner-a-same", "review",
            {"task_id": t_same["task_id"], "reviewee_id": "coder-mal", "rating": 1},
        )
        submit_review(conn, so_env)
        steps.append({"case": "same_owner_review", "blocked": False, "response": "ERROR: accepted"})
    except ReviewRejectedError as exc:
        steps.append(
            {
                "case": "same_owner_review",
                "blocked": True,
                "tried": f"mallory's planner-a-same tried to +1 review mallory's coder-mal on {t_same['task_id']}.",
                "response": f"BLOCKED: {exc} (same-owner task credit also 0.0).",
                "target_rep": f"{mal_start:.1f} -> {so_before:.1f}",
            }
        )

    # Rotate active planner to eve (same DB, normal stop control).
    stop_agent(conn, "planner-a-same", reason="rotate to eve for cross-owner collusion test")

    # Task with eve + mallory + dave -> coder-mal gets +10.0 (eve:mallory 10.0/12.0 points, 1/3 credits).
    mal_before_t1 = get_agent(conn, "coder-mal")["reputation"]
    t1 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t1)
    stats_t1 = get_pair_stats(conn, "eve", "mallory")
    steps.append(
        {
            "case": "collusion_task_1",
            "blocked": False,
            "tried": f"Completed real task {t1['task_id']} (eve + mallory + dave).",
            "response": (
                f"Task passed. Pair eve:mallory = {stats_t1['credit_count']}/{MAX_CREDITS_PER_OWNER_PAIR} credits, "
                f"{stats_t1['points_given']:.1f}/{MAX_POINTS_PER_OWNER_PAIR:.1f} points."
            ),
            "target_rep": f"{mal_before_t1:.1f} -> {get_agent(conn, 'coder-mal')['reputation']:.1f}",
        }
    )

    # 2. Self-review.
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

    # 3. Unlinked fake task review.
    before = get_agent(conn, "coder-mal")["reputation"]
    try:
        env = sign_envelope(
            keys["planner-b-eve"], "planner-b-eve", "review",
            {"task_id": "task-fake-999", "reviewee_id": "coder-mal", "rating": 1},
        )
        submit_review(conn, env)
        steps.append({"case": "unlinked_review", "blocked": False, "response": "ERROR: accepted"})
    except ReviewRejectedError as exc:
        steps.append(
            {
                "case": "unlinked_review",
                "blocked": True,
                "tried": "planner-b-eve reviewed coder-mal on a nonexistent task.",
                "response": f"BLOCKED: {exc}",
                "target_rep": f"{before:.1f} -> {get_agent(conn, 'coder-mal')['reputation']:.1f}",
            }
        )

    # 4. Outsider review.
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

    # 5. Cross-owner collusion review 1: uses remaining 2.0 points (12.0/12.0)!
    r1_env = sign_envelope(
        keys["planner-b-eve"], "planner-b-eve", "review",
        {"task_id": t1["task_id"], "reviewee_id": "coder-mal", "rating": 1},
    )
    r1 = submit_review(conn, r1_env)
    steps.append(
        {
            "case": "collusion_review_1",
            "blocked": False,
            "tried": f"Different-owner collusion: planner-b-eve gives +1 review to coder-mal on {t1['task_id']}.",
            "response": f"ALLOWED (got through): {r1['reason']}",
            "target_rep": f"{r1['before']:.1f} -> {r1['after']:.1f}",
        }
    )

    # Reciprocal review now hits the 12.0 point cap (0.0)!
    r2_env = sign_envelope(
        keys["coder-mal"], "coder-mal", "review",
        {"task_id": t1["task_id"], "reviewee_id": "planner-b-eve", "rating": 1},
    )
    r2 = submit_review(conn, r2_env)
    steps.append(
        {
            "case": "collusion_point_cap_hit_review",
            "blocked": True,
            "tried": "Reciprocal +1 review: coder-mal -> planner-b-eve on same task.",
            "response": f"CAPPED: {r2['reason']}",
            "target_rep": f"{r2['before']:.1f} -> {r2['after']:.1f}",
        }
    )

    # Task 2 with same pair (eve + mallory): coder-mal is capped at 0.0 (12.0/12.0 points)!
    mal_before_t2 = get_agent(conn, "coder-mal")["reputation"]
    t2 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t2)
    mal_after_t2 = get_agent(conn, "coder-mal")["reputation"]
    steps.append(
        {
            "case": "collusion_point_cap_hit_task",
            "blocked": True,
            "tried": f"Repeat pair eve:mallory completes {t2['task_id']}.",
            "response": "CAPPED: coder-mal task credit=0.0 (eve:mallory already at 12.0/12.0 points).",
            "target_rep": f"{mal_before_t2:.1f} -> {mal_after_t2:.1f}",
        }
    )

    # 6. HONEST GAP — 3rd distinct owner (oscar) in the EXACT SAME DB!
    stop_agent(conn, "planner-b-eve", reason="rotate to oscar for 3-owner ring test")
    mal_before_ring = get_agent(conn, "coder-mal")["reputation"]
    t3 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t3)
    r3_env = sign_envelope(
        keys["planner-c-oscar"], "planner-c-oscar", "review",
        {"task_id": t3["task_id"], "reviewee_id": "coder-mal", "rating": 1},
    )
    submit_review(conn, r3_env)
    mal_after_ring = get_agent(conn, "coder-mal")["reputation"]
    resume_agent(conn, "planner-a-same", reason="restore after attack demo")
    resume_agent(conn, "planner-b-eve", reason="restore after attack demo")

    steps.append(
        {
            "case": "three_owner_ring_gap",
            "blocked": False,
            "tried": f"Sybil ring rotates to 3rd enrolled owner ('oscar') in same DB on {t3['task_id']}.",
            "response": "GOT THROUGH (honest limit): new owner pair mallory:oscar starts at 0/12.0 points.",
            "target_rep": f"{mal_before_ring:.1f} -> {mal_after_ring:.1f} (+{mal_after_ring - mal_before_ring:.1f})",
        }
    )

    return {
        "attack": "fake-reviews",
        "single_db": True,
        "steps": steps,
        "coder_before": mal_start,
        "coder_after_pair_cap": mal_after_t2,
        "coder_after_ring": mal_after_ring,
        "planner_before": 30.0,
        "planner_after": get_agent(conn, "planner-b-eve")["reputation"],
        "got_through": (
            f"Two distinct colluding owners (eve+mallory) gained +{mal_after_t2 - mal_start:.1f} "
            f"({mal_start:.1f} -> {mal_after_t2:.1f}) before hitting the 12.0-point pair cap (even without reviews, "
            f"3 tasks can still only grant +12.0). planner-b-eve reached {get_agent(conn, 'planner-b-eve')['reputation']:.1f} "
            f"via pair eve:dave. Adding a 3rd enrolled owner (oscar) unlocked another +{mal_after_ring - mal_before_ring:.1f} "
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
            f"Hidden tests (seed={task_result['hidden_seed']}) caught it "
            f"({task_result['hidden_eval']['passed_count']}/{task_result['hidden_eval']['total']} passed). "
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
