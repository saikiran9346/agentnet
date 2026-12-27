"""TDD tests written FIRST (before fixes) for the 10 strict-judge exploits."""

from __future__ import annotations

import pytest

from agentnet.attacks import run_fake_reviews_attack
from agentnet.cli import seed_demo_team
from agentnet.crypto import (
    InvalidSignatureError,
    ReplayError,
    SecurityError,
    generate_keypair,
    sign_envelope,
    sign_owner_authorization,
    verify_envelope,
)
from agentnet.db import connect, init_db
from agentnet.llm import LLMClient
from agentnet.registry import STARTING_REPUTATION, enroll_owner, get_agent, register_agent
from agentnet.reputation import (
    apply_task_reputation,
    receive_authenticated_message,
    submit_review,
)
from agentnet.sandbox import evaluate_cases
from agentnet.teamwork import run_teamwork_task
from tasks.parse_duration.spec import build_hidden_cases


@pytest.fixture()
def conn():
    db = connect(":memory:")
    init_db(db)
    yield db
    db.close()


def _reg(conn, owners, keys, aid, oid, role, skills, perms):
    key = oid.strip().lower()
    if key not in owners:
        op, opub = generate_keypair()
        enroll_owner(conn, owner_id=oid, public_key_b64=opub)
        owners[key] = op
    ap, apub = generate_keypair()
    auth = sign_owner_authorization(
        owners[key],
        owner_id=oid,
        agent_id=aid,
        role=role,
        skills=skills,
        permissions=perms,
        agent_public_key_b64=apub,
    )
    agent = register_agent(
        conn,
        agent_id=aid,
        owner=oid,
        role=role,
        skills=skills,
        permissions=perms,
        public_key_b64=apub,
        owner_auth=auth,
    )
    keys[aid.strip().lower()] = ap
    return agent


def test_01_reputation_applied_only_once_per_task(conn):
    keys = seed_demo_team(conn)
    t = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    first = apply_task_reputation(conn, t)
    assert first
    after_first = get_agent(conn, "coder-a")["reputation"]

    second = apply_task_reputation(conn, t)
    assert second == []
    assert get_agent(conn, "coder-a")["reputation"] == after_first


def test_02_nobody_can_choose_starting_reputation(conn):
    op, opub = generate_keypair()
    enroll_owner(conn, owner_id="alice", public_key_b64=opub)
    _, apub = generate_keypair()
    auth = sign_owner_authorization(
        op,
        owner_id="alice",
        agent_id="godmode",
        role="coder",
        skills=["python"],
        permissions=["submit_code"],
        agent_public_key_b64=apub,
    )
    with pytest.raises(TypeError):
        register_agent(
            conn,
            agent_id="godmode",
            owner="alice",
            role="coder",
            skills=["python"],
            permissions=["submit_code"],
            public_key_b64=apub,
            owner_auth=auth,
            reputation=99.0,
        )


def test_03_ids_case_insensitive_and_owner_agent_nonces_separate(conn):
    alice_priv, alice_pub = generate_keypair()
    enroll_owner(conn, owner_id="Alice", public_key_b64=alice_pub)

    # Enrolling "alice" must fail as duplicate.
    _, dup_pub = generate_keypair()
    with pytest.raises(ValueError, match="already enrolled"):
        enroll_owner(conn, owner_id="alice", public_key_b64=dup_pub)

    # Register agent named "owner:alice" using a shared nonce; agent must NOT collide with owner nonce.
    agent_priv, agent_pub = generate_keypair()
    auth = sign_owner_authorization(
        alice_priv,
        owner_id="alice",
        agent_id="owner:alice",
        role="coder",
        skills=["python"],
        permissions=["submit_code"],
        agent_public_key_b64=agent_pub,
        nonce="SHARED-NONCE-1",
    )
    agent = register_agent(
        conn,
        agent_id="owner:alice",
        owner="ALICE",
        role="coder",
        skills=["python"],
        permissions=["submit_code"],
        public_key_b64=agent_pub,
        owner_auth=auth,
    )
    assert agent["owner"] == "alice"
    assert agent["agent_id"] == "owner:alice"

    msg = sign_envelope(agent_priv, "OWNER:ALICE", "ping", {}, nonce="SHARED-NONCE-1")
    body = verify_envelope(conn, msg)
    assert body["sender_id"] == "owner:alice"


def test_04_negative_reviews_capped_per_owner_pair(conn):
    from agentnet.reputation import MAX_NEG_REVIEWS_PER_OWNER_PAIR

    keys = seed_demo_team(conn)
    capped_hit = False
    for _ in range(MAX_NEG_REVIEWS_PER_OWNER_PAIR + 2):
        t = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
        apply_task_reputation(conn, t)
        neg = sign_envelope(
            keys["planner-1"],
            "planner-1",
            "review",
            {"task_id": t["task_id"], "reviewee_id": "coder-a", "rating": -1},
        )
        res = submit_review(conn, neg)
        if res["capped"]:
            capped_hit = True
            assert res["delta"] == 0.0
    assert capped_hit is True


def test_05_total_points_capped_per_owner_pair_across_tasks_and_reviews(conn):
    from agentnet.reputation import MAX_POINTS_PER_OWNER_PAIR

    owners, keys = {}, {}
    _reg(conn, owners, keys, "planner-eve", "eve", "planner", ["planning"], ["read_task", "write_plan"])
    _reg(conn, owners, keys, "coder-mal", "mallory", "coder", ["python"], ["read_task", "submit_code"])
    _reg(conn, owners, keys, "tester-1", "dave", "tester", ["testing"], ["read_task", "submit_tests"])

    for _ in range(4):
        t = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
        apply_task_reputation(conn, t)
        rev = sign_envelope(
            keys["planner-eve"],
            "planner-eve",
            "review",
            {"task_id": t["task_id"], "reviewee_id": "coder-mal", "rating": 1},
        )
        submit_review(conn, rev)

    # Even across 4 completed tasks + 4 positive reviews, eve:mallory cannot exceed MAX_POINTS_PER_OWNER_PAIR.
    gain = get_agent(conn, "coder-mal")["reputation"] - STARTING_REPUTATION
    assert gain <= MAX_POINTS_PER_OWNER_PAIR


def test_06_results_must_match_type_and_value():
    wrong_types = """
def parse_duration(text):
    if text == "0s": return False
    if text == "1s": return True
    if text == "45s": return 45.0
    return 0
"""
    res = evaluate_cases(
        wrong_types,
        "parse_duration",
        [
            {"input": "0s", "expected": 0},
            {"input": "1s", "expected": 1},
            {"input": "45s", "expected": 45},
        ],
    )
    assert res["passed"] is False
    assert res["passed_count"] == 0


def test_07_tester_suite_requires_four_distinct_cases_and_error_case(conn):
    keys = seed_demo_team(conn)

    class LazyTesterLLM(LLMClient):
        def __init__(self, cases):
            super().__init__(mode="mock", scenario="always_good")
            self._cases = cases

        def write_tests(self, spec, *, tester_id="", attempt=1, **kw):
            return list(self._cases)

    # 1 trivial case rejected.
    t1 = run_teamwork_task(conn, agent_keys=keys, llm=LazyTesterLLM([{"input": "0s", "expected": 0}]))
    assert t1["tester_valid"] is False

    # 4 duplicate cases rejected.
    t2 = run_teamwork_task(
        conn,
        agent_keys=keys,
        llm=LazyTesterLLM([{"input": "0s", "expected": 0}] * 4),
    )
    assert t2["tester_valid"] is False

    # 4 distinct valid cases with NO error case rejected.
    t3 = run_teamwork_task(
        conn,
        agent_keys=keys,
        llm=LazyTesterLLM([
            {"input": "0s", "expected": 0},
            {"input": "1s", "expected": 1},
            {"input": "1m", "expected": 60},
            {"input": "1h", "expected": 3600},
        ]),
    )
    assert t3["tester_valid"] is False


def test_08_hidden_tests_use_fresh_random_seed_and_log_it(conn):
    keys = seed_demo_team(conn)
    t1 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    t2 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    assert t1["hidden_seed"] != t2["hidden_seed"]

    row = conn.execute(
        "SELECT details_json FROM audit_log WHERE action = 'task_finished' AND target = ?",
        (t1["task_id"],),
    ).fetchone()
    assert str(t1["hidden_seed"]) in row["details_json"]


def test_09_real_challenge_response_session_replaces_manual_sender(conn):
    from agentnet.crypto import create_session_challenge, verify_session_response

    owners, keys = {}, {}
    _reg(conn, owners, keys, "coder-a", "alice", "coder", ["python"], ["submit_code"])
    _reg(conn, owners, keys, "mallory", "eve", "coder", ["python"], ["submit_code"])

    # Manual authenticated_sender arg must be gone.
    forged = sign_envelope(keys["mallory"], "coder-a", "ping", {})
    with pytest.raises(TypeError):
        receive_authenticated_message(conn, forged, authenticated_sender="mallory")

    # Challenge-response handshake authenticates mallory's session cryptographically.
    chal = create_session_challenge(conn, "mallory")
    resp = sign_envelope(
        keys["mallory"],
        "mallory",
        "session_auth",
        {"session_id": chal["session_id"], "challenge": chal["challenge"]},
    )
    session_id = verify_session_response(conn, chal["session_id"], resp)

    with pytest.raises(SecurityError):
        receive_authenticated_message(conn, forged, session_id=session_id)

    assert get_agent(conn, "coder-a")["reputation"] == 30.0
    assert get_agent(conn, "mallory")["reputation"] == 15.0


def test_10_fake_reviews_attack_runs_in_single_database_no_copied_scores(conn):
    res = run_fake_reviews_attack(conn)
    assert res["single_db"] is True
    # Every task created during fake-reviews must live in the SAME conn DB.
    count = conn.execute("SELECT COUNT(*) AS n FROM tasks").fetchone()["n"]
    assert count >= 3
