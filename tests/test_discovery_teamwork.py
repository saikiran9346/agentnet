"""Phase 2 tests: discovery, sandbox isolation, randomized hidden tests, and teamwork retry."""

from __future__ import annotations

import os

import pytest

from agentnet.crypto import generate_keypair, sign_owner_authorization
from agentnet.db import connect, init_db
from agentnet.discovery import DEFAULT_MIN_REPUTATION, NoEligibleAgentError, discover_agent
from agentnet.llm import LLMClient
from agentnet.registry import STARTING_REPUTATION, enroll_owner, register_agent
from agentnet.sandbox import evaluate_cases, run_function_inputs
from agentnet.teamwork import run_teamwork_task
from tasks.parse_duration.spec import build_hidden_cases


@pytest.fixture()
def conn():
    db = connect(":memory:")
    init_db(db)
    yield db
    db.close()


def _setup_team(conn, *, include_pro_coder=True):
    keys = {}
    owners = {}
    for owner_id in ("alice", "bob", "carol", "dave", "eve"):
        priv, pub = generate_keypair()
        enroll_owner(conn, owner_id=owner_id, public_key_b64=pub)
        owners[owner_id] = priv

    def add(agent_id, owner, role, skills, perms, rep=STARTING_REPUTATION):
        priv, pub = generate_keypair()
        auth = sign_owner_authorization(
            owners[owner],
            owner_id=owner,
            agent_id=agent_id,
            role=role,
            skills=skills,
            permissions=perms,
            agent_public_key_b64=pub,
        )
        register_agent(
            conn,
            agent_id=agent_id,
            owner=owner,
            role=role,
            skills=skills,
            permissions=perms,
            public_key_b64=pub,
            owner_auth=auth,
            reputation=rep,
        )
        keys[agent_id] = priv

    add("planner-1", "alice", "planner", ["planning", "specs"], ["read_task", "write_plan"])
    add("coder-novice", "bob", "coder", ["python", "parsing"], ["read_task", "submit_code"], rep=30.0)
    if include_pro_coder:
        add("coder-pro", "carol", "coder", ["python", "parsing"], ["read_task", "submit_code"], rep=45.0)
    add("coder-noperms", "eve", "coder", ["python"], ["read_task"], rep=90.0)
    add("tester-1", "dave", "tester", ["testing", "python"], ["read_task", "submit_tests"])
    return keys


def test_discovery_picks_best_eligible_coder_and_allows_new_agents(conn):
    assert DEFAULT_MIN_REPUTATION < STARTING_REPUTATION

    _setup_team(conn, include_pro_coder=True)
    chosen, decisions = discover_agent(
        conn,
        role="coder",
        required_skill="python",
        required_permission="submit_code",
    )
    assert chosen["agent_id"] == "coder-pro"
    by_id = {d["agent_id"]: d for d in decisions}
    assert by_id["coder-noperms"]["eligible"] is False
    assert "permission" in by_id["coder-noperms"]["reason"]
    assert by_id["coder-novice"]["eligible"] is True

    # With only a brand-new 30.0-rep coder, discovery still assigns it work.
    conn2 = connect(":memory:")
    init_db(conn2)
    _setup_team(conn2, include_pro_coder=False)
    novice, _ = discover_agent(
        conn2,
        role="coder",
        required_skill="python",
        required_permission="submit_code",
    )
    assert novice["agent_id"] == "coder-novice"

    with pytest.raises(NoEligibleAgentError):
        discover_agent(
            conn2,
            role="coder",
            required_skill="rust",
            required_permission="submit_code",
        )
    conn2.close()


def test_sandbox_strips_env_secrets_uses_temp_dir_and_never_sends_expected_answers():
    os.environ["SUPER_SECRET_TEST_KEY"] = "do-not-leak-me"
    try:
        spy_code = """
import os
def spy(x):
    return {
        "has_secret": "SUPER_SECRET_TEST_KEY" in os.environ,
        "cwd_files": os.listdir("."),
        "arg": x,
    }
"""
        run = run_function_inputs(spy_code, "spy", ["45s"])
        assert run["status"] == "ok"
        out = run["results"][0]["value"]
        assert out["has_secret"] is False
        assert out["cwd_files"] == []
        assert out["arg"] == "45s"
    finally:
        os.environ.pop("SUPER_SECRET_TEST_KEY", None)


def test_sandbox_timeout_kills_infinite_loop():
    infinite = "def parse_duration(text):\n    while True: pass\n"
    res = evaluate_cases(infinite, "parse_duration", [{"input": "1s", "expected": 1}], timeout_seconds=0.4)
    assert res["status"] == "timeout"
    assert res["passed"] is False


def test_randomized_hidden_tests_catch_hardcoded_lookup():
    hardcoded = """
def parse_duration(text):
    table = {"0s": 0, "45s": 45, "2m": 120, "1h 30m 15s": 5415, "  2H   5M  ": 7500, "30s 1m": 90}
    if text in table:
        return table[text]
    raise ValueError("nope")
"""
    cases = build_hidden_cases(seed=123, random_count=8)
    res = evaluate_cases(hardcoded, "parse_duration", cases)
    assert res["passed"] is False
    assert res["passed_count"] < res["total"]


def test_teamwork_retries_coder_once_after_tester_feedback_and_passes(conn):
    keys = _setup_team(conn)
    result = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))

    assert result["coder"]["agent_id"] == "coder-pro"
    assert result["tester_valid"] is True
    assert result["retried"] is True
    assert result["attempts"] == 2
    assert result["passed_hidden"] is True
    assert result["status"] == "completed"

    row = conn.execute("SELECT status, attempts, tester_valid, passed_hidden FROM tasks").fetchone()
    assert row["status"] == "completed"
    assert row["attempts"] == 2
    assert row["tester_valid"] == 1
    assert row["passed_hidden"] == 1


def test_wrong_tester_is_caught_by_reference_solution(conn):
    keys = _setup_team(conn)
    result = run_teamwork_task(
        conn,
        agent_keys=keys,
        llm=LLMClient(mode="mock", scenario="wrong_tester"),
    )
    assert result["tester_valid"] is False
    assert result["tester_ref_check"]["passed"] is False
    assert result["retried"] is False
    assert result["attempts"] == 1
    assert result["passed_hidden"] is False  # Mock attempt 1 still misses duplicate units.

    rejected = conn.execute(
        "SELECT action, actor FROM audit_log WHERE action = 'tests_rejected'"
    ).fetchone()
    assert rejected is not None
    assert rejected["actor"] == "tester-1"
