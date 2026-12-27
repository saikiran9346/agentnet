"""Phase 3 tests: reputation rules, owner-pair cap, and all 3 attack scenarios."""

from __future__ import annotations

import pytest

from agentnet.attacks import (
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
)
from agentnet.db import connect, init_db
from agentnet.reputation import (
    CODER_PASS_DELTA,
    REVIEW_POSITIVE_DELTA,
)


@pytest.fixture()
def conn():
    db = connect(":memory:")
    init_db(db)
    yield db
    db.close()


def test_reviews_weigh_less_than_hidden_tests():
    assert REVIEW_POSITIVE_DELTA < CODER_PASS_DELTA


def test_impersonation_never_penalizes_victim_and_penalizes_only_proven_attacker(conn):
    res = run_impersonation_attack(conn)
    assert all(step["blocked"] for step in res["steps"])
    assert res["victim_after"] == res["victim_before"] == 30.0
    assert res["attacker_after"] < res["attacker_before"]
    assert res["attacker_after"] == 15.0


def test_fake_reviews_and_collusion_pair_cap_and_honest_ring_gap(conn):
    res = run_fake_reviews_attack(conn)
    by_case = {s["case"]: s for s in res["steps"]}

    assert by_case["self_review"]["blocked"] is True
    assert by_case["unlinked_review"]["blocked"] is True
    assert by_case["outsider_review"]["blocked"] is True
    assert by_case["same_owner_review"]["blocked"] is True
    assert by_case["collusion_pair_cap_hit"]["blocked"] is True

    # Two distinct colluding owners gain task + review credits up to the 3-credit eve:mallory cap, then stop.
    assert res["coder_after_pair_cap"] == 42.0  # 30 + 10 (task 1) + 2 (review 1); task 2 & review 3 capped at 0
    # planner-eve earned +4 on task 2 too because its task credit checked pair eve:dave (2/3), not eve:mallory (3/3).
    assert res["planner_after"] == 40.0         # 30 + 4 (task 1) + 2 (review 2) + 4 (task 2 via eve:dave)
    # Honest gap: adding a 3rd distinct owner unlocks a new pair budget.
    assert res["coder_after_ring"] > res["coder_after_pair_cap"]


def test_bad_work_drops_reputation_and_discovery_switches_coder(conn):
    res = run_bad_work_attack(conn)
    assert res["coder_a_after"] < res["coder_a_before"]
    assert res["coder_a_after"] == 18.0
    assert res["coder_b_after"] == 30.0
    assert res["planner_after"] == 29.0
    assert res["tester_after"] == 33.0
    assert res["next_coder"] == "coder-b"


def test_wrong_tester_loses_reputation_while_backup_tester_gains(conn):
    from agentnet.cli import seed_demo_team
    from agentnet.llm import LLMClient
    from agentnet.registry import get_agent
    from agentnet.reputation import apply_task_reputation
    from agentnet.teamwork import run_teamwork_task

    keys = seed_demo_team(conn)
    result = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="wrong_tester"))
    apply_task_reputation(conn, result)

    assert result["passed_hidden"] is True
    assert get_agent(conn, "tester-1")["reputation"] == 22.0  # 30 - 8
    assert get_agent(conn, "tester-2")["reputation"] == 35.0  # 30 + 5
    assert get_agent(conn, "coder-a")["reputation"] == 40.0   # 30 + 10
    assert get_agent(conn, "planner-1")["reputation"] == 34.0 # 30 + 4
