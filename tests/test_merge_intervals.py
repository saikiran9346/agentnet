"""Tests for second task (merge_intervals) and nested strict type matching."""

from __future__ import annotations

import pytest

from agentnet.cli import seed_demo_team
from agentnet.db import connect, init_db
from agentnet.llm import LLMClient
from agentnet.registry import get_agent
from agentnet.reputation import apply_task_reputation
from agentnet.sandbox import evaluate_cases
from agentnet.teamwork import run_teamwork_task
from tasks.merge_intervals.spec import MERGE_INTERVALS_TASK


@pytest.fixture()
def conn():
    db = connect(":memory:")
    init_db(db)
    yield db
    db.close()


def test_nested_list_strict_type_matching_rejects_bool_and_float():
    bool_code = "def merge_intervals(intervals):\n    return [[True, 2]]\n"
    res_bool = evaluate_cases(bool_code, "merge_intervals", [{"input": [[1, 2]], "expected": [[1, 2]]}])
    assert res_bool["passed"] is False
    assert res_bool["passed_count"] == 0

    float_code = "def merge_intervals(intervals):\n    return [[1.0, 2]]\n"
    res_float = evaluate_cases(float_code, "merge_intervals", [{"input": [[1, 2]], "expected": [[1, 2]]}])
    assert res_float["passed"] is False
    assert res_float["passed_count"] == 0


def test_merge_intervals_teamwork_retries_coder_and_passes(conn):
    keys = seed_demo_team(conn)
    res = run_teamwork_task(
        conn,
        agent_keys=keys,
        task=MERGE_INTERVALS_TASK,
        llm=LLMClient(mode="mock", scenario="normal"),
    )
    apply_task_reputation(conn, res)

    assert res["status"] == "completed"
    assert res["tester_valid"] is True
    assert res["retried"] is True
    assert res["attempts"] == 2
    assert res["passed_hidden"] is True
    assert get_agent(conn, "coder-a")["reputation"] == 40.0
    assert get_agent(conn, "planner-1")["reputation"] == 34.0
    assert get_agent(conn, "tester-1")["reputation"] == 35.0


def test_merge_intervals_wrong_tester_recovers_with_backup(conn):
    keys = seed_demo_team(conn)
    res = run_teamwork_task(
        conn,
        agent_keys=keys,
        task=MERGE_INTERVALS_TASK,
        llm=LLMClient(mode="mock", scenario="wrong_tester"),
    )
    apply_task_reputation(conn, res)

    assert res["status"] == "completed"
    assert [t["agent_id"] for t in res["rejected_testers"]] == ["tester-1"]
    assert res["tester"]["agent_id"] == "tester-2"
    assert get_agent(conn, "tester-1")["reputation"] == 22.0
    assert get_agent(conn, "tester-2")["reputation"] == 35.0


def test_merge_intervals_bad_coder_caught_by_hidden_tests(conn):
    keys = seed_demo_team(conn)
    res = run_teamwork_task(
        conn,
        agent_keys=keys,
        task=MERGE_INTERVALS_TASK,
        llm=LLMClient(mode="mock", scenario="bad_coder"),
    )
    apply_task_reputation(conn, res)

    assert res["status"] == "failed"
    assert res["passed_hidden"] is False
    assert get_agent(conn, "coder-a")["reputation"] == 18.0
