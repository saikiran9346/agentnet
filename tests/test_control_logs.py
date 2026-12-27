"""Phase 4 tests: stop before task, stop mid-task (incl. subprocess kill), resume, and readable logs."""

from __future__ import annotations

import threading
import time

import pytest

from agentnet.audit import format_event_plain, read_events, verify_chain
from agentnet.cli import seed_demo_team
from agentnet.control import make_stop_checker, resume_agent, resume_all, stop_agent, stop_all
from agentnet.crypto import AgentStoppedError, sign_envelope, verify_envelope
from agentnet.db import connect, init_db
from agentnet.discovery import discover_agent
from agentnet.llm import LLMClient
from agentnet.registry import get_agent
from agentnet.reputation import apply_task_reputation
from agentnet.sandbox import evaluate_cases
from agentnet.teamwork import run_teamwork_task


@pytest.fixture()
def conn():
    db = connect(":memory:")
    init_db(db)
    yield db
    db.close()


def test_stop_before_task_blocks_discovery_and_messages_and_resume_restores(conn):
    keys = seed_demo_team(conn)

    stop_agent(conn, "coder-a", reason="suspicious behavior")
    chosen, decisions = discover_agent(
        conn, role="coder", required_skill="python", required_permission="submit_code"
    )
    assert chosen["agent_id"] == "coder-b"
    by_id = {d["agent_id"]: d for d in decisions}
    assert by_id["coder-a"]["eligible"] is False
    assert "status=stopped" in by_id["coder-a"]["reason"]

    # Stopped agent cannot send signed messages.
    env = sign_envelope(keys["coder-a"], "coder-a", "ping", {"hello": "world"})
    with pytest.raises(AgentStoppedError):
        verify_envelope(conn, env)

    # Resuming restores both messaging and discovery eligibility.
    resume_agent(conn, "coder-a", reason="cleared after review")
    fresh_env = sign_envelope(keys["coder-a"], "coder-a", "ping", {"hello": "back"})
    assert verify_envelope(conn, fresh_env)["sender_id"] == "coder-a"
    chosen_after, _ = discover_agent(
        conn, role="coder", required_skill="python", required_permission="submit_code"
    )
    assert chosen_after["agent_id"] == "coder-a"


def test_global_stop_blocks_starting_task_and_no_reputation_changes(conn):
    keys = seed_demo_team(conn)
    stop_all(conn, reason="incident response")

    res = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    assert res["status"] == "stopped"
    assert res["interrupted"] is True
    assert apply_task_reputation(conn, res) == []
    assert get_agent(conn, "coder-a")["reputation"] == 30.0
    assert get_agent(conn, "planner-1")["reputation"] == 30.0

    # Resume all lets a fresh task complete normally.
    resume_all(conn, reason="all clear")
    res2 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    assert res2["status"] == "completed"
    apply_task_reputation(conn, res2)
    assert get_agent(conn, "coder-a")["reputation"] == 40.0


def test_mid_task_stop_from_second_connection_halts_without_reputation_change(tmp_path):
    db_path = tmp_path / "live_stop.db"
    setup_conn = connect(db_path)
    init_db(setup_conn)
    keys = seed_demo_team(setup_conn)
    setup_conn.close()

    holder: dict = {}

    def worker():
        wconn = connect(db_path)
        try:
            res = run_teamwork_task(
                wconn,
                agent_keys=keys,
                llm=LLMClient(mode="mock", scenario="normal"),
                slow_delay=0.35,
            )
            holder["changes"] = apply_task_reputation(wconn, res)
            holder["result"] = res
        finally:
            wconn.close()

    t = threading.Thread(target=worker)
    t.start()
    time.sleep(0.25)

    # Second connection stops coder-a mid-task (simulates Terminal 2).
    ctl_conn = connect(db_path)
    stop_agent(ctl_conn, "coder-a", reason="live demo stop")
    ctl_conn.close()
    t.join(timeout=5.0)

    assert not t.is_alive()
    assert holder["result"]["status"] == "stopped"
    assert holder["result"]["interrupted"] is True
    assert holder["changes"] == []

    check_conn = connect(db_path)
    assert get_agent(check_conn, "coder-a")["reputation"] == 30.0
    assert get_agent(check_conn, "planner-1")["reputation"] == 30.0
    assert get_agent(check_conn, "tester-1")["reputation"] == 30.0
    ok, _, _ = verify_chain(check_conn)
    assert ok is True
    check_conn.close()


def test_mid_subprocess_stop_kills_running_child_process(tmp_path):
    db_path = tmp_path / "proc_stop.db"
    c1 = connect(db_path)
    init_db(c1)

    def trigger_stop():
        time.sleep(0.25)
        c2 = connect(db_path)
        try:
            stop_all(c2, reason="kill runaway subprocess")
        finally:
            c2.close()

    t = threading.Thread(target=trigger_stop)
    t.start()
    start = time.monotonic()
    infinite_code = "def parse_duration(text):\n    while True: pass\n"
    res = evaluate_cases(
        infinite_code,
        "parse_duration",
        [{"input": "1s", "expected": 1}],
        timeout_seconds=5.0,
        should_stop=make_stop_checker(c1),
    )
    elapsed = time.monotonic() - start
    t.join(timeout=2.0)
    c1.close()

    assert res["status"] == "stopped"
    assert res["passed"] is False
    assert elapsed < 2.0


def test_readable_log_filters_by_task_and_agent(conn):
    keys = seed_demo_team(conn)
    t1 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    apply_task_reputation(conn, t1)

    task_events = read_events(conn, task_id=t1["task_id"])
    assert len(task_events) >= 4
    lines = [format_event_plain(e) for e in task_events]
    assert any("plan submitted" in line for line in lines)
    assert any("task finished" in line for line in lines)

    coder_events = read_events(conn, agent_id="coder-a")
    assert coder_events
    assert all(
        "coder-a" in format_event_plain(e)
        or "coder-a" in (e["details"].get("planner"), e["details"].get("coder"), e["details"].get("tester"))
        or any(d.get("agent_id") == "coder-a" for d in e["details"].get("decisions", []))
        for e in coder_events
    )
    ok, _, _ = verify_chain(conn)
    assert ok is True
