"""Phase 5 tests: mocked HTTP live LLM behavior, fence stripping, retries, key scrubbing, and stop-while-waiting."""

from __future__ import annotations

import json
import threading
import time

import pytest
import requests

from agentnet.cli import seed_demo_team
from agentnet.control import make_stop_checker, stop_all
from agentnet.db import connect, init_db
from agentnet.llm import (
    LLMAPIError,
    LLMClient,
    extract_json_array,
    strip_code_fences,
)
from agentnet.registry import get_agent
from agentnet.reputation import apply_task_reputation
from agentnet.teamwork import run_teamwork_task


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict | None = None, text: str = ""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


def _ok_reply(content: str) -> _FakeResponse:
    return _FakeResponse(200, {"choices": [{"message": {"content": content}}]})


def test_default_mode_is_mock_and_strips_fences():
    assert LLMClient().mode == "mock"
    fenced_py = "```python\ndef parse_duration(text):\n    return 0\n```"
    assert strip_code_fences(fenced_py).startswith("def parse_duration")

    fenced_json = 'Sure! Here you go:\n```json\n[{"input": "1m", "expected": 60}]\n```'
    assert extract_json_array(fenced_json) == [{"input": "1m", "expected": 60}]
    assert extract_json_array("not json at all") == []


def test_live_mode_retries_rate_limit_and_handles_markdown_fences(monkeypatch):
    valid_tests = json.dumps(
        [
            {"input": "1h 30m", "expected": 5400},
            {"input": "45s", "expected": 45},
            {"input": "2H 5m", "expected": 7500},
            {"input": "1h 2h", "raises": "ValueError"},
        ]
    )
    valid_code = """```python
import re
def parse_duration(text: str) -> int:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("bad")
    units = {"h": 3600, "m": 60, "s": 1}
    total, pos, seen = 0, 0, set()
    for m in re.finditer(r"(\\d+)\\s*([hms])", text.strip(), re.I):
        if text.strip()[pos:m.start()].strip():
            raise ValueError("junk")
        u = m.group(2).lower()
        if u in seen:
            raise ValueError("dup")
        seen.add(u)
        total += int(m.group(1)) * units[u]
        pos = m.end()
    if not seen or text.strip()[pos:].strip():
        raise ValueError("bad")
    return total
```"""
    responses = iter(
        [
            _FakeResponse(429, text="rate limited"),
            _ok_reply("Spec: parse h/m/s into seconds."),
            _ok_reply(f"```json\n{valid_tests}\n```"),
            _ok_reply(valid_code),
        ]
    )

    monkeypatch.setattr(requests, "post", lambda *a, **kw: next(responses))
    conn = connect(":memory:")
    init_db(conn)
    keys = seed_demo_team(conn)
    llm = LLMClient(
        mode="live",
        api_key="SECRET_TEST_KEY_12345",
        base_url="https://example.invalid/openai",
        model="fake-model",
        retry_backoff_seconds=0.01,
    )
    res = run_teamwork_task(conn, agent_keys=keys, llm=llm)
    apply_task_reputation(conn, res)

    assert res["status"] == "completed"
    assert res["passed_hidden"] is True
    assert get_agent(conn, "coder-a")["reputation"] == 40.0
    conn.close()


def test_api_failure_never_leaks_key_and_does_not_change_reputation(monkeypatch):
    secret = "FAKE-TEST-KEY-999"
    monkeypatch.setattr(
        requests,
        "post",
        lambda *a, **kw: _FakeResponse(401, text=f"Invalid API key: {secret} (Bearer {secret})"),
    )
    conn = connect(":memory:")
    init_db(conn)
    keys = seed_demo_team(conn)
    llm = LLMClient(
        mode="live",
        api_key=secret,
        base_url="https://example.invalid/openai",
        model="fake-model",
        retry_backoff_seconds=0.01,
    )
    res = run_teamwork_task(conn, agent_keys=keys, llm=llm)
    changes = apply_task_reputation(conn, res)

    assert res["status"] == "api_error"
    assert res["interrupted"] is True
    assert secret not in res["stop_reason"]
    assert "[REDACTED]" in res["stop_reason"]
    assert changes == []
    assert get_agent(conn, "planner-1")["reputation"] == 30.0
    assert get_agent(conn, "coder-a")["reputation"] == 30.0
    conn.close()


def test_timeout_retries_then_raises_clean_api_error(monkeypatch):
    calls = {"n": 0}

    def slow_fail(*a, **kw):
        calls["n"] += 1
        raise requests.Timeout("timed out")

    monkeypatch.setattr(requests, "post", slow_fail)
    llm = LLMClient(
        mode="live",
        api_key="SECRET_ABC",
        base_url="https://example.invalid/openai",
        max_retries=2,
        retry_backoff_seconds=0.01,
    )
    with pytest.raises(LLMAPIError, match="timed out"):
        llm.plan_task("hello")
    assert calls["n"] == 3


def test_syntax_error_and_missing_function_from_llm_are_caught(monkeypatch):
    valid_4 = json.dumps([
        {"input": "1m", "expected": 60},
        {"input": "2h", "expected": 7200},
        {"input": "5s", "expected": 5},
        {"input": "-1s", "raises": "ValueError"},
    ])
    responses = iter(
        [
            _ok_reply("Spec text"),
            _ok_reply(valid_4),
            _ok_reply("def parse_duration(:\n    broken syntax"),
            _ok_reply("def wrong_name(x): return 1"),
        ]
    )
    monkeypatch.setattr(requests, "post", lambda *a, **kw: next(responses))
    conn = connect(":memory:")
    init_db(conn)
    keys = seed_demo_team(conn)
    llm = LLMClient(
        mode="live",
        api_key="SECRET_XYZ",
        base_url="https://example.invalid/openai",
        retry_backoff_seconds=0.01,
    )
    res = run_teamwork_task(conn, agent_keys=keys, llm=llm)
    assert res["status"] == "failed"
    assert res["attempts"] == 2
    assert res["passed_hidden"] is False
    assert res["hidden_eval"]["status"] == "compile_error"
    conn.close()


def test_human_stop_interrupts_while_waiting_for_llm_response(monkeypatch, tmp_path):
    db_path = tmp_path / "llm_stop.db"
    c1 = connect(db_path)
    init_db(c1)
    keys = seed_demo_team(c1)

    def hanging_post(*a, **kw):
        time.sleep(5.0)
        return _ok_reply("too late")

    monkeypatch.setattr(requests, "post", hanging_post)

    def trigger_stop():
        time.sleep(0.25)
        c2 = connect(db_path)
        try:
            stop_all(c2, reason="stop during LLM call")
        finally:
            c2.close()

    t = threading.Thread(target=trigger_stop)
    t.start()
    llm = LLMClient(
        mode="live",
        api_key="SECRET_WAIT",
        base_url="https://example.invalid/openai",
        timeout_seconds=10.0,
    )
    start = time.monotonic()
    res = run_teamwork_task(c1, agent_keys=keys, llm=llm, should_stop=make_stop_checker(c1))
    elapsed = time.monotonic() - start
    t.join(timeout=2.0)

    assert res["status"] == "stopped"
    assert res["interrupted"] is True
    assert apply_task_reputation(c1, res) == []
    assert elapsed < 2.0
    assert get_agent(c1, "planner-1")["reputation"] == 30.0
    c1.close()
