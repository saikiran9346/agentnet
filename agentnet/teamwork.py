"""Modular, task-agnostic three-agent teamwork workflow."""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
import uuid
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentnet.audit import log_event
from agentnet.control import make_stop_checker
from agentnet.crypto import AgentStoppedError, sign_envelope, verify_envelope
from agentnet.discovery import NoEligibleAgentError, discover_agent
from agentnet.llm import LLMAPIError, LLMClient
from agentnet.sandbox import evaluate_cases
from agentnet.task_spec import RoleRequirement, TaskSpec
from tasks.parse_duration.spec import PARSE_DURATION_TASK

MIN_TESTER_CASES = 4
MAX_TESTER_ATTEMPTS = 2


def _validate_tester_cases(
    cases: list[dict[str, Any]],
    reference_fn: Callable[[Any], Any],
) -> dict[str, Any]:
    """Validate that tester cases are non-trivial (>=4 distinct, >=1 error) and match reference_fn."""
    if not isinstance(cases, list) or not cases:
        return {
            "status": "ok",
            "passed": False,
            "passed_count": 0,
            "total": 0,
            "failures": [{"reason": "Tester returned no valid test cases."}],
        }

    distinct_inputs: set[str] = set()
    has_error_case = False
    failures: list[dict[str, Any]] = []
    passed_count = 0

    for case in cases:
        if not isinstance(case, dict) or "input" not in case:
            failures.append({"reason": f"Malformed test case: {case!r}"})
            continue
        inp = case["input"]
        distinct_inputs.add(json.dumps(inp, sort_keys=True, default=repr))
        try:
            actual = reference_fn(inp)
            actual_err: str | None = None
        except Exception as exc:
            actual = None
            actual_err = type(exc).__name__

        if "raises" in case:
            has_error_case = True
            if actual_err == case["raises"]:
                passed_count += 1
            else:
                failures.append(
                    {
                        "input": inp,
                        "expected": f"raises {case['raises']}",
                        "actual": f"raised {actual_err}" if actual_err else f"returned {actual!r}",
                    }
                )
        elif "expected" in case:
            if actual_err is None and type(actual) is type(case["expected"]) and actual == case["expected"]:
                passed_count += 1
            else:
                failures.append(
                    {
                        "input": inp,
                        "expected": f"{case['expected']!r} ({type(case['expected']).__name__})",
                        "actual": (
                            f"raised {actual_err}"
                            if actual_err
                            else f"{actual!r} ({type(actual).__name__})"
                        ),
                    }
                )
        else:
            failures.append({"reason": f"Test case missing 'expected' or 'raises': {case!r}"})

    if len(distinct_inputs) < MIN_TESTER_CASES:
        failures.append(
            {"reason": f"Need at least {MIN_TESTER_CASES} distinct test inputs (got {len(distinct_inputs)})."}
        )
    if not has_error_case:
        failures.append({"reason": "Tester suite must include at least 1 error ('raises') case."})

    return {
        "status": "ok",
        "passed": passed_count == len(cases) and not failures,
        "passed_count": passed_count,
        "total": len(cases),
        "failures": failures,
    }


def _format_feedback(eval_result: dict[str, Any]) -> str:
    lines = []
    for fail in eval_result.get("failures", []):
        if "reason" in fail:
            lines.append(f"- {fail['reason']}")
        else:
            lines.append(f"- Input {fail['input']!r}: expected {fail['expected']}, got {fail['actual']}")
    return "\n".join(lines)


def _save_task(
    conn: sqlite3.Connection,
    *,
    task_id: str,
    task_name: str,
    planner_id: str,
    coder_id: str,
    tester_id: str,
    rejected_tester_id: str | None,
    status: str,
    attempts: int,
    tester_valid: bool,
    passed_hidden: bool,
    hidden_seed: int | None,
    planner_spec: str,
    submitted_code: str,
    hidden_failures: list[dict[str, Any]],
    summary: str,
    created_at: float,
) -> None:
    now = round(time.time(), 6)
    conn.execute(
        """
        INSERT INTO tasks
            (task_id, name, planner_id, coder_id, tester_id, rejected_tester_id,
             status, attempts, tester_valid, passed_hidden, hidden_seed,
             planner_spec, submitted_code, hidden_failures_json, summary, created_at, completed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            task_id,
            task_name,
            planner_id,
            coder_id,
            tester_id,
            rejected_tester_id,
            status,
            attempts,
            int(tester_valid),
            int(passed_hidden),
            hidden_seed,
            planner_spec,
            submitted_code,
            json.dumps(hidden_failures),
            summary,
            created_at,
            now,
        ),
    )
    conn.commit()


def _discover_role(
    conn: sqlite3.Connection,
    req: RoleRequirement,
    *,
    min_reputation: float | None,
    exclude_ids: set[str] | None = None,
    task_id: str = "",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    effective_min = req.min_reputation if min_reputation is None else float(min_reputation)
    return discover_agent(
        conn,
        role=req.role,
        required_skill=req.skill,
        required_permission=req.permission,
        min_reputation=effective_min,
        exclude_ids=exclude_ids,
        task_id=task_id,
    )


def _send_and_verify(
    conn: sqlite3.Connection,
    agent_keys: dict[str, Ed25519PrivateKey],
    sender_id: str,
    msg_type: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    env = sign_envelope(agent_keys[sender_id], sender_id, msg_type, payload)
    return verify_envelope(conn, env)


def _run_planner_stage(
    conn: sqlite3.Connection,
    task: TaskSpec,
    planner: dict[str, Any],
    agent_keys: dict[str, Ed25519PrivateKey],
    llm: LLMClient,
    *,
    task_id: str,
    stop_fn: Callable[[], bool],
    emit: Callable[[str], None],
) -> str:
    spec_text = llm.plan_task(task.prompt, task=task, should_stop=stop_fn)
    body = _send_and_verify(
        conn, agent_keys, planner["agent_id"], "plan", {"task_id": task_id, "spec": spec_text}
    )
    log_event(conn, actor=planner["agent_id"], action="plan_submitted", target=task_id, reason="signed specification verified")
    emit(f"Planner {planner['agent_id']} submitted signed spec.")
    return body["payload"]["spec"]


def _run_tester_stage(
    conn: sqlite3.Connection,
    task: TaskSpec,
    spec_text: str,
    tester: dict[str, Any],
    tester_decisions: list[dict[str, Any]],
    agent_keys: dict[str, Ed25519PrivateKey],
    llm: LLMClient,
    *,
    min_reputation: float | None,
    task_id: str,
    active_ids: list[str],
    stop_fn: Callable[[], bool],
    emit: Callable[[str], None],
) -> tuple[dict[str, Any], bool, list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    rejected_testers: list[dict[str, Any]] = []
    tester_cases: list[dict[str, Any]] = []
    excluded: set[str] = set()
    ref_check: dict[str, Any] = {"passed": False, "passed_count": 0, "total": 0, "failures": []}

    for attempt in range(1, MAX_TESTER_ATTEMPTS + 1):
        if attempt > 1:
            try:
                tester, more = _discover_role(
                    conn, task.tester, min_reputation=min_reputation, exclude_ids=excluded, task_id=task_id
                )
                active_ids.append(tester["agent_id"])
                tester_decisions.extend(more)
                emit(f"Discovered backup tester={tester['agent_id']} (rep={tester['reputation']:.1f}).")
            except NoEligibleAgentError:
                emit("No backup tester available; proceeding with hidden tests only.")
                break

        proposed = llm.write_tests(
            spec_text, task=task, tester_id=tester["agent_id"], attempt=attempt, should_stop=stop_fn
        )
        body = _send_and_verify(
            conn, agent_keys, tester["agent_id"], "test_suite", {"task_id": task_id, "cases": proposed}
        )
        tester_cases = body["payload"]["cases"]
        ref_check = _validate_tester_cases(tester_cases, task.reference_fn)

        if ref_check["passed"]:
            log_event(
                conn,
                actor=tester["agent_id"],
                action="tests_validated",
                target=task_id,
                reason=f"all {ref_check['total']} tester cases matched reference solution",
            )
            emit(
                f"Tester {tester['agent_id']} tests VALID ({ref_check['passed_count']}/{ref_check['total']} matched reference)."
            )
            return tester, True, tester_cases, rejected_testers, ref_check

        rejected_testers.append(tester)
        excluded.add(tester["agent_id"])
        log_event(
            conn,
            actor=tester["agent_id"],
            action="tests_rejected",
            target=task_id,
            reason="tester cases disagreed with reference solution or failed minimum checks",
            details={"failures": ref_check["failures"]},
        )
        emit(
            f"Tester {tester['agent_id']} CAUGHT WRONG ({ref_check['passed_count']}/{ref_check['total']} matched reference). Recording and switching tester."
        )

    return tester, False, tester_cases, rejected_testers, ref_check


def _run_coder_with_retry(
    conn: sqlite3.Connection,
    task: TaskSpec,
    spec_text: str,
    coder: dict[str, Any],
    tester_valid: bool,
    tester_cases: list[dict[str, Any]],
    agent_keys: dict[str, Ed25519PrivateKey],
    llm: LLMClient,
    *,
    task_id: str,
    coder_code_override: str | None,
    stop_fn: Callable[[], bool],
    pause: Callable[[str], None],
    emit: Callable[[str], None],
) -> tuple[str, int, bool, dict[str, Any] | None]:
    code = (
        coder_code_override
        if coder_code_override is not None
        else llm.write_code(spec_text, task=task, attempt=1, should_stop=stop_fn)
    )
    attempts = 1
    _send_and_verify(
        conn, agent_keys, coder["agent_id"], "code_submission", {"task_id": task_id, "attempt": 1, "code": code}
    )
    log_event(conn, actor=coder["agent_id"], action="code_submitted", target=task_id, reason="attempt 1 signed submission verified")
    pause("after_coder_1")

    if not tester_valid:
        return code, attempts, False, None

    tester_eval = evaluate_cases(code, task.func_name, tester_cases, should_stop=stop_fn)
    if tester_eval["status"] == "stopped":
        raise InterruptedError("Stopped during tester execution.")

    if tester_eval["passed"] or coder_code_override is not None:
        emit(f"Attempt 1 tester result: {tester_eval['passed_count']}/{tester_eval['total']} passed.")
        return code, attempts, False, tester_eval

    feedback = _format_feedback(tester_eval)
    emit(
        f"Attempt 1 failed tester ({tester_eval['passed_count']}/{tester_eval['total']}). Sending feedback to {coder['agent_id']} for 1 retry."
    )
    log_event(
        conn,
        actor="system",
        action="coder_retry_requested",
        target=coder["agent_id"],
        reason=f"tester caught failure ({tester_eval['passed_count']}/{tester_eval['total']})",
        details={"task_id": task_id, "feedback": feedback},
    )
    pause("before_coder_retry")

    code = llm.write_code(spec_text, task=task, attempt=2, feedback=feedback, should_stop=stop_fn)
    attempts = 2
    _send_and_verify(
        conn, agent_keys, coder["agent_id"], "code_submission", {"task_id": task_id, "attempt": 2, "code": code}
    )
    log_event(conn, actor=coder["agent_id"], action="code_submitted", target=task_id, reason="attempt 2 (retry) signed submission verified")

    tester_eval = evaluate_cases(code, task.func_name, tester_cases, should_stop=stop_fn)
    if tester_eval["status"] == "stopped":
        raise InterruptedError("Stopped during tester retry execution.")
    emit(f"Attempt 2 tester result: {tester_eval['passed_count']}/{tester_eval['total']} passed.")
    return code, attempts, True, tester_eval


def run_teamwork_task(
    conn: sqlite3.Connection,
    *,
    agent_keys: dict[str, Ed25519PrivateKey],
    task: TaskSpec = PARSE_DURATION_TASK,
    llm: LLMClient | None = None,
    min_reputation: float | None = None,
    hidden_seed: int | None = None,
    should_stop: Callable[[], bool] | None = None,
    coder_code_override: str | None = None,
    slow_delay: float = 0.0,
    on_progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run one complete planner -> tester -> coder (with retry) -> hidden-tests task."""
    llm = llm or LLMClient(mode="mock")
    task_id = f"task-{uuid.uuid4().hex[:8]}"
    used_seed = secrets.randbits(32) if hidden_seed is None else int(hidden_seed)
    created_at = round(time.time(), 6)
    transcript: list[str] = []
    active_ids: list[str] = []
    stop_fn = should_stop if should_stop is not None else make_stop_checker(conn, lambda: active_ids)

    planner: dict[str, Any] | None = None
    coder: dict[str, Any] | None = None
    tester: dict[str, Any] | None = None
    planner_decisions: list[dict[str, Any]] = []
    coder_decisions: list[dict[str, Any]] = []
    tester_decisions: list[dict[str, Any]] = []
    rejected_testers: list[dict[str, Any]] = []
    attempts = 0
    tester_valid = False
    planner_spec_saved = ""
    submitted_code_saved = ""

    def emit(msg: str) -> None:
        transcript.append(msg)
        if on_progress is not None:
            on_progress(msg)

    def check_stop(stage: str) -> None:
        if stop_fn():
            raise InterruptedError(f"Stopped at stage '{stage}' by human control.")

    def pause(stage: str) -> None:
        if slow_delay <= 0:
            check_stop(stage)
            return
        deadline = time.monotonic() + slow_delay
        while time.monotonic() < deadline:
            check_stop(stage)
            time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        check_stop(stage)

    def _finish_halted(status_name: str, action_name: str, actor_name: str, reason: str) -> dict[str, Any]:
        if planner is not None and coder is not None and tester is not None:
            _save_task(
                conn,
                task_id=task_id,
                task_name=task.name,
                planner_id=planner["agent_id"],
                coder_id=coder["agent_id"],
                tester_id=tester["agent_id"],
                rejected_tester_id=rejected_testers[0]["agent_id"] if rejected_testers else None,
                status=status_name,
                attempts=attempts,
                tester_valid=tester_valid,
                passed_hidden=False,
                hidden_seed=used_seed,
                planner_spec=planner_spec_saved,
                submitted_code=submitted_code_saved,
                hidden_failures=[],
                summary=f"{status_name}: {reason}",
                created_at=created_at,
            )
        log_event(
            conn,
            actor=actor_name,
            action=action_name,
            target=task_id,
            reason=reason,
            details={
                "task_id": task_id,
                "planner": planner["agent_id"] if planner else None,
                "coder": coder["agent_id"] if coder else None,
                "tester": tester["agent_id"] if tester else None,
            },
        )
        emit(f"Task {task_id} {status_name.upper()}: {reason}")
        return {
            "task_id": task_id,
            "status": status_name,
            "interrupted": True,
            "stop_reason": reason,
            "planner": planner,
            "coder": coder,
            "tester": tester,
            "planner_decisions": planner_decisions,
            "coder_decisions": coder_decisions,
            "tester_decisions": tester_decisions,
            "attempts": attempts,
            "retried": False,
            "tester_valid": tester_valid,
            "rejected_testers": rejected_testers,
            "tester_eval": None,
            "tester_ref_check": None,
            "hidden_eval": None,
            "hidden_seed": used_seed,
            "planner_spec": planner_spec_saved,
            "submitted_code": submitted_code_saved,
            "passed_hidden": False,
            "transcript": transcript,
        }

    try:
        # 1. Discovery driven by TaskSpec requirements
        check_stop("discovery")
        planner, planner_decisions = _discover_role(conn, task.planner, min_reputation=min_reputation, task_id=task_id)
        active_ids.append(planner["agent_id"])
        coder, coder_decisions = _discover_role(conn, task.coder, min_reputation=min_reputation, task_id=task_id)
        active_ids.append(coder["agent_id"])
        tester, tester_decisions = _discover_role(conn, task.tester, min_reputation=min_reputation, task_id=task_id)
        active_ids.append(tester["agent_id"])
        emit(
            f"Discovered planner={planner['agent_id']} (rep={planner['reputation']:.1f}), "
            f"coder={coder['agent_id']} (rep={coder['reputation']:.1f}), "
            f"tester={tester['agent_id']} (rep={tester['reputation']:.1f})"
        )
        pause("after_discovery")

        # 2. Planner writes spec (signed & verified).
        # Always combine official TaskSpec requirements with planner output so
        # the planner can enrich the spec without silently dropping any rule.
        check_stop("planner")
        planner_spec_saved = _run_planner_stage(
            conn, task, planner, agent_keys, llm, task_id=task_id, stop_fn=stop_fn, emit=emit
        )
        combined_spec = (
            f"OFFICIAL TASK REQUIREMENTS (must all be satisfied; cannot be dropped):\n{task.prompt}\n\n"
            f"PLANNER SPECIFICATION:\n{planner_spec_saved}"
        )
        pause("after_planner")

        # 3. Tester writes suite validated against reference (backup tester if caught wrong)
        check_stop("tester")
        tester, tester_valid, tester_cases, rejected_testers, ref_check = _run_tester_stage(
            conn, task, combined_spec, tester, tester_decisions, agent_keys, llm,
            min_reputation=min_reputation, task_id=task_id, active_ids=active_ids,
            stop_fn=stop_fn, emit=emit,
        )
        pause("after_tester")

        # 4 & 5. Coder writes attempt 1 (+ 1 retry if valid tester catches failure)
        check_stop("coder_attempt_1")
        code, attempts, retried, tester_eval = _run_coder_with_retry(
            conn, task, combined_spec, coder, tester_valid, tester_cases, agent_keys, llm,
            task_id=task_id, coder_code_override=coder_code_override,
            stop_fn=stop_fn, pause=pause, emit=emit,
        )
        submitted_code_saved = code
        pause("before_hidden_tests")

        # 6. System-owned hidden tests decide final outcome
        check_stop("hidden_tests")
        hidden_cases = task.build_hidden_cases_fn(used_seed)
        hidden_eval = evaluate_cases(code, task.func_name, hidden_cases, should_stop=stop_fn)
        if hidden_eval["status"] == "stopped":
            raise InterruptedError("Stopped during hidden-test execution.")
    except (InterruptedError, AgentStoppedError) as exc:
        return _finish_halted("stopped", "task_stopped", "human", str(exc))
    except LLMAPIError as exc:
        return _finish_halted("api_error", "task_api_error", "system", str(exc))

    passed_hidden = hidden_eval["passed"]
    status = "completed" if passed_hidden else "failed"
    summary = (
        f"hidden={hidden_eval['passed_count']}/{hidden_eval['total']} "
        f"seed={used_seed} tester_valid={tester_valid} attempts={attempts} status={status}"
    )
    emit(f"Hidden tests (seed={used_seed}, incl. random inputs): {hidden_eval['passed_count']}/{hidden_eval['total']} -> {status.upper()}.")

    _save_task(
        conn,
        task_id=task_id,
        task_name=task.name,
        planner_id=planner["agent_id"],
        coder_id=coder["agent_id"],
        tester_id=tester["agent_id"],
        rejected_tester_id=rejected_testers[0]["agent_id"] if rejected_testers else None,
        status=status,
        attempts=attempts,
        tester_valid=tester_valid,
        passed_hidden=passed_hidden,
        hidden_seed=used_seed,
        planner_spec=planner_spec_saved,
        submitted_code=submitted_code_saved,
        hidden_failures=hidden_eval["failures"],
        summary=summary,
        created_at=created_at,
    )
    log_event(
        conn,
        actor="system",
        action="task_finished",
        target=task_id,
        reason=summary,
        details={
            "task_id": task_id,
            "planner": planner["agent_id"],
            "coder": coder["agent_id"],
            "tester": tester["agent_id"],
            "hidden_seed": used_seed,
            "hidden_status": hidden_eval["status"],
            "hidden_failures": hidden_eval["failures"][:5],
        },
    )

    return {
        "task_id": task_id,
        "status": status,
        "interrupted": False,
        "planner": planner,
        "coder": coder,
        "tester": tester,
        "planner_decisions": planner_decisions,
        "coder_decisions": coder_decisions,
        "tester_decisions": tester_decisions,
        "attempts": attempts,
        "retried": retried,
        "tester_valid": tester_valid,
        "rejected_testers": rejected_testers,
        "tester_eval": tester_eval,
        "tester_ref_check": ref_check,
        "hidden_eval": hidden_eval,
        "hidden_seed": used_seed,
        "planner_spec": planner_spec_saved,
        "submitted_code": submitted_code_saved,
        "passed_hidden": passed_hidden,
        "transcript": transcript,
    }
