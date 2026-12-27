"""Subprocess runner for untrusted agent-written code.

Design goals:
- Child process NEVER receives expected answers; it only evaluates inputs and
  returns raw outputs (or exception type/message). The parent compares results.
- Child runs in a fresh, empty temporary directory.
- Child receives a minimal scrubbed environment (no API keys, no .env secrets,
  no private keys or database paths).
- Execution is bounded by a timeout and supports mid-task termination via a
  `should_stop` callback.

Honest security limitation:
This is a lightweight subprocess boundary, NOT an OS container or sandbox.
Malicious Python code running in the child process could still read files
accessible to the current user (such as private key files or the SQLite DB).
The per-run stdout marker stops accidental prints and naive spoofing, but
cannot stop malicious code inside the same Python process from inspecting
runner frames/locals to read the marker or overriding stdout.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

DEFAULT_TIMEOUT_SECONDS = 3.0

# Runner script executed in the child process via `python -I -c`.
# Notice it receives ONLY `code`, `func_name`, `inputs`, and a random stdout `marker`
# — never expected answers. Agent stdout is redirected so stray prints don't corrupt output.
_RUNNER_SCRIPT = r"""
import contextlib, io, json, sys

payload = json.loads(sys.stdin.read())
code = payload["code"]
func_name = payload["func_name"]
inputs = payload["inputs"]
marker = payload["marker"]

real_stdout = sys.stdout
buf = io.StringIO()
namespace = {}
try:
    with contextlib.redirect_stdout(buf):
        exec(compile(code, "<agent_submission>", "exec"), namespace)
except Exception as exc:
    real_stdout.write(marker + json.dumps({"compile_error": f"{type(exc).__name__}: {exc}"}) + "\n")
    real_stdout.flush()
    sys.exit(0)

func = namespace.get(func_name)
if not callable(func):
    real_stdout.write(marker + json.dumps({"compile_error": f"Missing callable '{func_name}'."}) + "\n")
    real_stdout.flush()
    sys.exit(0)

results = []
for raw_input in inputs:
    try:
        with contextlib.redirect_stdout(buf):
            value = func(raw_input)
        results.append({"ok": True, "value": value})
    except Exception as exc:
        results.append({"ok": False, "error_type": type(exc).__name__, "error": str(exc)})

real_stdout.write(marker + json.dumps({"results": results}) + "\n")
real_stdout.flush()
"""


def _values_match(actual: Any, expected: Any) -> bool:
    """Compare values strictly by Python type as well as value (so True != 1 and 1.0 != 1)."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _values_match(a, e) for a, e in zip(actual, expected)
        )
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _values_match(actual[k], expected[k]) for k in expected
        )
    return actual == expected


def build_clean_env() -> dict[str, str]:
    """Return a minimal environment without API keys or user secrets."""
    env: dict[str, str] = {
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    for key in ("PATH", "SYSTEMROOT", "WINDIR"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    return env


def run_function_inputs(
    code: str,
    func_name: str,
    inputs: list[Any],
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Run `func_name(inp)` for each input in a separate process and return raw outputs.

    Returns a dict with one of:
    - {"status": "ok", "results": [{"ok": bool, ...}, ...]}
    - {"status": "compile_error", "error": str}
    - {"status": "timeout", "error": str}
    - {"status": "stopped", "error": str}
    - {"status": "runtime_error", "error": str}
    """
    marker = f"__AGENTNET_OUT_{secrets.token_hex(16)}__:"
    child_payload = json.dumps(
        {
            "code": code,
            "func_name": func_name,
            "inputs": inputs,
            "marker": marker,
        }
    )

    with tempfile.TemporaryDirectory(prefix="agentnet_run_") as empty_dir:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _RUNNER_SCRIPT],
            cwd=empty_dir,
            env=build_clean_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None
        try:
            proc.stdin.write(child_payload)
            proc.stdin.close()
        except BrokenPipeError:
            pass

        deadline = time.monotonic() + timeout_seconds
        while proc.poll() is None:
            if should_stop is not None and should_stop():
                proc.kill()
                proc.wait(timeout=2)
                return {"status": "stopped", "error": "Execution halted by human stop command."}
            if time.monotonic() >= deadline:
                proc.kill()
                proc.wait(timeout=2)
                return {
                    "status": "timeout",
                    "error": f"Execution exceeded timeout ({timeout_seconds:.1f}s).",
                }
            time.sleep(0.05)

        stdout = proc.stdout.read() if proc.stdout else ""
        stderr = proc.stderr.read() if proc.stderr else ""

    if proc.returncode != 0:
        return {
            "status": "runtime_error",
            "error": (stderr.strip() or f"Process exited with code {proc.returncode}."),
        }

    marked_lines = [line for line in stdout.splitlines() if line.startswith(marker)]
    if not marked_lines:
        return {"status": "runtime_error", "error": "Runner output missing integrity marker."}
    try:
        parsed = json.loads(marked_lines[-1][len(marker) :])
    except json.JSONDecodeError as exc:
        return {"status": "runtime_error", "error": f"Malformed runner output: {exc}"}

    if "compile_error" in parsed:
        return {"status": "compile_error", "error": parsed["compile_error"]}

    return {"status": "ok", "results": parsed["results"]}


def evaluate_cases(
    code: str,
    func_name: str,
    cases: list[dict[str, Any]],
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Send ONLY case inputs to the child process, then compare outputs in the parent.

    Each case dict has:
    - {"input": <arg>, "expected": <val>}  OR
    - {"input": <arg>, "raises": "<ExceptionClassName>"}
    """
    inputs = [case["input"] for case in cases]
    run = run_function_inputs(
        code,
        func_name,
        inputs,
        timeout_seconds=timeout_seconds,
        should_stop=should_stop,
    )
    if run["status"] != "ok":
        return {
            "status": run["status"],
            "passed": False,
            "passed_count": 0,
            "total": len(cases),
            "failures": [{"reason": run["error"]}],
        }

    failures: list[dict[str, Any]] = []
    passed_count = 0
    for case, actual in zip(cases, run["results"]):
        inp = case["input"]
        if "raises" in case:
            expected_exc = case["raises"]
            if not actual["ok"] and actual["error_type"] == expected_exc:
                passed_count += 1
            else:
                failures.append(
                    {
                        "input": inp,
                        "expected": f"raises {expected_exc}",
                        "actual": (
                            f"returned {actual['value']!r}"
                            if actual["ok"]
                            else f"raised {actual['error_type']}: {actual['error']}"
                        ),
                    }
                )
        else:
            expected_val = case["expected"]
            if actual["ok"] and _values_match(actual["value"], expected_val):
                passed_count += 1
            else:
                failures.append(
                    {
                        "input": inp,
                        "expected": f"{expected_val!r} ({type(expected_val).__name__})",
                        "actual": (
                            f"{actual['value']!r} ({type(actual['value']).__name__})"
                            if actual["ok"]
                            else f"raised {actual['error_type']}: {actual['error']}"
                        ),
                    }
                )

    return {
        "status": "ok",
        "passed": passed_count == len(cases),
        "passed_count": passed_count,
        "total": len(cases),
        "failures": failures,
    }
