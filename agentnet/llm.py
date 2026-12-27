"""Single LLM interface for all agents (mock default; Gemini OpenAI-compatible live mode).

Mock mode is ALWAYS the default. Live mode is only used when explicitly requested
(e.g. `LLMClient(mode="live")` or CLI `--llm live`).
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Callable

import requests
from dotenv import load_dotenv

DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"

# First-attempt mock code intentionally forgets duplicate-unit checks so the
# tester catches it and the coder retry meaningfully fixes it.
_MOCK_CODE_ATTEMPT_1 = '''
import re

def parse_duration(text: str) -> int:
    if not isinstance(text, str):
        raise ValueError("Expected a string")
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty duration")
    units = {"h": 3600, "m": 60, "s": 1}
    total = 0
    pos = 0
    found = False
    for m in re.finditer(r"(\\d+)\\s*([hms])", cleaned, re.IGNORECASE):
        if cleaned[pos:m.start()].strip():
            raise ValueError("Unexpected text")
        total += int(m.group(1)) * units[m.group(2).lower()]
        pos = m.end()
        found = True
    if not found or cleaned[pos:].strip():
        raise ValueError("Invalid duration")
    return total
'''.strip()

_MOCK_CODE_ATTEMPT_2 = '''
import re

def parse_duration(text: str) -> int:
    if not isinstance(text, str):
        raise ValueError("Expected a string")
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty duration")
    units = {"h": 3600, "m": 60, "s": 1}
    total = 0
    pos = 0
    seen = set()
    for m in re.finditer(r"(\\d+)\\s*([hms])", cleaned, re.IGNORECASE):
        if cleaned[pos:m.start()].strip():
            raise ValueError("Unexpected text")
        unit = m.group(2).lower()
        if unit in seen:
            raise ValueError(f"Duplicate unit: {unit}")
        seen.add(unit)
        total += int(m.group(1)) * units[unit]
        pos = m.end()
    if not seen or cleaned[pos:].strip():
        raise ValueError("Invalid duration")
    return total
'''.strip()

_MOCK_BAD_CODE = '''
def parse_duration(text: str) -> int:
    # Plausible-looking but wrong: ignores hours/minutes and never validates bad input.
    digits = "".join(ch for ch in str(text) if ch.isdigit())
    return int(digits) if digits else 0
'''.strip()

_MOCK_VALID_TESTS = [
    {"input": "1h 30m", "expected": 5400},
    {"input": "45s", "expected": 45},
    {"input": "2H 10m 5s", "expected": 7805},
    {"input": "1h 2h", "raises": "ValueError"},
    {"input": "-10s", "raises": "ValueError"},
    {"input": "bad", "raises": "ValueError"},
]

_MOCK_WRONG_TESTS = [
    {"input": "1h", "expected": 60},  # Wrong! 1h is 3600 seconds, not 60.
    {"input": "30s", "expected": 30},
]

_FENCE_RE = re.compile(r"^\s*```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)\n\s*```\s*$", re.DOTALL)


class LLMAPIError(RuntimeError):
    """Raised when the live LLM provider fails (timeout, rate limit, auth, bad response).

    API failures are NOT the agent's fault and must never alter reputation.
    """


def _scrub_secret(text: str, secret: str) -> str:
    """Remove API key literals and bearer tokens from error text."""
    cleaned = str(text)
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]+", r"\1[REDACTED]", cleaned, flags=re.IGNORECASE)
    return cleaned


def strip_code_fences(text: str) -> str:
    """Remove outer markdown code fences (```python ... ``` or ```json ... ```) if present."""
    stripped = text.strip()
    match = _FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    # Handle cases where prose wraps a fenced block.
    inner = re.search(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)\n\s*```", stripped, re.DOTALL)
    if inner:
        return inner.group(1).strip()
    return stripped


def extract_json_array(text: str) -> list[dict[str, Any]]:
    """Parse a JSON array from an LLM reply (handling markdown fences cleanly)."""
    cleaned = strip_code_fences(text)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        # Try locating the first [...] slice if extra commentary was returned.
        start = cleaned.find("[")
        end = cleaned.rfind("]")
        if start == -1 or end == -1 or end <= start:
            return []
        try:
            parsed = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


class LLMClient:
    """Provider-agnostic LLM gateway (defaults to 'mock' unless explicitly set to 'live')."""

    def __init__(
        self,
        *,
        mode: str = "mock",
        scenario: str = "normal",
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 1.0,
    ) -> None:
        self.mode = mode.strip().lower()
        if self.mode not in ("mock", "live"):
            raise ValueError(f"Invalid LLM mode '{mode}'. Use 'mock' or 'live'.")
        self.scenario = scenario
        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = int(max_retries)
        self.retry_backoff_seconds = float(retry_backoff_seconds)

        if self.mode == "live":
            # Load .env silently without overriding already-set environment variables.
            load_dotenv(override=False)
            self._api_key = (api_key if api_key is not None else os.getenv("LLM_API_KEY", "")).strip()
            self.base_url = (base_url or os.getenv("LLM_BASE_URL", DEFAULT_GEMINI_BASE_URL)).strip().rstrip("/")
            self.model = (model or os.getenv("LLM_MODEL", DEFAULT_GEMINI_MODEL)).strip()
            if not self._api_key:
                raise LLMAPIError("LLM_API_KEY is not set. Add it to .env or environment before using --llm live.")
        else:
            self._api_key = ""
            self.base_url = ""
            self.model = "mock"

    def _sleep_with_stop(self, seconds: float, should_stop: Callable[[], bool] | None) -> None:
        deadline = time.monotonic() + max(0.0, seconds)
        while time.monotonic() < deadline:
            if should_stop is not None and should_stop():
                raise InterruptedError("Stopped by human control during LLM retry backoff.")
            time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))

    def _single_http_call(
        self,
        messages: list[dict[str, str]],
        *,
        should_stop: Callable[[], bool] | None = None,
    ) -> requests.Response:
        """Execute requests.post in a daemon thread so human stop interrupts even slow calls."""
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
        }
        result: dict[str, Any] = {}
        done = threading.Event()

        def _do_post() -> None:
            try:
                result["response"] = requests.post(
                    url,
                    headers=headers,
                    json=body,
                    timeout=self.timeout_seconds,
                )
            except Exception as exc:
                result["error"] = exc
            finally:
                done.set()

        thread = threading.Thread(target=_do_post, daemon=True)
        thread.start()

        while not done.wait(timeout=0.1):
            if should_stop is not None and should_stop():
                raise InterruptedError("Stopped by human control while waiting for LLM response.")

        if "error" in result:
            raise result["error"]
        return result["response"]

    def _chat_completion(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        should_stop: Callable[[], bool] | None = None,
    ) -> str:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        last_error = "unknown LLM error"
        for attempt in range(self.max_retries + 1):
            if should_stop is not None and should_stop():
                raise InterruptedError("Stopped by human control before LLM call.")
            try:
                resp = self._single_http_call(messages, should_stop=should_stop)
            except InterruptedError:
                raise
            except requests.Timeout:
                last_error = f"LLM request timed out after {self.timeout_seconds:.1f}s"
                if attempt < self.max_retries:
                    self._sleep_with_stop(self.retry_backoff_seconds * (attempt + 1), should_stop)
                    continue
                raise LLMAPIError(last_error)
            except requests.RequestException as exc:
                last_error = f"LLM network error: {_scrub_secret(str(exc), self._api_key)}"
                if attempt < self.max_retries:
                    self._sleep_with_stop(self.retry_backoff_seconds * (attempt + 1), should_stop)
                    continue
                raise LLMAPIError(last_error)

            status = resp.status_code
            if status == 429 or 500 <= status < 600:
                last_error = f"LLM HTTP {status} (rate limit or server error)"
                if attempt < self.max_retries:
                    self._sleep_with_stop(self.retry_backoff_seconds * (attempt + 1), should_stop)
                    continue
                raise LLMAPIError(last_error)

            if status >= 400:
                detail = _scrub_secret(resp.text[:240], self._api_key)
                raise LLMAPIError(f"LLM HTTP {status}: {detail}")

            try:
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                raise LLMAPIError(
                    f"Malformed LLM response payload: {_scrub_secret(str(exc), self._api_key)}"
                ) from exc

            if not isinstance(content, str) or not content.strip():
                raise LLMAPIError("LLM returned an empty message.")
            return content

        raise LLMAPIError(_scrub_secret(last_error, self._api_key))

    def plan_task(
        self,
        task_prompt: str,
        *,
        should_stop: Callable[[], bool] | None = None,
    ) -> str:
        if self.mode == "mock":
            return json.dumps(
                {
                    "function": "parse_duration(text: str) -> int",
                    "rules": [
                        "Parse integer values with units h (3600s), m (60s), s (1s) in any order.",
                        "Case-insensitive and tolerate whitespace between tokens and numbers.",
                        "Raise ValueError for empty/non-string input, negatives, junk text, unknown or duplicate units.",
                    ],
                    "prompt_summary": task_prompt[:80],
                },
                indent=2,
            )
        return self._chat_completion(
            "You are a software planner agent. Write a concise, exact specification for the function. Do not write implementation code.",
            task_prompt,
            should_stop=should_stop,
        ).strip()

    def write_code(
        self,
        spec: str,
        *,
        attempt: int = 1,
        feedback: str = "",
        should_stop: Callable[[], bool] | None = None,
    ) -> str:
        if self.mode == "mock":
            if self.scenario == "bad_coder":
                return _MOCK_BAD_CODE
            if self.scenario == "always_good":
                return _MOCK_CODE_ATTEMPT_2
            if attempt == 1:
                return _MOCK_CODE_ATTEMPT_1
            return _MOCK_CODE_ATTEMPT_2

        user_prompt = (
            "Write pure Python code (standard library only) implementing `parse_duration(text: str) -> int` "
            "matching this specification. Return ONLY Python code, no explanations.\n\n"
            f"SPEC:\n{spec}"
        )
        if feedback:
            user_prompt += f"\n\nYour previous attempt failed these tests. Fix them:\n{feedback}"

        raw = self._chat_completion(
            "You are a Python coder agent. Output only valid Python source code implementing the requested function.",
            user_prompt,
            should_stop=should_stop,
        )
        return strip_code_fences(raw)

    def write_tests(
        self,
        spec: str,
        *,
        tester_id: str = "",
        attempt: int = 1,
        should_stop: Callable[[], bool] | None = None,
    ) -> list[dict[str, Any]]:
        if self.mode == "mock":
            if self.scenario == "wrong_tester" and attempt == 1:
                return list(_MOCK_WRONG_TESTS)
            return list(_MOCK_VALID_TESTS)

        user_prompt = (
            "Based on this specification, output a JSON array of 6 to 8 test cases for `parse_duration(text)`. "
            "Each item must be either {\"input\": \"...\", \"expected\": <int>} or "
            "{\"input\": \"...\", \"raises\": \"ValueError\"}. "
            "Include valid multi-unit inputs, case/whitespace variation, duplicate unit error, negative error, and invalid text. "
            "Return ONLY the JSON array.\n\n"
            f"SPEC:\n{spec}"
        )
        raw = self._chat_completion(
            "You are a software tester agent. Output only a valid JSON array of test case objects.",
            user_prompt,
            should_stop=should_stop,
        )
        return extract_json_array(raw)
