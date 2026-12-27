"""Single LLM interface for all agents (mock default; live Gemini wired in Phase 5)."""

from __future__ import annotations

import json
import os
from typing import Any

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


class LLMClient:
    """Provider-agnostic LLM gateway controlled by LLM_MODE (defaults to 'mock')."""

    def __init__(
        self,
        *,
        mode: str | None = None,
        scenario: str = "normal",
    ) -> None:
        self.mode = (mode or os.getenv("LLM_MODE", "mock")).strip().lower()
        self.scenario = scenario

    def plan_task(self, task_prompt: str) -> str:
        if self.mode != "mock":
            raise NotImplementedError("Live Gemini LLM mode will be enabled in Phase 5.")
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

    def write_code(self, spec: str, *, attempt: int = 1, feedback: str = "") -> str:
        if self.mode != "mock":
            raise NotImplementedError("Live Gemini LLM mode will be enabled in Phase 5.")
        if self.scenario == "bad_coder":
            return _MOCK_BAD_CODE
        if self.scenario == "always_good":
            return _MOCK_CODE_ATTEMPT_2
        if attempt == 1:
            return _MOCK_CODE_ATTEMPT_1
        return _MOCK_CODE_ATTEMPT_2

    def write_tests(self, spec: str, *, tester_id: str = "", attempt: int = 1) -> list[dict[str, Any]]:
        if self.mode != "mock":
            raise NotImplementedError("Live Gemini LLM mode will be enabled in Phase 5.")
        # In wrong_tester scenario, only the first tester produces broken tests so
        # the fallback tester-2 can prove the task recovers cleanly.
        if self.scenario == "wrong_tester" and attempt == 1:
            return list(_MOCK_WRONG_TESTS)
        return list(_MOCK_VALID_TESTS)
