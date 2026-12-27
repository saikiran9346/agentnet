"""System-owned task definition, reference solution, mock fixtures, and hidden test generator."""

from __future__ import annotations

import random
import re
from typing import Any

from agentnet.discovery import DEFAULT_MIN_REPUTATION
from agentnet.task_spec import RoleRequirement, TaskSpec

TASK_NAME = "parse_duration"
FUNC_NAME = "parse_duration"
SIGNATURE = "parse_duration(text: str) -> int"
TASK_PROMPT = (
    "Implement `parse_duration(text: str) -> int` that converts duration strings "
    "into total non-negative exact Python `int` seconds (not bool or float). "
    "Requirements:\n"
    "- Units: `h` (3600s), `m` (60s), `s` (1s), case-insensitive (`H`, `M`, `S` allowed).\n"
    "- Order: units may appear in any order (e.g. `'30s 1m'` -> `90`).\n"
    "- Values: any non-negative integer value is valid, including `0` (e.g. `'0s'` -> `0`) "
    "and values >= 24h or >= 60m/60s (e.g. `'32H'` -> `115200`).\n"
    "- Whitespace: leading/trailing spaces, zero or multiple spaces between tokens "
    "(e.g. `'1h30m'`, `'  2H   5M  '`), AND optional spaces BETWEEN a number and its unit "
    "(e.g. `'59 M'`, `'9H 54 s'`, `'31 m'`) are ALL VALID.\n"
    "- Errors (raise `ValueError`): non-string input, empty or whitespace-only string (`''`, `'   '`), "
    "negative values (`'-5s'`), duplicate units case-insensitively (`'1h 2h'`, `'1h 2H'`, `'2m 8m'`), "
    "unknown units (`'5d'`, `'30x'`), or any extra non-whitespace junk (`'10m extra'`)."
)

_TOKEN_RE = re.compile(r"(\d+)\s*([hms])", re.IGNORECASE)
_UNIT_SECONDS = {"h": 3600, "m": 60, "s": 1}


def reference_parse_duration(text: str) -> int:
    """Trusted reference solution used ONLY in the parent process to validate tests and generate answers."""
    if not isinstance(text, str):
        raise ValueError("Duration must be a string.")
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Duration cannot be empty.")

    pos = 0
    total = 0
    seen_units: set[str] = set()
    for match in _TOKEN_RE.finditer(cleaned):
        gap = cleaned[pos : match.start()]
        if gap.strip():
            raise ValueError(f"Unexpected text in duration: {gap!r}")
        value = int(match.group(1))
        unit = match.group(2).lower()
        if unit in seen_units:
            raise ValueError(f"Duplicate unit: {unit!r}")
        seen_units.add(unit)
        total += value * _UNIT_SECONDS[unit]
        pos = match.end()

    tail = cleaned[pos:]
    if tail.strip() or not seen_units:
        raise ValueError(f"Invalid duration string: {text!r}")
    return total


def build_hidden_cases(seed: int | None = None, random_count: int = 8) -> list[dict[str, Any]]:
    """Build fixed edge cases plus randomly generated cases so hardcoded answers fail."""
    cases: list[dict[str, Any]] = [
        {"input": "0s", "expected": 0},
        {"input": "45s", "expected": 45},
        {"input": "2m", "expected": 120},
        {"input": "1h 30m 15s", "expected": 5415},
        {"input": "  2H   5M  ", "expected": 7500},
        {"input": "30s 1m", "expected": 90},
        {"input": "", "raises": "ValueError"},
        {"input": "   ", "raises": "ValueError"},
        {"input": "-5s", "raises": "ValueError"},
        {"input": "1h 2h", "raises": "ValueError"},
        {"input": "5d", "raises": "ValueError"},
        {"input": "10m extra", "raises": "ValueError"},
    ]

    rng = random.Random(seed)
    for i in range(random_count):
        if i % 4 == 0:
            bad = f"{rng.randint(1, 9)}m {rng.randint(1, 9)}m" if i % 8 == 0 else f"{rng.randint(1, 50)}x"
            cases.append({"input": bad, "raises": "ValueError"})
        else:
            parts: list[str] = []
            chosen_units = rng.sample(["h", "m", "s"], k=rng.randint(1, 3))
            for u in chosen_units:
                num = rng.randint(0, 59)
                letter = u.upper() if rng.random() < 0.4 else u
                sep = " " if rng.random() < 0.5 else ""
                parts.append(f"{num}{sep}{letter}")
            text = (" " * rng.randint(0, 2)).join(parts)
            cases.append({"input": text, "expected": reference_parse_duration(text)})

    return cases


# Task-specific mock replies live with the task definition, NOT inside agentnet/llm.py.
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

PARSE_DURATION_TASK = TaskSpec(
    name=TASK_NAME,
    func_name=FUNC_NAME,
    signature=SIGNATURE,
    prompt=TASK_PROMPT,
    planner=RoleRequirement("planner", "planning", "write_plan", DEFAULT_MIN_REPUTATION),
    coder=RoleRequirement("coder", "python", "submit_code", DEFAULT_MIN_REPUTATION),
    tester=RoleRequirement("tester", "testing", "submit_tests", DEFAULT_MIN_REPUTATION),
    reference_fn=reference_parse_duration,
    build_hidden_cases_fn=build_hidden_cases,
    mock_data={
        "rules": [
            "Parse integer values with units h (3600s), m (60s), s (1s) in any order.",
            "Case-insensitive and tolerate whitespace between tokens and numbers.",
            "Raise ValueError for empty/non-string input, negatives, junk text, unknown or duplicate units.",
        ],
        "code_attempt_1": _MOCK_CODE_ATTEMPT_1,
        "code_attempt_2": _MOCK_CODE_ATTEMPT_2,
        "bad_code": _MOCK_BAD_CODE,
        "valid_tests": _MOCK_VALID_TESTS,
        "wrong_tests": _MOCK_WRONG_TESTS,
    },
)
