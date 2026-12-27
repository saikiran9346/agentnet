"""System-owned task definition, reference solution, and hidden test generator."""

from __future__ import annotations

import random
import re
from typing import Any

TASK_NAME = "parse_duration"
FUNC_NAME = "parse_duration"
TASK_PROMPT = (
    "Implement `parse_duration(text: str) -> int` that converts duration strings "
    "like '1h 30m 15s', '2H', or '45s' into total non-negative integer seconds. "
    "Support units h (hours), m (minutes), s (seconds) in any order, case-insensitive, "
    "with optional spaces. Reject empty strings, non-strings, negative values, "
    "duplicate units (e.g. '1h 2h'), unknown units, or extra junk by raising ValueError."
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
            # Random invalid string (e.g. duplicate unit or unknown suffix)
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
