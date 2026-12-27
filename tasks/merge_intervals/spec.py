"""System-owned merge_intervals task: reference solution, mock fixtures, and hidden tests."""

from __future__ import annotations

import random
from typing import Any

from agentnet.discovery import DEFAULT_MIN_REPUTATION
from agentnet.task_spec import RoleRequirement, TaskSpec

TASK_NAME = "merge_intervals"
FUNC_NAME = "merge_intervals"
SIGNATURE = "merge_intervals(intervals: list[list[int]]) -> list[list[int]]"
TASK_PROMPT = (
    "Implement `merge_intervals(intervals: list[list[int]]) -> list[list[int]]` that merges "
    "overlapping or touching booking time slots `[start, end]` into sorted, non-overlapping "
    "`[start, end]` lists. Requirements:\n"
    "- Empty input `[]` returns `[]`.\n"
    "- Input order may be unsorted; output must be sorted ascending by start time.\n"
    "- Overlapping slots (`[1, 4]` and `[3, 6]`), contained slots (`[1, 10]` and `[2, 5]`), "
    "and touching slots (`[9, 10]` and `[10, 12]`) must be merged.\n"
    "- Zero-length slots where `start == end` (e.g. `[4, 4]`, `[8, 8]`) are VALID; "
    "negative, zero, and positive exact Python `int` endpoints are all allowed.\n"
    "- Output must be a `list` of 2-element `list`s containing exact `int` values (not tuples, bools, or floats).\n"
    "- Errors (raise `ValueError`): non-list input (e.g. `'not-a-list'`), any element that is not a "
    "length-2 `list`, any endpoint that is not an exact Python `int` (reject `bool`, `float`, `str`), "
    "or any interval where `start > end`."
)


def reference_merge_intervals(intervals: Any) -> list[list[int]]:
    """Trusted reference solution used ONLY in the parent process."""
    if not isinstance(intervals, list):
        raise ValueError("Input must be a list of [start, end] pairs.")
    cleaned: list[list[int]] = []
    for item in intervals:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError(f"Invalid interval: {item!r}")
        start, end = item
        if type(start) is not int or type(end) is not int:
            raise ValueError(f"Interval endpoints must be ints: {item!r}")
        if start > end:
            raise ValueError(f"Interval start > end: {item!r}")
        cleaned.append([start, end])

    if not cleaned:
        return []
    cleaned.sort(key=lambda pair: (pair[0], pair[1]))
    merged: list[list[int]] = [[cleaned[0][0], cleaned[0][1]]]
    for start, end in cleaned[1:]:
        if start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return merged


def build_hidden_cases(seed: int | None = None, random_count: int = 8) -> list[dict[str, Any]]:
    """Build fixed edge cases plus randomly generated booking slot cases."""
    cases: list[dict[str, Any]] = [
        {"input": [], "expected": []},
        {"input": [[5, 8]], "expected": [[5, 8]]},
        {"input": [[9, 10], [10, 12]], "expected": [[9, 12]]},
        {"input": [[3, 6], [1, 4], [8, 10], [2, 5]], "expected": [[1, 6], [8, 10]]},
        {"input": [[1, 10], [2, 5], [3, 9]], "expected": [[1, 10]]},
        {"input": [[4, 4], [4, 6]], "expected": [[4, 6]]},
        {"input": [[5, 2]], "raises": "ValueError"},
        {"input": [[True, 3]], "raises": "ValueError"},
        {"input": [[1.0, 3]], "raises": "ValueError"},
        {"input": [[1, 2, 3]], "raises": "ValueError"},
        {"input": [["1", 2]], "raises": "ValueError"},
        {"input": "not-a-list", "raises": "ValueError"},
    ]

    rng = random.Random(seed)
    for i in range(random_count):
        if i % 4 == 0:
            # Random invalid slot (start > end).
            a = rng.randint(5, 20)
            b = rng.randint(0, a - 1)
            cases.append({"input": [[a, b]], "raises": "ValueError"})
        else:
            count = rng.randint(1, 5)
            slots: list[list[int]] = []
            for _ in range(count):
                s = rng.randint(0, 20)
                e = s + rng.randint(0, 6)
                slots.append([s, e])
            cases.append({"input": slots, "expected": reference_merge_intervals(slots)})

    return cases


# Attempt 1 intentionally uses `<` instead of `<=` so touching intervals fail the tester
# and trigger the coder retry.
_MOCK_CODE_ATTEMPT_1 = '''
def merge_intervals(intervals):
    if not isinstance(intervals, list):
        raise ValueError("Input must be a list")
    cleaned = []
    for item in intervals:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("Each item must be a [start, end] pair")
        s, e = item
        if type(s) is not int or type(e) is not int or s > e:
            raise ValueError("Invalid interval")
        cleaned.append([s, e])
    if not cleaned:
        return []
    cleaned.sort(key=lambda p: (p[0], p[1]))
    merged = [cleaned[0][:]]
    for s, e in cleaned[1:]:
        if s < merged[-1][1]:  # Bug: forgets touching slots (<=)
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged
'''.strip()

_MOCK_CODE_ATTEMPT_2 = '''
def merge_intervals(intervals):
    if not isinstance(intervals, list):
        raise ValueError("Input must be a list")
    cleaned = []
    for item in intervals:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("Each item must be a [start, end] pair")
        s, e = item
        if type(s) is not int or type(e) is not int or s > e:
            raise ValueError("Invalid interval")
        cleaned.append([s, e])
    if not cleaned:
        return []
    cleaned.sort(key=lambda p: (p[0], p[1]))
    merged = [cleaned[0][:]]
    for s, e in cleaned[1:]:
        if s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged
'''.strip()

_MOCK_BAD_CODE = '''
def merge_intervals(intervals):
    # Wrong: sorts without merging overlaps or validating bad inputs.
    return sorted(intervals) if isinstance(intervals, list) else []
'''.strip()

_MOCK_VALID_TESTS = [
    {"input": [[1, 3], [2, 6], [8, 10]], "expected": [[1, 6], [8, 10]]},
    {"input": [[9, 10], [10, 12]], "expected": [[9, 12]]},
    {"input": [], "expected": []},
    {"input": [[5, 2]], "raises": "ValueError"},
    {"input": [[True, 2]], "raises": "ValueError"},
    {"input": "bad", "raises": "ValueError"},
]

_MOCK_WRONG_TESTS = [
    {"input": [[1, 3], [2, 4]], "expected": [[1, 3], [2, 4]]},  # Wrong! Must merge to [[1, 4]].
    {"input": [], "expected": []},
    {"input": [[5, 8]], "expected": [[5, 8]]},
    {"input": [[5, 2]], "raises": "ValueError"},
]

MERGE_INTERVALS_TASK = TaskSpec(
    name=TASK_NAME,
    func_name=FUNC_NAME,
    signature=SIGNATURE,
    prompt=TASK_PROMPT,
    planner=RoleRequirement("planner", "planning", "write_plan", DEFAULT_MIN_REPUTATION),
    coder=RoleRequirement("coder", "python", "submit_code", DEFAULT_MIN_REPUTATION),
    tester=RoleRequirement("tester", "testing", "submit_tests", DEFAULT_MIN_REPUTATION),
    reference_fn=reference_merge_intervals,
    build_hidden_cases_fn=build_hidden_cases,
    mock_data={
        "rules": [
            "Merge overlapping or touching [start, end] integer booking slots into sorted output.",
            "Return [] for empty input.",
            "Raise ValueError for non-lists, non-pair items, non-int endpoints (incl. bool/float), or start > end.",
        ],
        "code_attempt_1": _MOCK_CODE_ATTEMPT_1,
        "code_attempt_2": _MOCK_CODE_ATTEMPT_2,
        "bad_code": _MOCK_BAD_CODE,
        "valid_tests": _MOCK_VALID_TESTS,
        "wrong_tests": _MOCK_WRONG_TESTS,
    },
)
