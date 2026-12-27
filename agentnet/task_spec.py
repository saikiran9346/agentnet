"""Task definition dataclasses so discovery, teamwork, and LLM prompts are task-driven."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class RoleRequirement:
    """Discovery requirement for one agent role on a task."""

    role: str
    skill: str
    permission: str
    min_reputation: float = 10.0


@dataclass(frozen=True)
class TaskSpec:
    """Self-contained specification consumed by discovery, teamwork, and LLMClient."""

    name: str
    func_name: str
    signature: str
    prompt: str
    planner: RoleRequirement
    coder: RoleRequirement
    tester: RoleRequirement
    reference_fn: Callable[[Any], Any]
    build_hidden_cases_fn: Callable[[int], list[dict[str, Any]]]
    mock_data: dict[str, Any] = field(default_factory=dict)
