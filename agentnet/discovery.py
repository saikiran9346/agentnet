"""Deterministic partner discovery based on skill, permission, status, and reputation."""

from __future__ import annotations

import sqlite3
from typing import Any

from agentnet.audit import log_event
from agentnet.registry import has_permission, list_agents

# Must stay below STARTING_REPUTATION (30.0) so brand-new agents can still get work.
DEFAULT_MIN_REPUTATION = 10.0


class NoEligibleAgentError(RuntimeError):
    """Raised when no registered agent satisfies the discovery filters."""


def discover_agent(
    conn: sqlite3.Connection,
    *,
    role: str,
    required_skill: str,
    required_permission: str,
    min_reputation: float = DEFAULT_MIN_REPUTATION,
    exclude_ids: set[str] | None = None,
    requester: str = "coordinator",
    task_id: str = "",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Select the highest-reputation eligible agent and log why each candidate matched or was skipped.

    Returns (chosen_agent, decisions_log).
    """
    role_norm = role.strip().lower()
    skill_norm = required_skill.strip().lower()
    perm_norm = required_permission.strip().lower()
    excluded = exclude_ids or set()

    candidates = list_agents(conn, role=role_norm)
    decisions: list[dict[str, Any]] = []
    eligible: list[dict[str, Any]] = []

    for agent in candidates:
        reasons: list[str] = []
        if agent["agent_id"] in excluded:
            reasons.append("excluded")
        if agent["status"] != "active":
            reasons.append(f"status={agent['status']}")
        if skill_norm and skill_norm not in agent["skills"]:
            reasons.append(f"missing skill '{skill_norm}'")
        if perm_norm and not has_permission(agent, perm_norm):
            reasons.append(f"missing permission '{perm_norm}'")
        if agent["reputation"] < min_reputation:
            reasons.append(f"reputation {agent['reputation']:.1f} < min {min_reputation:.1f}")

        if reasons:
            decisions.append(
                {
                    "agent_id": agent["agent_id"],
                    "reputation": agent["reputation"],
                    "eligible": False,
                    "reason": "; ".join(reasons),
                }
            )
        else:
            decisions.append(
                {
                    "agent_id": agent["agent_id"],
                    "reputation": agent["reputation"],
                    "eligible": True,
                    "reason": "matched skill, permission, status, and min reputation",
                }
            )
            eligible.append(agent)

    if not eligible:
        log_event(
            conn,
            actor=requester,
            action="discovery_failed",
            target=f"{role_norm}:{skill_norm}",
            reason=f"no eligible agent (considered {len(candidates)})",
            details={"task_id": task_id, "decisions": decisions},
        )
        raise NoEligibleAgentError(
            f"No eligible '{role_norm}' agent for skill='{skill_norm}', "
            f"permission='{perm_norm}', min_reputation={min_reputation:.1f}."
        )

    # Highest reputation first; deterministic tie-break by agent_id ascending.
    eligible.sort(key=lambda a: (-a["reputation"], a["agent_id"]))
    chosen = eligible[0]

    log_event(
        conn,
        actor=requester,
        action="discovery_selected",
        target=chosen["agent_id"],
        reason=(
            f"selected {chosen['agent_id']} (rep={chosen['reputation']:.1f}) "
            f"for role={role_norm}, skill={skill_norm}, perm={perm_norm} "
            f"from {len(eligible)}/{len(candidates)} eligible"
        ),
        details={"task_id": task_id, "min_reputation": min_reputation, "decisions": decisions},
    )
    return chosen, decisions
