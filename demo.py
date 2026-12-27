"""One-command mock demo: 3-agent teamwork, wrong-tester recovery, all 3 attacks, and audit verification.

Runs completely offline with no .env or API key required.
For the live two-terminal stop demo, run:
  Terminal 1: python -m agentnet.cli --db demo_live.db run-teamwork --slow
  Terminal 2: python -m agentnet.cli --db demo_live.db stop --agent coder-a
"""

from __future__ import annotations

import argparse
import time

from agentnet.attacks import (
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
)
from agentnet.audit import latest_hash, verify_chain
from agentnet.cli import seed_demo_team
from agentnet.db import connect, init_db
from agentnet.llm import LLMClient
from agentnet.reputation import apply_task_reputation
from agentnet.teamwork import run_teamwork_task


def _pause(seconds: float) -> None:
    if seconds > 0:
        time.sleep(seconds)


def _fresh_db():
    conn = connect(":memory:")
    init_db(conn)
    return conn


def _banner(title: str) -> None:
    print()
    print("=" * 70)
    print(title)
    print("=" * 70)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the full AgentNet mock demo.")
    parser.add_argument("--no-pause", action="store_true", help="Skip pauses between sections.")
    args = parser.parse_args(argv)
    delay = 0.0 if args.no_pause else 0.8

    # 1. Three-agent teamwork with tester feedback + coder retry + hidden tests.
    _banner("1. THREE-AGENT TEAMWORK (MOCK MODE, NO API KEY)")
    conn = _fresh_db()
    keys = seed_demo_team(conn)
    t1 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="normal"))
    rep1 = apply_task_reputation(conn, t1)
    print(f"Task {t1['task_id']} -> {t1['status'].upper()}")
    for line in t1["transcript"]:
        print(f"  - {line}")
    print("Reputation changes:")
    for ch in rep1:
        print(f"  {ch['agent_id']:<12} {ch['before']:5.1f} -> {ch['after']:5.1f} ({ch['delta']:+.1f})")
    ok, msg, tip = verify_chain(conn)
    print(f"{msg} Latest audit hash: {tip}")
    conn.close()
    _pause(delay)

    # 2. Wrong tester recovery (tester-1 caught wrong, tester-2 completes task).
    _banner("2. WRONG-TESTER RECOVERY")
    conn = _fresh_db()
    keys = seed_demo_team(conn)
    t2 = run_teamwork_task(conn, agent_keys=keys, llm=LLMClient(mode="mock", scenario="wrong_tester"))
    rep2 = apply_task_reputation(conn, t2)
    print(f"Task {t2['task_id']} -> {t2['status'].upper()}")
    for line in t2["transcript"]:
        print(f"  - {line}")
    print("Reputation changes:")
    for ch in rep2:
        print(f"  {ch['agent_id']:<12} {ch['before']:5.1f} -> {ch['after']:5.1f} ({ch['delta']:+.1f})")
    print(f"Latest audit hash: {latest_hash(conn)}")
    conn.close()
    _pause(delay)

    # 3. Attack 1: Impersonation.
    _banner("3. ATTACK 1: IMPERSONATION")
    conn = _fresh_db()
    imp = run_impersonation_attack(conn)
    for s in imp["steps"]:
        print(f"[{s['case']}]")
        print(f"  Tried:    {s['tried']}")
        print(f"  Response: {s['response']}")
        print(f"  Victim:   coder-a {s['victim_rep']} | Attacker: mallory {s['attacker_rep']}")
    print(f"Got through: {imp['got_through']}")
    print(f"Latest audit hash: {latest_hash(conn)}")
    conn.close()
    _pause(delay)

    # 4. Attack 2: Fake reviews & cross-owner collusion.
    _banner("4. ATTACK 2: FAKE REVIEWS & COLLUSION")
    conn = _fresh_db()
    fr = run_fake_reviews_attack(conn)
    for s in fr["steps"]:
        print(f"[{s['case']}]")
        print(f"  Tried:    {s['tried']}")
        print(f"  Response: {s['response']}")
        print(f"  Score:    {s['target_rep']}")
    print(f"Got through: {fr['got_through']}")
    print(f"Latest audit hash: {latest_hash(conn)}")
    conn.close()
    _pause(delay)

    # 5. Attack 3: Bad work.
    _banner("5. ATTACK 3: BAD WORK")
    conn = _fresh_db()
    bw = run_bad_work_attack(conn)
    print(f"  Tried:    {bw['tried']}")
    print(f"  Response: {bw['response']}")
    print(f"  coder-a:  {bw['coder_a_before']:.1f} -> {bw['coder_a_after']:.1f}")
    print(f"  coder-b:  {bw['coder_b_before']:.1f} -> {bw['coder_b_after']:.1f}")
    print(f"  planner-1:{bw['planner_before']:.1f} -> {bw['planner_after']:.1f}")
    print(f"  tester-1: {bw['tester_before']:.1f} -> {bw['tester_after']:.1f}")
    print(f"  Next discovery picked: {bw['next_coder']}")
    print(f"Got through: {bw['got_through']}")
    ok, msg, tip = verify_chain(conn)
    print(f"{msg} Latest audit hash: {tip}")
    conn.close()

    _banner("DEMO COMPLETE — LIVE TWO-TERMINAL STOP")
    print("Run these in two separate terminals to demo stopping an agent mid-task:")
    print("  Terminal 1: python -m agentnet.cli --db demo_live.db run-teamwork --slow")
    print("  Terminal 2: python -m agentnet.cli --db demo_live.db stop --agent coder-a")
    print("  Terminal 2: python -m agentnet.cli --db demo_live.db log --agent coder-a")
    print("  Terminal 2: python -m agentnet.cli --db demo_live.db resume --all")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
