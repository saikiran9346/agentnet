"""Command-line interface for AgentNet."""

from __future__ import annotations

import argparse
from pathlib import Path

from agentnet.attacks import (
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
)
from agentnet.audit import format_event_plain, latest_hash, read_events, verify_chain
from agentnet.control import resume_agent, resume_all, stop_agent, stop_all
from agentnet.crypto import (
    generate_keypair,
    load_private_key_pem,
    private_key_to_pem,
    sign_owner_authorization,
)
from agentnet.db import DEFAULT_DB_PATH, connect, init_db
from agentnet.llm import LLMAPIError, LLMClient
from agentnet.registry import (
    STARTING_REPUTATION,
    enroll_owner,
    get_agent,
    list_agents,
    list_owners,
    register_agent,
)
from agentnet.reputation import apply_task_reputation
from agentnet.teamwork import run_teamwork_task


def _split_csv(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _print_tip(conn) -> None:
    print(f"Latest audit hash: {latest_hash(conn)}")


def cmd_init(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    print(f"Initialized database at {args.db}")
    _print_tip(conn)
    return 0


def cmd_enroll_owner(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    priv, pub_b64 = generate_keypair()
    owner = enroll_owner(conn, owner_id=args.owner_id, public_key_b64=pub_b64)
    key_path = Path(args.key_out)
    key_path.write_bytes(private_key_to_pem(priv))
    print(f"Enrolled owner {owner['owner_id']}. Private key saved to {key_path} (gitignored; keep secret).")
    _print_tip(conn)
    return 0


def cmd_owners(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    owners = list_owners(conn)
    if not owners:
        print("No owners enrolled.")
    else:
        for o in owners:
            print(f"{o['owner_id']:<16} pubkey={o['public_key_b64'][:16]}...")
    _print_tip(conn)
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    owner_key_path = Path(args.owner_key)
    owner_priv = load_private_key_pem(owner_key_path.read_bytes())

    priv, pub_b64 = generate_keypair()
    skills = _split_csv(args.skills)
    permissions = _split_csv(args.permissions)
    auth = sign_owner_authorization(
        owner_priv,
        owner_id=args.owner,
        agent_id=args.agent_id,
        role=args.role,
        skills=skills,
        permissions=permissions,
        agent_public_key_b64=pub_b64,
    )
    agent = register_agent(
        conn,
        agent_id=args.agent_id,
        owner=args.owner,
        role=args.role,
        skills=skills,
        permissions=permissions,
        public_key_b64=pub_b64,
        owner_auth=auth,
        reputation=args.reputation,
    )
    if args.key_out:
        key_path = Path(args.key_out)
        key_path.write_bytes(private_key_to_pem(priv))
        print(f"Saved agent private key to {key_path} (gitignored; never passed to sandboxed code).")
    else:
        print("Agent private key was NOT saved to disk (discarded when this command exits).")

    print(
        f"Registered {agent['agent_id']} (owner={agent['owner']}, role={agent['role']}, "
        f"rep={agent['reputation']:.1f}, skills={agent['skills']}, perms={agent['permissions']})"
    )
    _print_tip(conn)
    return 0


def cmd_agents(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    agents = list_agents(conn, role=args.role, status=args.status)
    if not agents:
        print("No agents registered.")
    else:
        for a in agents:
            print(
                f"{a['agent_id']:<18} owner={a['owner']:<12} role={a['role']:<8} "
                f"rep={a['reputation']:5.1f} status={a['status']:<7} "
                f"skills={','.join(a['skills'])} perms={','.join(a['permissions'])}"
            )
    _print_tip(conn)
    return 0


def cmd_verify_log(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    ok, message, current = verify_chain(conn, expected_latest_hash=args.expected_hash)
    print(message)
    print(f"Latest audit hash: {current}")
    return 0 if ok else 1


def seed_demo_team(conn):
    """Enroll owners and register two coders and two testers, ALL starting at 30.0."""
    agent_keys = {}
    owners = {}
    for owner_id in ("alice", "bob", "carol", "dave", "frank"):
        priv, pub = generate_keypair()
        enroll_owner(conn, owner_id=owner_id, public_key_b64=pub)
        owners[owner_id] = priv

    specs = [
        ("planner-1", "alice", "planner", ["planning", "specs"], ["read_task", "write_plan"]),
        ("coder-a", "bob", "coder", ["python", "parsing"], ["read_task", "submit_code"]),
        ("coder-b", "carol", "coder", ["python", "parsing"], ["read_task", "submit_code"]),
        ("tester-1", "dave", "tester", ["testing", "python"], ["read_task", "submit_tests"]),
        ("tester-2", "frank", "tester", ["testing", "python"], ["read_task", "submit_tests"]),
    ]
    for agent_id, owner, role, skills, perms in specs:
        priv, pub = generate_keypair()
        auth = sign_owner_authorization(
            owners[owner],
            owner_id=owner,
            agent_id=agent_id,
            role=role,
            skills=skills,
            permissions=perms,
            agent_public_key_b64=pub,
        )
        register_agent(
            conn,
            agent_id=agent_id,
            owner=owner,
            role=role,
            skills=skills,
            permissions=perms,
            public_key_b64=pub,
            owner_auth=auth,
            reputation=STARTING_REPUTATION,
        )
        agent_keys[agent_id] = priv
    return agent_keys


def cmd_run_teamwork(args: argparse.Namespace) -> int:
    conn = connect(":memory:") if args.db == ":memory:" else connect(args.db)
    init_db(conn)
    if get_agent(conn, "planner-1") is not None:
        print("This database already has demo agents (private keys are not stored in SQLite).")
        print("Pass a fresh --db path (for example: --db demo_run.db) to start a new teamwork run.")
        _print_tip(conn)
        return 1

    agent_keys = seed_demo_team(conn)
    slow_delay = 2.5 if args.slow else 0.0
    if args.slow:
        print(f"Running in --slow mode on {args.db} (2.5s pause between stages). Stop from another terminal!", flush=True)
    try:
        llm = LLMClient(mode=args.llm, scenario=args.scenario)
    except LLMAPIError as exc:
        print(f"LLM setup error: {exc}")
        _print_tip(conn)
        return 1

    print(f"LLM mode: {llm.mode}" + (f" (model={llm.model})" if llm.mode == "live" else ""))
    result = run_teamwork_task(
        conn,
        agent_keys=agent_keys,
        llm=llm,
        slow_delay=slow_delay,
        on_progress=(lambda line: print(f"  [live] {line}", flush=True)) if args.slow else None,
    )
    rep_changes = apply_task_reputation(conn, result)
    print(f"Task {result['task_id']} finished with status={result['status'].upper()}")
    if not args.slow:
        for line in result["transcript"]:
            print(f"  - {line}")
    if result["coder_decisions"]:
        print("Coder discovery decisions:")
        for d in result["coder_decisions"]:
            mark = "ELIGIBLE" if d["eligible"] else "SKIPPED "
            print(f"  [{mark}] {d['agent_id']} (rep={d['reputation']:.1f}): {d['reason']}")
    if rep_changes:
        print("Reputation changes:")
        for ch in rep_changes:
            print(f"  {ch['agent_id']:<12} {ch['before']:5.1f} -> {ch['after']:5.1f} ({ch['delta']:+.1f})  {ch['reason']}")
    elif result.get("interrupted"):
        if result["status"] == "api_error":
            print("Reputation changes: NONE (LLM API error is not the agent's fault).")
        else:
            print("Reputation changes: NONE (task was interrupted by human stop).")
    _print_tip(conn)
    if result.get("interrupted"):
        return 2
    return 0 if result["passed_hidden"] or args.scenario == "bad_coder" else 1


def cmd_stop(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    if args.all:
        stop_all(conn, reason=args.reason)
        print(f"GLOBAL STOP activated ({args.reason}). All agents marked stopped.")
    else:
        stop_agent(conn, args.agent, reason=args.reason)
        print(f"Stopped agent '{args.agent}' ({args.reason}).")
    _print_tip(conn)
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    if args.all:
        resume_all(conn, reason=args.reason)
        print(f"GLOBAL RESUME activated ({args.reason}). All agents marked active.")
    else:
        resume_agent(conn, args.agent, reason=args.reason)
        print(f"Resumed agent '{args.agent}' ({args.reason}).")
    _print_tip(conn)
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    events = read_events(conn, task_id=args.task, agent_id=args.agent, limit=args.limit)
    if not events:
        print("No matching audit events.")
    else:
        for ev in events:
            print(format_event_plain(ev))
    _print_tip(conn)
    return 0


def cmd_attack(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    if args.name == "impersonation":
        res = run_impersonation_attack(conn)
        print("=== ATTACK: IMPERSONATION ===")
        for s in res["steps"]:
            print(f"[{s['case']}]")
            print(f"  Tried:    {s['tried']}")
            print(f"  Response: {s['response']}")
            print(f"  Victim:   coder-a {s['victim_rep']} | Attacker: mallory {s['attacker_rep']}")
        print(f"Got through: {res['got_through']}")
    elif args.name == "fake-reviews":
        res = run_fake_reviews_attack(conn)
        print("=== ATTACK: FAKE REVIEWS & COLLUSION ===")
        for s in res["steps"]:
            print(f"[{s['case']}]")
            print(f"  Tried:    {s['tried']}")
            print(f"  Response: {s['response']}")
            print(f"  Score:    {s['target_rep']}")
        print(f"Got through: {res['got_through']}")
    else:
        res = run_bad_work_attack(conn)
        print("=== ATTACK: BAD WORK ===")
        print(f"  Tried:    {res['tried']}")
        print(f"  Response: {res['response']}")
        print(f"  coder-a:  {res['coder_a_before']:.1f} -> {res['coder_a_after']:.1f}")
        print(f"  coder-b:  {res['coder_b_before']:.1f} -> {res['coder_b_after']:.1f}")
        print(f"  planner-1:{res['planner_before']:.1f} -> {res['planner_after']:.1f}")
        print(f"  tester-1: {res['tester_before']:.1f} -> {res['tester_after']:.1f}")
        print(f"  Next discovery picked: {res['next_coder']}")
        print(f"Got through: {res['got_through']}")
    _print_tip(conn)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentnet", description="Social network for AI agents.")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize the SQLite database.")
    p_init.set_defaults(func=cmd_init)

    p_owner = sub.add_parser("enroll-owner", help="Operator action: enroll an owner with an Ed25519 keypair.")
    p_owner.add_argument("--id", dest="owner_id", required=True)
    p_owner.add_argument("--key-out", required=True, help="Where to save the owner's private key (.key).")
    p_owner.set_defaults(func=cmd_enroll_owner)

    p_owners = sub.add_parser("owners", help="List enrolled owners.")
    p_owners.set_defaults(func=cmd_owners)

    p_reg = sub.add_parser("register", help="Register a new agent with an owner-signed authorization.")
    p_reg.add_argument("--id", dest="agent_id", required=True)
    p_reg.add_argument("--owner", required=True)
    p_reg.add_argument("--owner-key", required=True, help="Path to the owner's private key (.key).")
    p_reg.add_argument("--role", required=True)
    p_reg.add_argument("--skills", default="")
    p_reg.add_argument("--permissions", default="")
    p_reg.add_argument("--reputation", type=float, default=STARTING_REPUTATION)
    p_reg.add_argument("--key-out", default=None, help="Optional path to save agent private key (.key).")
    p_reg.set_defaults(func=cmd_register)

    p_agents = sub.add_parser("agents", help="List registered agents.")
    p_agents.add_argument("--role", default=None)
    p_agents.add_argument("--status", default=None)
    p_agents.set_defaults(func=cmd_agents)

    p_verify = sub.add_parser("verify-log", help="Verify the tamper-evident audit hash chain.")
    p_verify.add_argument("--expected-hash", default=None)
    p_verify.set_defaults(func=cmd_verify_log)

    p_team = sub.add_parser("run-teamwork", help="Run the 3-agent teamwork demo on a fresh DB.")
    p_team.add_argument("--llm", default="mock", choices=["mock", "live"], help="Default is mock; pass --llm live for Gemini.")
    p_team.add_argument("--scenario", default="normal", choices=["normal", "wrong_tester", "bad_coder"])
    p_team.add_argument("--slow", action="store_true", help="Pause between stages so stop can be demoed live.")
    p_team.set_defaults(func=cmd_run_teamwork)

    p_stop = sub.add_parser("stop", help="Stop one agent or all agents immediately.")
    stop_group = p_stop.add_mutually_exclusive_group(required=True)
    stop_group.add_argument("--agent", default=None)
    stop_group.add_argument("--all", action="store_true")
    p_stop.add_argument("--reason", default="manual stop command")
    p_stop.set_defaults(func=cmd_stop)

    p_resume = sub.add_parser("resume", help="Resume one stopped agent or all agents.")
    res_group = p_resume.add_mutually_exclusive_group(required=True)
    res_group.add_argument("--agent", default=None)
    res_group.add_argument("--all", action="store_true")
    p_resume.add_argument("--reason", default="manual resume command")
    p_resume.set_defaults(func=cmd_resume)

    p_log = sub.add_parser("log", help="Show plain-English audit log entries.")
    p_log.add_argument("--task", default=None, help="Filter by task ID.")
    p_log.add_argument("--agent", default=None, help="Filter by agent ID.")
    p_log.add_argument("--limit", type=int, default=None, help="Show only the last N matching entries.")
    p_log.set_defaults(func=cmd_log)

    p_attack = sub.add_parser("attack", help="Run one of the three attack scenarios.")
    p_attack.add_argument("name", choices=["impersonation", "fake-reviews", "bad-work"])
    p_attack.set_defaults(func=cmd_attack)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
