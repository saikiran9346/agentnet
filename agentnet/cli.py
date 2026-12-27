"""Command-line interface for AgentNet (Phase 1: identity and registry)."""

from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from agentnet.audit import latest_hash, verify_chain
from agentnet.crypto import generate_keypair
from agentnet.db import DEFAULT_DB_PATH, connect, init_db
from agentnet.registry import STARTING_REPUTATION, list_agents, register_agent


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


def cmd_register(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    init_db(conn)
    priv, pub_b64 = generate_keypair()
    agent = register_agent(
        conn,
        agent_id=args.agent_id,
        owner=args.owner,
        role=args.role,
        skills=_split_csv(args.skills),
        permissions=_split_csv(args.permissions),
        public_key_b64=pub_b64,
        reputation=args.reputation,
    )
    if args.key_out:
        key_path = Path(args.key_out)
        key_bytes = priv.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        key_path.write_bytes(key_bytes)
        print(f"Saved private key to {key_path} (gitignored; do not share or commit).")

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentnet", description="Social network for AI agents.")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize the SQLite database.")
    p_init.set_defaults(func=cmd_init)

    p_reg = sub.add_parser("register", help="Register a new agent with an Ed25519 keypair.")
    p_reg.add_argument("--id", dest="agent_id", required=True)
    p_reg.add_argument("--owner", required=True)
    p_reg.add_argument("--role", required=True)
    p_reg.add_argument("--skills", default="")
    p_reg.add_argument("--permissions", default="")
    p_reg.add_argument("--reputation", type=float, default=STARTING_REPUTATION)
    p_reg.add_argument("--key-out", default=None, help="Optional path to save private key (.key).")
    p_reg.set_defaults(func=cmd_register)

    p_agents = sub.add_parser("agents", help="List registered agents.")
    p_agents.add_argument("--role", default=None)
    p_agents.add_argument("--status", default=None)
    p_agents.set_defaults(func=cmd_agents)

    p_verify = sub.add_parser("verify-log", help="Verify the tamper-evident audit hash chain.")
    p_verify.add_argument("--expected-hash", default=None)
    p_verify.set_defaults(func=cmd_verify_log)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
