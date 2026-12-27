"""Phase 1 tests: Ed25519 signatures, nonce replay protection, registry, and audit chain."""

from __future__ import annotations

import pytest

from agentnet.audit import GENESIS_HASH, latest_hash, log_event, verify_chain
from agentnet.crypto import (
    InvalidSignatureError,
    ReplayError,
    StaleMessageError,
    UnknownAgentError,
    generate_keypair,
    sign_envelope,
    verify_envelope,
)
from agentnet.db import connect, init_db
from agentnet.registry import STARTING_REPUTATION, get_agent, has_permission, list_agents, register_agent


@pytest.fixture()
def conn():
    db = connect(":memory:")
    init_db(db)
    yield db
    db.close()


def _make_agent(conn, agent_id="coder-a", owner="alice", role="coder"):
    priv, pub_b64 = generate_keypair()
    agent = register_agent(
        conn,
        agent_id=agent_id,
        owner=owner,
        role=role,
        skills=["Python", "Parsing", "python"],
        permissions=["submit_code", "read_task"],
        public_key_b64=pub_b64,
    )
    return priv, agent


def test_register_and_query_agent_without_storing_private_key(conn):
    _, agent = _make_agent(conn)
    assert agent["reputation"] == STARTING_REPUTATION
    assert agent["skills"] == ["parsing", "python"]
    assert agent["permissions"] == ["read_task", "submit_code"]
    assert has_permission(agent, "submit_code") is True
    assert has_permission(agent, "admin") is False

    cols = {r["name"] for r in conn.execute("PRAGMA table_info(agents)").fetchall()}
    assert "private_key" not in cols
    assert "public_key_b64" in cols

    loaded = get_agent(conn, "coder-a")
    assert loaded == agent
    assert len(list_agents(conn, role="coder")) == 1

    with pytest.raises(ValueError, match="already registered"):
        register_agent(
            conn,
            agent_id="coder-a",
            owner="bob",
            role="coder",
            skills=["python"],
            permissions=[],
            public_key_b64=agent["public_key_b64"],
        )


def test_valid_signed_envelope_verifies_once(conn):
    priv, _ = _make_agent(conn)
    env = sign_envelope(priv, "coder-a", "task_result", {"code": "def f(): return 1"})
    body = verify_envelope(conn, env)
    assert body["sender_id"] == "coder-a"
    assert body["payload"] == {"code": "def f(): return 1"}

    with pytest.raises(ReplayError):
        verify_envelope(conn, env)


def test_tampered_payload_is_rejected(conn):
    priv, _ = _make_agent(conn)
    env = sign_envelope(priv, "coder-a", "task_result", {"code": "safe"})
    env["payload"]["code"] = "tampered"

    with pytest.raises(InvalidSignatureError):
        verify_envelope(conn, env)


def test_impersonation_wrong_private_key_is_rejected(conn):
    _, _ = _make_agent(conn, agent_id="coder-a", owner="alice")
    attacker_priv, _ = _make_agent(conn, agent_id="mallory", owner="eve")

    forged = sign_envelope(attacker_priv, "coder-a", "task_result", {"code": "evil"})
    with pytest.raises(InvalidSignatureError):
        verify_envelope(conn, forged)

    rejected = conn.execute(
        "SELECT actor, action, reason FROM audit_log WHERE action = 'message_rejected'"
    ).fetchone()
    assert rejected is not None
    assert rejected["actor"] == "coder-a"
    assert "signature" in rejected["reason"].lower()


def test_unknown_agent_and_stale_timestamp_are_rejected(conn):
    priv, _ = generate_keypair()
    unknown_env = sign_envelope(priv, "ghost", "ping", {})
    with pytest.raises(UnknownAgentError):
        verify_envelope(conn, unknown_env)

    coder_priv, _ = _make_agent(conn)
    stale_env = sign_envelope(coder_priv, "coder-a", "ping", {}, timestamp=1000.0)
    with pytest.raises(StaleMessageError):
        verify_envelope(conn, stale_env, now=2000.0, max_age_seconds=300.0)


def test_audit_chain_detects_edit_middle_delete_and_tail_delete(conn):
    h1 = log_event(conn, "system", "step1", reason="first")
    h2 = log_event(conn, "system", "step2", reason="second")
    h3 = log_event(conn, "system", "step3", reason="third")
    assert h1 != GENESIS_HASH and h2 != h1 and h3 != h2

    ok, msg, tip = verify_chain(conn, expected_latest_hash=h3)
    assert ok is True
    assert tip == h3
    assert "3 entries" in msg

    # Tail deletion: internal links still look valid, but expected_latest_hash catches it.
    conn.execute("DELETE FROM audit_log WHERE id = 3")
    conn.commit()
    ok_internal, _, new_tip = verify_chain(conn)
    assert ok_internal is True
    assert new_tip == h2
    ok_tip, tip_msg, _ = verify_chain(conn, expected_latest_hash=h3)
    assert ok_tip is False
    assert "tip hash mismatch" in tip_msg.lower()

    # Middle tampering: editing a reason breaks entry_hash.
    conn.execute("UPDATE audit_log SET reason = 'rewritten' WHERE id = 1")
    conn.commit()
    ok_edit, edit_msg, _ = verify_chain(conn)
    assert ok_edit is False
    assert "tampered" in edit_msg.lower()
    assert latest_hash(conn) == h2
