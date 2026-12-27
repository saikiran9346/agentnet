"""Ed25519 identity keys, signed message envelopes, and nonce replay protection."""

from __future__ import annotations

import base64
import json
import sqlite3
import time
import uuid
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from agentnet.audit import log_event

REQUIRED_ENVELOPE_FIELDS = ("sender_id", "msg_type", "payload", "nonce", "timestamp", "signature")
DEFAULT_MAX_AGE_SECONDS = 300.0


class SecurityError(Exception):
    """Base error for message authentication or replay checks."""


class UnknownAgentError(SecurityError):
    """Raised when the claimed sender is not registered."""


class InvalidSignatureError(SecurityError):
    """Raised when the Ed25519 signature fails verification."""


class StaleMessageError(SecurityError):
    """Raised when a message timestamp is too old or too far in the future."""


class ReplayError(SecurityError):
    """Raised when a (sender_id, nonce) pair has already been seen."""


class AgentStoppedError(SecurityError):
    """Raised when a stopped agent (or any agent during global stop) tries to send a message."""


def canonical_json(data: Any) -> bytes:
    """Serialize data deterministically so signatures verify consistently."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Generate an Ed25519 private key and base64-encoded raw public key."""
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return private_key, base64.b64encode(raw_public).decode("ascii")


def load_public_key(public_key_b64: str) -> Ed25519PublicKey:
    """Decode a base64-encoded raw Ed25519 public key."""
    raw = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
    return Ed25519PublicKey.from_public_bytes(raw)


def private_key_to_pem(private_key: Ed25519PrivateKey) -> bytes:
    """Serialize an Ed25519 private key as unencrypted PKCS8 PEM bytes."""
    return private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )


def load_private_key_pem(pem_bytes: bytes) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PKCS8 PEM bytes."""
    key = load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Key file is not an Ed25519 private key.")
    return key


def sign_owner_authorization(
    owner_private_key: Ed25519PrivateKey,
    *,
    owner_id: str,
    agent_id: str,
    role: str,
    skills: list[str],
    permissions: list[str],
    agent_public_key_b64: str,
    nonce: str | None = None,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Sign an owner's approval to register a specific agent profile and public key."""
    payload = {
        "owner_id": owner_id.strip(),
        "agent_id": agent_id.strip(),
        "role": role.strip().lower(),
        "skills": sorted({str(s).strip().lower() for s in skills if str(s).strip()}),
        "permissions": sorted({str(p).strip().lower() for p in permissions if str(p).strip()}),
        "public_key_b64": agent_public_key_b64.strip(),
    }
    return sign_envelope(
        owner_private_key,
        sender_id=owner_id.strip(),
        msg_type="agent_registration",
        payload=payload,
        nonce=nonce,
        timestamp=timestamp,
    )


def verify_owner_authorization(
    conn: sqlite3.Connection,
    auth_envelope: dict[str, Any],
    *,
    expected_owner: str,
    expected_agent_id: str,
    expected_role: str,
    expected_skills: list[str],
    expected_permissions: list[str],
    expected_public_key_b64: str,
    max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify an owner-signed agent registration proof against the owners table."""
    if not isinstance(auth_envelope, dict):
        raise InvalidSignatureError("Owner authorization must be a signed envelope dict.")

    missing = [f for f in REQUIRED_ENVELOPE_FIELDS if f not in auth_envelope]
    if missing:
        raise InvalidSignatureError(
            f"Owner authorization missing fields: {', '.join(missing)}"
        )

    owner_id = str(auth_envelope["sender_id"]).strip()
    if owner_id != expected_owner.strip():
        log_event(
            conn,
            actor=owner_id or "unknown",
            action="registration_rejected",
            target=expected_agent_id,
            reason=f"owner mismatch: claimed '{expected_owner}' but signed by '{owner_id}'",
        )
        raise InvalidSignatureError(
            f"Owner mismatch: registration claims '{expected_owner}', envelope sender is '{owner_id}'."
        )

    if str(auth_envelope["msg_type"]) != "agent_registration":
        raise InvalidSignatureError("Owner authorization msg_type must be 'agent_registration'.")

    row = conn.execute(
        "SELECT public_key_b64 FROM owners WHERE owner_id = ?",
        (owner_id,),
    ).fetchone()
    if row is None:
        log_event(
            conn,
            actor=owner_id,
            action="registration_rejected",
            target=expected_agent_id,
            reason="unenrolled owner",
        )
        raise UnknownAgentError(f"Owner '{owner_id}' is not enrolled.")

    try:
        ts = float(auth_envelope["timestamp"])
    except (TypeError, ValueError) as exc:
        raise InvalidSignatureError("Owner authorization timestamp must be a number.") from exc

    current_time = time.time() if now is None else float(now)
    age = current_time - ts
    if abs(age) > max_age_seconds:
        log_event(
            conn,
            actor=owner_id,
            action="registration_rejected",
            target=expected_agent_id,
            reason=f"stale owner authorization (age={age:.1f}s)",
        )
        raise StaleMessageError(f"Owner authorization timestamp outside window ({age:.1f}s).")

    nonce = str(auth_envelope["nonce"])
    if not nonce:
        raise InvalidSignatureError("Owner authorization nonce must be non-empty.")

    try:
        public_key = load_public_key(row["public_key_b64"])
        signature = base64.b64decode(auth_envelope["signature"].encode("ascii"), validate=True)
        body = _envelope_body(auth_envelope)
        public_key.verify(signature, canonical_json(body))
    except (InvalidSignature, ValueError, TypeError) as exc:
        log_event(
            conn,
            actor=owner_id,
            action="registration_rejected",
            target=expected_agent_id,
            reason="invalid owner Ed25519 signature",
            details={"nonce": nonce},
        )
        raise InvalidSignatureError(f"Invalid owner signature for '{owner_id}'.") from exc

    expected_payload = {
        "owner_id": expected_owner.strip(),
        "agent_id": expected_agent_id.strip(),
        "role": expected_role.strip().lower(),
        "skills": sorted(expected_skills),
        "permissions": sorted(expected_permissions),
        "public_key_b64": expected_public_key_b64.strip(),
    }
    if body["payload"] != expected_payload:
        log_event(
            conn,
            actor=owner_id,
            action="registration_rejected",
            target=expected_agent_id,
            reason="owner authorization payload does not match registration request",
        )
        raise InvalidSignatureError("Owner authorization does not match requested agent profile.")

    nonce_sender = f"owner:{owner_id}"
    try:
        conn.execute(
            "INSERT INTO used_nonces (sender_id, nonce, seen_at) VALUES (?, ?, ?)",
            (nonce_sender, nonce, current_time),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        log_event(
            conn,
            actor=owner_id,
            action="registration_rejected",
            target=expected_agent_id,
            reason="replayed owner authorization nonce",
            details={"nonce": nonce},
        )
        raise ReplayError(f"Replayed owner authorization nonce '{nonce}'.") from exc

    return body


def _envelope_body(envelope: dict[str, Any]) -> dict[str, Any]:
    return {
        "sender_id": envelope["sender_id"],
        "msg_type": envelope["msg_type"],
        "payload": envelope["payload"],
        "nonce": envelope["nonce"],
        "timestamp": envelope["timestamp"],
    }


def sign_envelope(
    private_key: Ed25519PrivateKey,
    sender_id: str,
    msg_type: str,
    payload: dict[str, Any],
    nonce: str | None = None,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Build and Ed25519-sign a message envelope with a fresh nonce."""
    body = {
        "sender_id": sender_id,
        "msg_type": msg_type,
        "payload": payload,
        "nonce": nonce or uuid.uuid4().hex,
        "timestamp": round(time.time() if timestamp is None else float(timestamp), 3),
    }
    signature = private_key.sign(canonical_json(body))
    envelope = dict(body)
    envelope["signature"] = base64.b64encode(signature).decode("ascii")
    return envelope


def verify_envelope(
    conn: sqlite3.Connection,
    envelope: dict[str, Any],
    *,
    max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
    record_nonce: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify sender registration, timestamp freshness, Ed25519 signature, and nonce.

    Logs rejected messages to the audit log before raising a SecurityError.
    Returns the verified envelope body on success.
    """
    if not isinstance(envelope, dict):
        raise InvalidSignatureError("Envelope must be a dict.")

    missing = [f for f in REQUIRED_ENVELOPE_FIELDS if f not in envelope]
    if missing:
        raise InvalidSignatureError(f"Envelope missing required fields: {', '.join(missing)}")

    sender_id = str(envelope["sender_id"])
    msg_type = str(envelope["msg_type"])
    nonce = str(envelope["nonce"])
    if not sender_id or not msg_type or not nonce:
        raise InvalidSignatureError("sender_id, msg_type, and nonce must be non-empty.")

    try:
        ts = float(envelope["timestamp"])
    except (TypeError, ValueError) as exc:
        raise InvalidSignatureError("timestamp must be a number.") from exc

    global_stop_row = conn.execute(
        "SELECT value FROM control_state WHERE key = 'global_stop'"
    ).fetchone()
    if global_stop_row and global_stop_row["value"] == "1":
        log_event(
            conn,
            actor=sender_id,
            action="message_rejected",
            target=msg_type,
            reason="blocked because global stop is active",
        )
        raise AgentStoppedError("Global stop is active; messages are blocked.")

    row = conn.execute(
        "SELECT public_key_b64, status FROM agents WHERE agent_id = ?",
        (sender_id,),
    ).fetchone()
    if row is None:
        log_event(
            conn,
            actor=sender_id,
            action="message_rejected",
            target=msg_type,
            reason="unknown agent id",
        )
        raise UnknownAgentError(f"Unknown sender_id: {sender_id}")

    if row["status"] != "active":
        log_event(
            conn,
            actor=sender_id,
            action="message_rejected",
            target=msg_type,
            reason=f"blocked because agent status is '{row['status']}'",
        )
        raise AgentStoppedError(f"Agent '{sender_id}' is stopped and cannot send messages.")

    current_time = time.time() if now is None else float(now)
    age = current_time - ts
    if abs(age) > max_age_seconds:
        log_event(
            conn,
            actor=sender_id,
            action="message_rejected",
            target=msg_type,
            reason=f"stale timestamp (age={age:.1f}s, limit={max_age_seconds:.1f}s)",
            details={"nonce": nonce},
        )
        raise StaleMessageError(f"Message timestamp outside allowed window ({age:.1f}s).")

    try:
        public_key = load_public_key(row["public_key_b64"])
        signature = base64.b64decode(envelope["signature"].encode("ascii"), validate=True)
        body = _envelope_body(envelope)
        public_key.verify(signature, canonical_json(body))
    except (InvalidSignature, ValueError, TypeError) as exc:
        log_event(
            conn,
            actor=sender_id,
            action="message_rejected",
            target=msg_type,
            reason="invalid Ed25519 signature",
            details={"nonce": nonce},
        )
        raise InvalidSignatureError(f"Invalid signature for claimed sender '{sender_id}'.") from exc

    if record_nonce:
        try:
            conn.execute(
                "INSERT INTO used_nonces (sender_id, nonce, seen_at) VALUES (?, ?, ?)",
                (sender_id, nonce, current_time),
            )
            conn.commit()
        except sqlite3.IntegrityError as exc:
            log_event(
                conn,
                actor=sender_id,
                action="message_rejected",
                target=msg_type,
                reason="replayed nonce",
                details={"nonce": nonce},
            )
            raise ReplayError(f"Replayed nonce '{nonce}' for sender '{sender_id}'.") from exc

    return body
