"""Tamper-evident SHA-256 hash-chained audit logger integrated with auth store."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock

from app.core.database import get_db
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store


@dataclass(frozen=True)
class ChainedAuditEvent:
    log_id: str
    timestamp_utc: datetime
    actor_uid: str
    actor_role: UserRole
    action: str
    resource_id: str
    outcome: str
    prev_hash: str
    integrity_hash: str


class TamperEvidentAuditLogger:
    """Appends security-sensitive actions to an immutable SHA-256 hash chain."""

    _GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self._lock = Lock()
        self._events: list[ChainedAuditEvent] = []

    def log_event(
        self,
        *,
        actor_uid: str,
        actor_role: UserRole,
        action: str,
        resource_id: str,
        outcome: str,
    ) -> ChainedAuditEvent:
        now = datetime.now(timezone.utc)
        log_id = f"sec_{secrets.token_hex(6)}"

        with self._lock:
            prev_hash = self._events[-1].integrity_hash if self._events else self._GENESIS_HASH
            canonical = (
                f"{prev_hash}|{log_id}|{now.isoformat()}|{actor_uid}|"
                f"{actor_role.value}|{action}|{resource_id}|{outcome}"
            ).encode("utf-8")
            integrity_hash = hashlib.sha256(canonical).hexdigest()
            event = ChainedAuditEvent(
                log_id=log_id,
                timestamp_utc=now,
                actor_uid=actor_uid,
                actor_role=actor_role,
                action=action,
                resource_id=resource_id,
                outcome=outcome,
                prev_hash=prev_hash,
                integrity_hash=integrity_hash,
            )
            self._events.append(event)
            get_db().save_item(
                "security_audit_events",
                event.log_id,
                {
                    "log_id": event.log_id,
                    "timestamp_utc": event.timestamp_utc.isoformat(),
                    "actor_uid": event.actor_uid,
                    "actor_role": event.actor_role.value,
                    "action": event.action,
                    "resource_id": event.resource_id,
                    "outcome": event.outcome,
                    "prev_hash": event.prev_hash,
                    "integrity_hash": event.integrity_hash,
                },
            )

        # Mirror event into central auth audit stream (preserving redaction rules and SHA-256 chain hash)
        get_auth_store().record_audit(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action=action,
            resource_id=resource_id,
            outcome=outcome,
            integrity_hash=integrity_hash,
        )
        return event

    def list_events(self) -> list[ChainedAuditEvent]:
        with self._lock:
            return list(reversed(self._events))

    def verify_chain(self) -> bool:
        with self._lock:
            expected_prev = self._GENESIS_HASH
            for event in self._events:
                if event.prev_hash != expected_prev:
                    return False
                canonical = (
                    f"{event.prev_hash}|{event.log_id}|{event.timestamp_utc.isoformat()}|"
                    f"{event.actor_uid}|{event.actor_role.value}|{event.action}|"
                    f"{event.resource_id}|{event.outcome}"
                ).encode("utf-8")
                if hashlib.sha256(canonical).hexdigest() != event.integrity_hash:
                    return False
                expected_prev = event.integrity_hash
            return True

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("security_audit_events")
        with self._lock:
            self._events = [
                ChainedAuditEvent(
                    log_id=d["log_id"],
                    timestamp_utc=datetime.fromisoformat(d["timestamp_utc"]),
                    actor_uid=d["actor_uid"],
                    actor_role=UserRole(d["actor_role"]),
                    action=d["action"],
                    resource_id=d["resource_id"],
                    outcome=d["outcome"],
                    prev_hash=d["prev_hash"],
                    integrity_hash=d["integrity_hash"],
                )
                for _, d in rows
            ]

    def reset_for_tests(self) -> None:
        with self._lock:
            self._events.clear()
        get_db().clear_namespace("security_audit_events")


_security_audit_logger = TamperEvidentAuditLogger()


def get_security_audit_logger() -> TamperEvidentAuditLogger:
    return _security_audit_logger
