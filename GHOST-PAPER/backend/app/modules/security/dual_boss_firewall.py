"""Member 3 Dual-Boss Paper Firewall session manager integrated with FastAPI RBAC & API keys."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any

from app.core.config import Settings
from app.core.database import get_db
from app.core.roles import UserRole
from app.modules.security.aes_gcm import reconstruct_master_key
from app.modules.security.audit_logger import get_security_audit_logger


@dataclass
class PendingBossAuth:
    role_slot: str  # "boss1" | "boss2"
    encrypted_code: str
    submitted_by_uid: str
    expires_at_utc: datetime


@dataclass
class FirewallSession:
    firewall_session_id: str
    master_key: bytearray
    created_at_utc: datetime
    expires_at_utc: datetime
    combined_bundles: dict[str, dict[str, Any]] = field(default_factory=dict)

    def wipe(self) -> None:
        for i in range(len(self.master_key)):
            self.master_key[i] = 0
        self.combined_bundles.clear()


class DualBossFirewallStore:
    """Maintains synchronized Dual-Boss unlock sessions and server-only 256-bit master keys."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._pending: PendingBossAuth | None = None
        self._sessions: dict[str, FirewallSession] = {}

    def _cleanup_expired_unlocked(self, now: datetime) -> None:
        if self._pending and self._pending.expires_at_utc <= now:
            self._pending = None
        expired_ids = [sid for sid, sess in self._sessions.items() if sess.expires_at_utc <= now]
        for sid in expired_ids:
            sess = self._sessions.pop(sid)
            sess.wipe()

    @staticmethod
    def _timing_equal(a: str, b: str) -> bool:
        da = hashlib.sha256(a.encode("utf-8")).digest()
        db = hashlib.sha256(b.encode("utf-8")).digest()
        return hmac.compare_digest(da, db) and len(a) == len(b)

    def submit_boss_code(
        self,
        *,
        encrypted_code: str,
        actor_uid: str,
        actor_role: UserRole,
        settings: Settings,
    ) -> tuple[str, FirewallSession | None, str]:
        """Validate Boss 1 / Boss 2 code inside sync window and reconstruct 256-bit master key."""
        boss1_expected = (settings.boss_1_code or "").strip()
        boss2_expected = (settings.boss_2_code or "").strip()
        if not boss1_expected or not boss2_expected:
            raise RuntimeError("Dual-Boss codes (BOSS_1_CODE / BOSS_2_CODE) are not configured.")

        now = datetime.now(timezone.utc)
        code = encrypted_code.strip()

        if self._timing_equal(code, boss1_expected):
            role_slot = "boss1"
        elif self._timing_equal(code, boss2_expected):
            role_slot = "boss2"
        else:
            get_security_audit_logger().log_event(
                actor_uid=actor_uid,
                actor_role=actor_role,
                action="DUAL_BOSS_INVALID_CODE",
                resource_id="firewall",
                outcome="denied",
            )
            raise PermissionError("Invalid encrypted boss code.")

        with self._lock:
            self._cleanup_expired_unlocked(now)
            if self._pending and self._pending.role_slot != role_slot:
                first = self._pending
                self._pending = None
                c1 = code if role_slot == "boss1" else first.encrypted_code
                c2 = code if role_slot == "boss2" else first.encrypted_code
                master_key = bytearray(reconstruct_master_key(c1, c2))
                sid = f"fw_{secrets.token_hex(12)}"
                expires = now + timedelta(seconds=settings.dual_boss_ttl_seconds)
                session = FirewallSession(
                    firewall_session_id=sid,
                    master_key=master_key,
                    created_at_utc=now,
                    expires_at_utc=expires,
                )
                self._sessions[sid] = session
                self._persist_session(session)
                get_security_audit_logger().log_event(
                    actor_uid=actor_uid,
                    actor_role=actor_role,
                    action="DUAL_BOSS_UNLOCKED",
                    resource_id=sid,
                    outcome="allowed",
                )
                return (
                    "UNLOCKED",
                    session,
                    "Both bosses verified within sync window. Dual-Boss firewall session granted.",
                )

            self._pending = PendingBossAuth(
                role_slot=role_slot,
                encrypted_code=code,
                submitted_by_uid=actor_uid,
                expires_at_utc=now + timedelta(seconds=settings.dual_boss_sync_window_seconds),
            )
            get_security_audit_logger().log_event(
                actor_uid=actor_uid,
                actor_role=actor_role,
                action="DUAL_BOSS_PARTIAL_AUTH",
                resource_id=role_slot,
                outcome="allowed",
            )
            return (
                "PENDING_SECOND_BOSS",
                None,
                f"{role_slot.upper()} verified. Waiting for partner boss within {settings.dual_boss_sync_window_seconds}s.",
            )

    def get_active_session(self, firewall_session_id: str) -> FirewallSession:
        now = datetime.now(timezone.utc)
        with self._lock:
            self._cleanup_expired_unlocked(now)
            session = self._sessions.get(firewall_session_id)
            if session is None:
                raise PermissionError("Active Dual-Boss firewall session required.")
            return session

    def lock_session(
        self,
        firewall_session_id: str,
        *,
        actor_uid: str,
        actor_role: UserRole,
    ) -> None:
        with self._lock:
            session = self._sessions.pop(firewall_session_id, None)
            if session is not None:
                session.wipe()
        get_db().delete_item("dual_boss_sessions", firewall_session_id)
        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="DUAL_BOSS_LOCKED",
            resource_id=firewall_session_id,
            outcome="allowed",
        )

    @staticmethod
    def _persist_session(session: FirewallSession) -> None:
        get_db().save_item(
            "dual_boss_sessions",
            session.firewall_session_id,
            {
                "firewall_session_id": session.firewall_session_id,
                "master_key_b64": base64.b64encode(bytes(session.master_key)).decode("ascii"),
                "created_at_utc": session.created_at_utc.isoformat(),
                "expires_at_utc": session.expires_at_utc.isoformat(),
            },
            encrypt_at_rest=True,
        )

    def reload_from_db(self) -> None:
        now = datetime.now(timezone.utc)
        rows = get_db().load_namespace("dual_boss_sessions")
        with self._lock:
            self._sessions.clear()
            for sid, d in rows:
                exp = datetime.fromisoformat(d["expires_at_utc"])
                if exp <= now:
                    continue
                mk = bytearray(base64.b64decode(d["master_key_b64"], validate=True))
                self._sessions[sid] = FirewallSession(
                    firewall_session_id=d["firewall_session_id"],
                    master_key=mk,
                    created_at_utc=datetime.fromisoformat(d["created_at_utc"]),
                    expires_at_utc=exp,
                )

    def reset_for_tests(self) -> None:
        with self._lock:
            self._pending = None
            for session in self._sessions.values():
                session.wipe()
            self._sessions.clear()
        get_db().clear_namespace("dual_boss_sessions")


_firewall_store = DualBossFirewallStore()


def get_dual_boss_firewall() -> DualBossFirewallStore:
    return _firewall_store
