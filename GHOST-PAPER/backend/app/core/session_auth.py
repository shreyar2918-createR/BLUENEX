from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Lock

from app.core.config import Settings
from app.core.database import get_db
from app.core.roles import UserRole

SESSION_COOKIE_NAME = "ghost_paper_session"


def hash_password(password: str) -> str:
    """Hash a password using salted scrypt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return f"{salt.hex()}:{digest.hex()}"


def is_valid_scrypt_hash(stored_hash: str | None) -> bool:
    """Return True only when stored_hash is a valid salt_hex:digest_hex scrypt digest."""
    if not stored_hash or ":" not in stored_hash:
        return False
    salt_hex, digest_hex = stored_hash.strip().split(":", 1)
    if len(salt_hex) < 32 or len(digest_hex) != 128:
        return False
    try:
        bytes.fromhex(salt_hex)
        bytes.fromhex(digest_hex)
    except ValueError:
        return False
    return True


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored salted scrypt hash."""
    if not is_valid_scrypt_hash(stored_hash):
        return False
    salt_hex, digest_hex = stored_hash.strip().split(":", 1)
    salt = bytes.fromhex(salt_hex)
    computed = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
    return hmac.compare_digest(computed.hex(), digest_hex)


@dataclass
class StoredUser:
    uid: str
    email: str
    password_hash: str
    role: UserRole
    centre_id: str | None = None
    active: bool = True
    full_name: str | None = None
    admin_slot: int | None = None
    approval_status: str = "approved"
    organization: str | None = None
    admin_code_hash: str | None = None


@dataclass
class RegistrationDecision:
    admin_uid: str
    admin_slot: int | None
    approved: bool
    reason: str | None
    decided_at_utc: datetime


@dataclass
class RegistrationApprovalRecord:
    request_id: str
    uid: str
    email: str
    full_name: str
    requested_role: UserRole
    organization: str
    supporting_info: str
    centre_id: str | None
    status: str  # pending | approved | rejected
    decisions: list[RegistrationDecision] = field(default_factory=list)
    rejection_reason: str | None = None
    notification_message: str = "Registration submitted to CIPHERVAULT and awaiting dual Super Admin approval."
    created_at_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class AuditRecord:
    log_id: str
    timestamp_utc: datetime
    actor_uid: str
    actor_role: UserRole
    action: str
    resource_id: str
    outcome: str
    integrity_hash: str | None = None


@dataclass
class InMemoryAuthStore:
    """Thread-safe foundation store for backend auth sessions, role claims, and audit events."""

    _lock: Lock = field(default_factory=Lock)
    _users_by_uid: dict[str, StoredUser] = field(default_factory=dict)
    _uid_by_email: dict[str, str] = field(default_factory=dict)
    _registrations_by_id: dict[str, RegistrationApprovalRecord] = field(default_factory=dict)
    _revoked_jti: set[str] = field(default_factory=set)
    _audit_logs: list[AuditRecord] = field(default_factory=list)
    _ephemeral_secret: bytes = field(default_factory=lambda: secrets.token_bytes(32))

    def _signing_key(self, settings: Settings) -> bytes:
        if settings.session_secret and settings.session_secret.strip():
            return hashlib.sha256(settings.session_secret.encode("utf-8")).digest()
        if settings.is_production:
            raise RuntimeError("SESSION_SECRET must be configured in production")
        db_key = getattr(get_db(), "_at_rest_key", b"")
        if len(db_key) == 32:
            return db_key
        return self._ephemeral_secret

    @staticmethod
    def _resolve_admin_code_hash(
        admin_code: str | None,
        admin_code_hash: str | None,
        settings: Settings | None = None,
    ) -> str | None:
        forbidden = {
            c.strip()
            for c in (
                settings.boss_1_code if settings else None,
                settings.boss_2_code if settings else None,
            )
            if c and c.strip()
        }
        raw_hash = (admin_code_hash or "").strip()
        if raw_hash:
            if raw_hash in forbidden:
                return None
            if is_valid_scrypt_hash(raw_hash):
                return raw_hash
            # Non-salted token supplied under *_CODE_HASH in non-production: derive salted scrypt hash cleanly
            if ":" not in raw_hash and (settings is None or not settings.is_production):
                return hash_password(raw_hash)
            return None

        raw_code = (admin_code or "").strip()
        if raw_code and raw_code not in forbidden:
            return hash_password(raw_code)
        return None

    def _bootstrap_super_admin_slot_unlocked(
        self,
        email: str | None,
        password: str | None,
        admin_code: str | None,
        admin_code_hash: str | None,
        slot: int,
        settings: Settings | None = None,
    ) -> None:
        if not email or not email.strip() or not password or not password.strip():
            return
        resolved_code_hash = self._resolve_admin_code_hash(admin_code, admin_code_hash, settings)

        normalized = email.strip().lower()
        if normalized in self._uid_by_email:
            existing = self._users_by_uid.get(self._uid_by_email[normalized])
            if existing:
                changed = False
                if existing.admin_slot is None:
                    existing.admin_slot = slot
                    changed = True
                if resolved_code_hash and not existing.admin_code_hash:
                    existing.admin_code_hash = resolved_code_hash
                    changed = True
                if changed:
                    self._persist_user_unlocked(existing)
            return
        uid = f"usr_admin_{slot}_{secrets.token_hex(4)}"
        user = StoredUser(
            uid=uid,
            email=normalized,
            password_hash=hash_password(password),
            role=UserRole.SUPER_ADMIN,
            active=True,
            full_name=f"Super Admin {slot}",
            admin_slot=slot,
            approval_status="approved",
            admin_code_hash=resolved_code_hash,
        )
        self._users_by_uid[uid] = user
        self._uid_by_email[normalized] = uid
        self._persist_user_unlocked(user)

    def bootstrap_from_settings(self, settings: Settings) -> None:
        with self._lock:
            self._bootstrap_super_admin_slot_unlocked(
                settings.super_admin_1_email or settings.bootstrap_admin_email,
                settings.super_admin_1_password or settings.bootstrap_admin_password,
                settings.super_admin_1_code,
                settings.super_admin_1_code_hash,
                slot=1,
                settings=settings,
            )
            self._bootstrap_super_admin_slot_unlocked(
                settings.super_admin_2_email,
                settings.super_admin_2_password,
                settings.super_admin_2_code,
                settings.super_admin_2_code_hash,
                slot=2,
                settings=settings,
            )

    def _persist_user_unlocked(self, user: StoredUser) -> None:
        get_db().save_item(
            "users",
            user.uid,
            {
                "uid": user.uid,
                "email": user.email,
                "password_hash": user.password_hash,
                "role": user.role.value,
                "centre_id": user.centre_id,
                "active": user.active,
                "full_name": user.full_name,
                "admin_slot": user.admin_slot,
                "approval_status": user.approval_status,
                "organization": user.organization,
                "admin_code_hash": user.admin_code_hash,
            },
            encrypt_at_rest=True,
        )

    @staticmethod
    def _persist_registration_unlocked(record: RegistrationApprovalRecord) -> None:
        get_db().save_item(
            "pending_registrations",
            record.request_id,
            {
                "request_id": record.request_id,
                "uid": record.uid,
                "email": record.email,
                "full_name": record.full_name,
                "requested_role": record.requested_role.value,
                "organization": record.organization,
                "supporting_info": record.supporting_info,
                "centre_id": record.centre_id,
                "status": record.status,
                "decisions": [
                    {
                        "admin_uid": d.admin_uid,
                        "admin_slot": d.admin_slot,
                        "approved": d.approved,
                        "reason": d.reason,
                        "decided_at_utc": d.decided_at_utc.isoformat(),
                    }
                    for d in record.decisions
                ],
                "rejection_reason": record.rejection_reason,
                "notification_message": record.notification_message,
                "created_at_utc": record.created_at_utc.isoformat(),
            },
            encrypt_at_rest=True,
        )

    def reload_from_db(self) -> None:
        db = get_db()
        user_rows = db.load_namespace("users")
        reg_rows = db.load_namespace("pending_registrations")
        revoked_rows = db.load_namespace("revoked_jti")
        audit_rows = db.load_namespace("auth_audit")
        with self._lock:
            self._users_by_uid.clear()
            self._uid_by_email.clear()
            self._registrations_by_id.clear()
            for _, data in user_rows:
                u = StoredUser(
                    uid=data["uid"],
                    email=data["email"],
                    password_hash=data["password_hash"],
                    role=UserRole(data["role"]),
                    centre_id=data.get("centre_id"),
                    active=bool(data.get("active", True)),
                    full_name=data.get("full_name"),
                    admin_slot=data.get("admin_slot"),
                    approval_status=data.get("approval_status", "approved"),
                    organization=data.get("organization"),
                    admin_code_hash=data.get("admin_code_hash"),
                )
                self._users_by_uid[u.uid] = u
                self._uid_by_email[u.email] = u.uid

            for _, rd in reg_rows:
                rec = RegistrationApprovalRecord(
                    request_id=rd["request_id"],
                    uid=rd["uid"],
                    email=rd["email"],
                    full_name=rd["full_name"],
                    requested_role=UserRole(rd["requested_role"]),
                    organization=rd["organization"],
                    supporting_info=rd["supporting_info"],
                    centre_id=rd.get("centre_id"),
                    status=rd["status"],
                    decisions=[
                        RegistrationDecision(
                            admin_uid=dec["admin_uid"],
                            admin_slot=dec.get("admin_slot"),
                            approved=bool(dec["approved"]),
                            reason=dec.get("reason"),
                            decided_at_utc=datetime.fromisoformat(dec["decided_at_utc"]),
                        )
                        for dec in rd.get("decisions", [])
                    ],
                    rejection_reason=rd.get("rejection_reason"),
                    notification_message=rd.get("notification_message", ""),
                    created_at_utc=datetime.fromisoformat(rd["created_at_utc"]),
                )
                self._registrations_by_id[rec.request_id] = rec

            self._revoked_jti = {key for key, _ in revoked_rows}
            self._audit_logs = [
                AuditRecord(
                    log_id=d["log_id"],
                    timestamp_utc=datetime.fromisoformat(d["timestamp_utc"]),
                    actor_uid=d["actor_uid"],
                    actor_role=UserRole(d["actor_role"]),
                    action=d["action"],
                    resource_id=d["resource_id"],
                    outcome=d["outcome"],
                    integrity_hash=d.get("integrity_hash"),
                )
                for _, d in audit_rows
            ]

    def register_user(
        self, email: str, password: str, full_name: str | None = None
    ) -> StoredUser:
        normalized = email.strip().lower()
        with self._lock:
            if normalized in self._uid_by_email:
                raise ValueError("An account with this email already exists")
            uid = f"usr_{secrets.token_hex(6)}"
            # Self-registered users always start with the least-privileged non-admin role.
            user = StoredUser(
                uid=uid,
                email=normalized,
                password_hash=hash_password(password),
                role=UserRole.QUESTION_SETTER,
                full_name=full_name.strip() if full_name else None,
            )
            self._users_by_uid[uid] = user
            self._uid_by_email[normalized] = uid
            self._persist_user_unlocked(user)
            self._record_audit_unlocked(
                actor_uid=uid,
                actor_role=user.role,
                action="AUTH_REGISTER",
                resource_id=uid,
                outcome="allowed",
            )
            return user

    def submit_pending_registration(
        self,
        *,
        full_name: str,
        email: str,
        password: str,
        requested_role: UserRole,
        organization: str,
        supporting_info: str,
        centre_id: str | None = None,
    ) -> RegistrationApprovalRecord:
        if requested_role == UserRole.SUPER_ADMIN:
            raise PermissionError("Super Admin accounts cannot be created via normal registration.")
        normalized = email.strip().lower()
        effective_centre = (
            centre_id.strip() if requested_role == UserRole.EXAMINATION_CENTRE and centre_id else None
        )
        with self._lock:
            if normalized in self._uid_by_email:
                raise ValueError("An account with this email already exists")
            uid = f"usr_{secrets.token_hex(6)}"
            req_id = f"REG-{secrets.token_hex(5).upper()}"
            user = StoredUser(
                uid=uid,
                email=normalized,
                password_hash=hash_password(password),
                role=requested_role,
                centre_id=effective_centre,
                active=False,
                full_name=full_name.strip(),
                approval_status="pending",
                organization=organization.strip(),
            )
            record = RegistrationApprovalRecord(
                request_id=req_id,
                uid=uid,
                email=normalized,
                full_name=full_name.strip(),
                requested_role=requested_role,
                organization=organization.strip(),
                supporting_info=supporting_info.strip(),
                centre_id=effective_centre,
                status="pending",
            )
            self._users_by_uid[uid] = user
            self._uid_by_email[normalized] = uid
            self._registrations_by_id[req_id] = record
            self._persist_user_unlocked(user)
            self._persist_registration_unlocked(record)
            self._record_audit_unlocked(
                actor_uid=uid,
                actor_role=requested_role,
                action="REGISTRATION_REQUEST_SUBMITTED",
                resource_id=req_id,
                outcome=f"pending:role={requested_role.value}",
            )
            return record

    def list_registrations(self) -> list[RegistrationApprovalRecord]:
        with self._lock:
            return list(reversed(list(self._registrations_by_id.values())))

    def check_registration_status(self, email: str, password: str) -> RegistrationApprovalRecord | None:
        normalized = email.strip().lower()
        with self._lock:
            uid = self._uid_by_email.get(normalized)
            if not uid:
                return None
            user = self._users_by_uid.get(uid)
            if not user or not verify_password(password, user.password_hash):
                return None
            for rec in reversed(list(self._registrations_by_id.values())):
                if rec.uid == uid:
                    return rec
            return None

    def decide_registration(
        self,
        *,
        request_id: str,
        actor_uid: str,
        actor_slot: int | None,
        approved: bool,
        reason: str | None,
        admin_code: str | None,
        settings: Settings,
    ) -> RegistrationApprovalRecord:
        with self._lock:
            rec = self._registrations_by_id.get(request_id)
            if rec is None:
                raise KeyError(f"Registration request '{request_id}' not found.")
            if rec.uid == actor_uid:
                raise PermissionError("Administrators cannot approve or reject their own request.")
            if rec.status == "rejected":
                raise ValueError("Rejected registration requests cannot become active without a new request.")
            if rec.status == "approved":
                raise ValueError("Registration request is already approved.")

            # If explicit dual-admin codes/hashes are configured on the backend, verify via salted scrypt
            actor_user = self._users_by_uid.get(actor_uid)
            code_configured, code_ok = self._verify_slot_admin_code(
                actor_user, actor_slot, admin_code, settings
            )
            if code_configured and not code_ok:
                self._record_audit_unlocked(
                    actor_uid=actor_uid,
                    actor_role=UserRole.SUPER_ADMIN,
                    action="DUAL_ADMIN_DECISION",
                    resource_id=request_id,
                    outcome="denied:invalid_admin_code",
                )
                raise PermissionError("Invalid Super Admin authorization code.")

            for prev in rec.decisions:
                if prev.admin_uid == actor_uid or (actor_slot is not None and prev.admin_slot == actor_slot):
                    raise ValueError("Duplicate decision from the same Super Administrator is forbidden.")

            dec = RegistrationDecision(
                admin_uid=actor_uid,
                admin_slot=actor_slot,
                approved=approved,
                reason=reason.strip() if reason else None,
                decided_at_utc=datetime.now(timezone.utc),
            )
            rec.decisions.append(dec)

            user = self._users_by_uid.get(rec.uid)
            if not approved:
                rec.status = "rejected"
                rec.rejection_reason = dec.reason
                rec.notification_message = f"Rejected by Super Admin: {dec.reason}"
                if user is not None:
                    user.active = False
                    user.approval_status = "rejected"
                    self._persist_user_unlocked(user)
                self._persist_registration_unlocked(rec)
                self._record_audit_unlocked(
                    actor_uid=actor_uid,
                    actor_role=UserRole.SUPER_ADMIN,
                    action="REGISTRATION_REJECTED",
                    resource_id=request_id,
                    outcome=f"rejected:slot={actor_slot}",
                )
                return rec

            approved_admins = {d.admin_uid for d in rec.decisions if d.approved}
            if len(approved_admins) >= 2:
                rec.status = "approved"
                rec.notification_message = (
                    f"Approved by both Super Administrators for role '{rec.requested_role.value}'."
                )
                if user is not None:
                    user.active = True
                    user.approval_status = "approved"
                    user.role = rec.requested_role
                    user.centre_id = (
                        rec.centre_id if rec.requested_role == UserRole.EXAMINATION_CENTRE else None
                    )
                    self._persist_user_unlocked(user)
                self._record_audit_unlocked(
                    actor_uid=actor_uid,
                    actor_role=UserRole.SUPER_ADMIN,
                    action="REGISTRATION_APPROVED",
                    resource_id=request_id,
                    outcome=f"approved:slot={actor_slot}:role={rec.requested_role.value}",
                )
            else:
                rec.notification_message = "1 of 2 Super Admin approvals recorded; awaiting second administrator."
                self._record_audit_unlocked(
                    actor_uid=actor_uid,
                    actor_role=UserRole.SUPER_ADMIN,
                    action="REGISTRATION_FIRST_APPROVAL",
                    resource_id=request_id,
                    outcome=f"pending_second_admin:slot={actor_slot}",
                )
            self._persist_registration_unlocked(rec)
            return rec

    @staticmethod
    def _verify_slot_admin_code(
        user: StoredUser | None,
        slot: int | None,
        submitted_code: str | None,
        settings: Settings,
    ) -> tuple[bool, bool]:
        """Verify Super Admin auth code with salted scrypt completely separate from BOSS_*_CODE encryption shares."""
        candidate = (submitted_code or "").strip()
        forbidden = {
            c.strip()
            for c in (settings.boss_1_code, settings.boss_2_code)
            if c and c.strip()
        }
        if candidate in forbidden:
            return True, False

        stored_hash = user.admin_code_hash if user and user.admin_code_hash else None
        raw_env_hash = (
            settings.super_admin_1_code_hash
            if slot == 1
            else (settings.super_admin_2_code_hash if slot == 2 else None)
        )
        if not stored_hash and raw_env_hash and is_valid_scrypt_hash(raw_env_hash):
            stored_hash = raw_env_hash.strip()

        if stored_hash:
            return True, bool(candidate) and verify_password(candidate, stored_hash)

        raw_env_code: str | None = None
        if slot == 1 and settings.super_admin_1_code and settings.super_admin_1_code.strip():
            raw_env_code = settings.super_admin_1_code.strip()
        elif slot == 2 and settings.super_admin_2_code and settings.super_admin_2_code.strip():
            raw_env_code = settings.super_admin_2_code.strip()
        elif not settings.is_production and raw_env_hash and raw_env_hash.strip() and ":" not in raw_env_hash:
            raw_env_code = raw_env_hash.strip()

        if raw_env_code and raw_env_code not in forbidden:
            return True, bool(candidate) and hmac.compare_digest(
                hashlib.sha256(candidate.encode("utf-8")).digest(),
                hashlib.sha256(raw_env_code.encode("utf-8")).digest(),
            )
        return False, False

    def authenticate_super_admin(
        self,
        email: str,
        password: str,
        admin_code: str,
        settings: Settings,
    ) -> StoredUser:
        normalized = email.strip().lower()
        with self._lock:
            uid = self._uid_by_email.get(normalized)
            user = self._users_by_uid.get(uid) if uid else None
            if not user or user.role != UserRole.SUPER_ADMIN or not user.active:
                raise PermissionError("Invalid Super Admin credentials.")
            if not verify_password(password, user.password_hash):
                self._record_audit_unlocked(
                    actor_uid=user.uid,
                    actor_role=UserRole.SUPER_ADMIN,
                    action="SUPER_ADMIN_LOGIN",
                    resource_id=user.uid,
                    outcome="denied:bad_password",
                )
                raise PermissionError("Invalid Super Admin credentials.")

            configured, code_valid = self._verify_slot_admin_code(
                user, user.admin_slot or 1, admin_code, settings
            )
            if not configured:
                raise RuntimeError(
                    "Super Admin authorization codes are not configured yet (complete Prompt 3 setup)."
                )
            if not code_valid:
                self._record_audit_unlocked(
                    actor_uid=user.uid,
                    actor_role=UserRole.SUPER_ADMIN,
                    action="SUPER_ADMIN_LOGIN",
                    resource_id=user.uid,
                    outcome="denied:bad_admin_code",
                )
                raise PermissionError("Invalid Super Admin authorization code.")

            self._record_audit_unlocked(
                actor_uid=user.uid,
                actor_role=UserRole.SUPER_ADMIN,
                action="SUPER_ADMIN_LOGIN",
                resource_id=user.uid,
                outcome=f"allowed:slot={user.admin_slot}",
            )
            return user

    def authenticate_user_checked(self, email: str, password: str) -> StoredUser | None:
        normalized = email.strip().lower()
        with self._lock:
            uid = self._uid_by_email.get(normalized)
            if not uid:
                return None
            user = self._users_by_uid.get(uid)
            if not user:
                return None
            if not verify_password(password, user.password_hash):
                self._record_audit_unlocked(
                    actor_uid=user.uid,
                    actor_role=user.role,
                    action="AUTH_LOGIN",
                    resource_id=user.uid,
                    outcome="denied",
                )
                return None
            if user.approval_status == "pending":
                raise PermissionError("Account is awaiting dual Super Admin approval.")
            if user.approval_status == "rejected":
                raise PermissionError("Registration request was rejected by administrators.")
            if not user.active:
                raise PermissionError("Account is inactive.")
            self._record_audit_unlocked(
                actor_uid=user.uid,
                actor_role=user.role,
                action="AUTH_LOGIN",
                resource_id=user.uid,
                outcome="allowed",
            )
            return user

    def authenticate_user(self, email: str, password: str) -> StoredUser | None:
        try:
            return self.authenticate_user_checked(email, password)
        except PermissionError:
            return None

    def assign_role(
        self,
        actor_uid: str,
        actor_role: UserRole,
        target_uid: str,
        new_role: UserRole,
        centre_id: str | None = None,
    ) -> StoredUser:
        with self._lock:
            user = self._users_by_uid.get(target_uid)
            if not user:
                raise KeyError(f"User '{target_uid}' not found")
            if new_role == UserRole.SUPER_ADMIN and user.role != UserRole.SUPER_ADMIN:
                active_admins = [
                    u for u in self._users_by_uid.values() if u.role == UserRole.SUPER_ADMIN and u.active
                ]
                if len(active_admins) >= 2:
                    raise ValueError("Maximum of two authorized Super Admin accounts enforced.")
            user.role = new_role
            user.centre_id = centre_id if new_role == UserRole.EXAMINATION_CENTRE else None
            self._persist_user_unlocked(user)
            self._record_audit_unlocked(
                actor_uid=actor_uid,
                actor_role=actor_role,
                action="ADMIN_ASSIGN_ROLE",
                resource_id=target_uid,
                outcome="allowed",
            )
            return user

    def get_user(self, uid: str) -> StoredUser | None:
        with self._lock:
            return self._users_by_uid.get(uid)

    def list_users(self) -> list[StoredUser]:
        with self._lock:
            return list(self._users_by_uid.values())

    def upsert_external_user(
        self,
        *,
        uid: str,
        email: str,
        role: UserRole,
        centre_id: str | None = None,
    ) -> StoredUser:
        normalized = email.strip().lower() if email else ""
        effective_centre = centre_id if role == UserRole.EXAMINATION_CENTRE else None
        with self._lock:
            existing = self._users_by_uid.get(uid)
            if existing is not None:
                if normalized:
                    existing.email = normalized
                    self._uid_by_email[normalized] = uid
                existing.role = role
                existing.centre_id = effective_centre
                self._persist_user_unlocked(existing)
                return existing
            user = StoredUser(
                uid=uid,
                email=normalized,
                password_hash="",  # External Firebase accounts cannot use local password login
                role=role,
                centre_id=effective_centre,
                active=True,
            )
            self._users_by_uid[uid] = user
            if normalized:
                self._uid_by_email[normalized] = uid
            self._persist_user_unlocked(user)
            return user

    def create_session_token(self, user: StoredUser, settings: Settings) -> tuple[str, datetime]:
        now = datetime.now(timezone.utc)
        # Hard backend security cap: maximum 10 minutes session lifetime
        ttl_minutes = min(max(1, settings.session_ttl_minutes), 10)
        expires_at = now + timedelta(minutes=ttl_minutes)
        payload = {
            "jti": secrets.token_hex(12),
            "uid": user.uid,
            "email": user.email,
            "role": user.role.value,
            "centre_id": user.centre_id,
            "admin_slot": user.admin_slot,
            "iat": int(now.timestamp()),
            "exp": int(expires_at.timestamp()),
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        body_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._signing_key(settings), body_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{body_b64}.{sig_b64}", expires_at

    def verify_session_token_with_expiry(
        self, token: str, settings: Settings
    ) -> tuple[StoredUser, datetime]:
        if not token or "." not in token:
            raise ValueError("Malformed session token")
        body_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            self._signing_key(settings), body_b64.encode("ascii"), hashlib.sha256
        ).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            raise ValueError("Invalid session signature")

        padded = body_b64 + "=" * (-len(body_b64) % 4)
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception as exc:
            raise ValueError("Malformed session payload") from exc

        jti = payload.get("jti")
        exp = payload.get("exp")
        iat = payload.get("iat")
        uid = payload.get("uid")
        if not jti or not isinstance(exp, int) or not uid:
            raise ValueError("Incomplete session claims")
        now_ts = int(datetime.now(timezone.utc).timestamp())
        if now_ts >= exp:
            raise ValueError("Session expired")
        if isinstance(iat, int) and (exp - iat) > 600:
            raise ValueError("Session lifetime exceeds 10-minute policy")

        with self._lock:
            if jti in self._revoked_jti:
                raise ValueError("Session has been revoked")
            user = self._users_by_uid.get(uid)
            if not user or not user.active or user.approval_status != "approved":
                raise ValueError("Account unavailable or pending approval")
            return user, datetime.fromtimestamp(exp, tz=timezone.utc)

    def verify_session_token(self, token: str, settings: Settings) -> StoredUser:
        user, _ = self.verify_session_token_with_expiry(token, settings)
        return user

    def revoke_session_token(self, token: str, settings: Settings) -> None:
        if not token or "." not in token:
            return
        body_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            self._signing_key(settings), body_b64.encode("ascii"), hashlib.sha256
        ).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return
        padded = body_b64 + "=" * (-len(body_b64) % 4)
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except Exception:
            return
        jti = payload.get("jti")
        uid = payload.get("uid")
        if isinstance(jti, str):
            with self._lock:
                self._revoked_jti.add(jti)
                get_db().save_item("revoked_jti", jti, {"revoked": True}, encrypt_at_rest=True)
                user = self._users_by_uid.get(uid) if isinstance(uid, str) else None
                if user:
                    self._record_audit_unlocked(
                        actor_uid=user.uid,
                        actor_role=user.role,
                        action="AUTH_LOGOUT",
                        resource_id=user.uid,
                        outcome="allowed",
                    )

    def list_audit_logs(self) -> list[AuditRecord]:
        with self._lock:
            return list(reversed(self._audit_logs))

    def record_audit(
        self,
        *,
        actor_uid: str,
        actor_role: UserRole,
        action: str,
        resource_id: str,
        outcome: str,
        integrity_hash: str | None = None,
    ) -> None:
        with self._lock:
            self._record_audit_unlocked(
                actor_uid=actor_uid,
                actor_role=actor_role,
                action=action,
                resource_id=resource_id,
                outcome=outcome,
                integrity_hash=integrity_hash,
            )

    def _record_audit_unlocked(
        self,
        actor_uid: str,
        actor_role: UserRole,
        action: str,
        resource_id: str,
        outcome: str,
        integrity_hash: str | None = None,
    ) -> None:
        rec = AuditRecord(
            log_id=f"log_{secrets.token_hex(6)}",
            timestamp_utc=datetime.now(timezone.utc),
            actor_uid=actor_uid,
            actor_role=actor_role,
            action=action,
            resource_id=resource_id,
            outcome=outcome,
            integrity_hash=integrity_hash,
        )
        self._audit_logs.append(rec)
        get_db().save_item(
            "auth_audit",
            rec.log_id,
            {
                "log_id": rec.log_id,
                "timestamp_utc": rec.timestamp_utc.isoformat(),
                "actor_uid": rec.actor_uid,
                "actor_role": rec.actor_role.value,
                "action": rec.action,
                "resource_id": rec.resource_id,
                "outcome": rec.outcome,
                "integrity_hash": rec.integrity_hash,
            },
        )

    def reset_for_tests(self) -> None:
        with self._lock:
            self._users_by_uid.clear()
            self._uid_by_email.clear()
            self._registrations_by_id.clear()
            self._revoked_jti.clear()
            self._audit_logs.clear()
        db = get_db()
        db.clear_namespace("users")
        db.clear_namespace("pending_registrations")
        db.clear_namespace("revoked_jti")
        db.clear_namespace("auth_audit")


_auth_store = InMemoryAuthStore()


def get_auth_store() -> InMemoryAuthStore:
    return _auth_store
