from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Literal

from app.core.config import Settings
from app.core.database import get_db
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store

ApiKeyScope = Literal["dual_boss", "split_store", "combine", "verify"]

STAGE_API_KEY_SCOPES: dict[ApiKeyScope, str] = {
    "dual_boss": "Dual-Boss Authentication Gateway",
    "split_store": "Page-Split & Distributed Storage",
    "combine": "Server Merge & Combine",
    "verify": "Original vs. Duplicate Release Verification",
}


def hash_api_key(raw_key: str) -> str:
    """Hash raw API keys server-side with SHA-256 before storage or comparison."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _key_prefix(raw_key: str) -> str:
    stripped = raw_key.strip()
    if len(stripped) <= 6:
        return "***"
    return f"{stripped[:4]}...{stripped[-2:]}"


@dataclass
class ApiKeyRecord:
    """Server-side API-key record (stores SHA-256 hash only, never raw secret)."""

    key_id: str
    scope: ApiKeyScope
    description: str
    key_hash: str
    key_prefix: str
    active: bool = True
    created_at_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    revoked_at_utc: datetime | None = None
    last_used_at_utc: datetime | None = None


@dataclass
class ApiKeyStore:
    """Thread-safe Member 3 API-key store supporting validation, rotation, and revocation."""

    _lock: Lock = field(default_factory=Lock)
    _keys_by_id: dict[str, ApiKeyRecord] = field(default_factory=dict)

    def bootstrap_from_settings(self, settings: Settings) -> None:
        env_mapping: list[tuple[ApiKeyScope, str | None]] = [
            ("dual_boss", settings.dual_boss_api_key),
            ("split_store", settings.split_store_api_key),
            ("combine", settings.combine_api_key),
            ("verify", settings.verify_api_key),
        ]
        for scope, raw_value in env_mapping:
            if not raw_value or not raw_value.strip():
                continue
            lowered = raw_value.strip().lower()
            if "replace" in lowered or "placeholder" in lowered:
                continue
            self._register_env_key(scope=scope, raw_key=raw_value.strip())

    def _register_env_key(self, scope: ApiKeyScope, raw_key: str) -> ApiKeyRecord:
        digest = hash_api_key(raw_key)
        with self._lock:
            for existing in self._keys_by_id.values():
                if existing.scope == scope and existing.key_hash == digest and existing.active:
                    return existing
            key_id = f"key_{scope}_{secrets.token_hex(4)}"
            record = ApiKeyRecord(
                key_id=key_id,
                scope=scope,
                description=STAGE_API_KEY_SCOPES[scope],
                key_hash=digest,
                key_prefix=_key_prefix(raw_key),
                active=True,
            )
            self._keys_by_id[key_id] = record
            self._persist_record(record)
            return record

    @staticmethod
    def _persist_record(record: ApiKeyRecord) -> None:
        get_db().save_item(
            "api_keys",
            record.key_id,
            {
                "key_id": record.key_id,
                "scope": record.scope,
                "description": record.description,
                "key_hash": record.key_hash,
                "key_prefix": record.key_prefix,
                "active": record.active,
                "created_at_utc": record.created_at_utc.isoformat(),
                "revoked_at_utc": record.revoked_at_utc.isoformat() if record.revoked_at_utc else None,
                "last_used_at_utc": record.last_used_at_utc.isoformat() if record.last_used_at_utc else None,
            },
            encrypt_at_rest=True,
        )

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("api_keys")
        with self._lock:
            self._keys_by_id.clear()
            for _, data in rows:
                rec = ApiKeyRecord(
                    key_id=data["key_id"],
                    scope=data["scope"],
                    description=data["description"],
                    key_hash=data["key_hash"],
                    key_prefix=data["key_prefix"],
                    active=bool(data["active"]),
                    created_at_utc=datetime.fromisoformat(data["created_at_utc"]),
                    revoked_at_utc=datetime.fromisoformat(data["revoked_at_utc"])
                    if data.get("revoked_at_utc")
                    else None,
                    last_used_at_utc=datetime.fromisoformat(data["last_used_at_utc"])
                    if data.get("last_used_at_utc")
                    else None,
                )
                self._keys_by_id[rec.key_id] = rec

    def rotate_key(
        self,
        *,
        scope: ApiKeyScope,
        actor_uid: str,
        actor_role: UserRole,
        new_raw_key: str | None = None,
    ) -> tuple[ApiKeyRecord, str]:
        """Revoke existing active keys for `scope` and issue a freshly hashed key."""
        raw_secret = (new_raw_key.strip() if new_raw_key else "") or f"gp_{scope}_{secrets.token_urlsafe(24)}"
        digest = hash_api_key(raw_secret)
        now = datetime.now(timezone.utc)
        key_id = f"key_{scope}_{secrets.token_hex(4)}"

        with self._lock:
            for existing in self._keys_by_id.values():
                if existing.scope == scope and existing.active:
                    existing.active = False
                    existing.revoked_at_utc = now

            record = ApiKeyRecord(
                key_id=key_id,
                scope=scope,
                description=STAGE_API_KEY_SCOPES[scope],
                key_hash=digest,
                key_prefix=_key_prefix(raw_secret),
                active=True,
                created_at_utc=now,
            )
            self._keys_by_id[key_id] = record
            for existing in self._keys_by_id.values():
                self._persist_record(existing)

        get_auth_store().record_audit(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="API_KEY_ROTATED",
            resource_id=f"{scope}:{key_id}",
            outcome="allowed",
        )
        return record, raw_secret

    def revoke_key(
        self,
        *,
        key_id: str,
        actor_uid: str,
        actor_role: UserRole,
    ) -> ApiKeyRecord:
        with self._lock:
            record = self._keys_by_id.get(key_id)
            if not record:
                raise KeyError(f"API key '{key_id}' not found")
            if record.active:
                record.active = False
                record.revoked_at_utc = datetime.now(timezone.utc)
                self._persist_record(record)

        get_auth_store().record_audit(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="API_KEY_REVOKED",
            resource_id=f"{record.scope}:{record.key_id}",
            outcome="allowed",
        )
        return record

    def verify_key(self, raw_key: str, *, scope: ApiKeyScope) -> ApiKeyRecord | None:
        if not raw_key or not raw_key.strip():
            return None
        candidate_hash = hash_api_key(raw_key.strip())
        now = datetime.now(timezone.utc)

        with self._lock:
            matched: ApiKeyRecord | None = None
            # Iterate over all records without early exit for constant-time comparison across keys.
            for record in self._keys_by_id.values():
                if record.scope != scope:
                    continue
                is_match = hmac.compare_digest(candidate_hash, record.key_hash)
                if is_match and record.active:
                    matched = record
            if matched is not None:
                matched.last_used_at_utc = now
            return matched

    def list_metadata(self) -> list[ApiKeyRecord]:
        with self._lock:
            return list(self._keys_by_id.values())

    def reset_for_tests(self) -> None:
        with self._lock:
            self._keys_by_id.clear()
        get_db().clear_namespace("api_keys")


_api_key_store = ApiKeyStore()


def get_api_key_store() -> ApiKeyStore:
    return _api_key_store
