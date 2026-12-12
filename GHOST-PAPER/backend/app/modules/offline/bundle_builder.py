"""Compact Ed25519-signed offline bundle builder (signed payload strictly <= 200 bytes)."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Lock

from app.contracts.offline_contracts import (
    CentreReleaseVerdictResponse,
    MAX_OFFLINE_SIGNED_PAYLOAD_BYTES,
    OfflineBundleManifest,
)
from app.core.database import get_db
from app.core.roles import UserRole
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.key_vault import get_key_vault


@dataclass
class OfflineBundleRecord:
    bundle_id: str
    paper_id: str
    exam_id: str
    centre_id: str
    valid_from_utc: datetime
    valid_until_utc: datetime
    payload_sha256: str
    signed_payload_b64: str
    payload_byte_length: int
    signature_b64: str
    revoked: bool = False
    used_nonces: set[str] = field(default_factory=set)


class OfflineBundleStore:
    """Stores compact centre-bound offline release bundles & verification history in memory."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._bundles: dict[str, OfflineBundleRecord] = {}
        self._verdicts: list[CentreReleaseVerdictResponse] = []

    def build_bundle(
        self,
        *,
        paper_id: str,
        exam_id: str,
        centre_id: str,
        actor_uid: str,
        actor_role: UserRole,
        ttl_minutes: int = 180,
        valid_from_utc: datetime | None = None,
        valid_until_utc: datetime | None = None,
    ) -> OfflineBundleManifest:
        now = datetime.now(timezone.utc)
        window_start = valid_from_utc or now
        window_end = valid_until_utc or (window_start + timedelta(minutes=ttl_minutes))
        bundle_id = f"BND-{secrets.token_hex(6).upper()}"

        compact_payload = json.dumps(
            {
                "b": bundle_id,
                "p": paper_id[:24],
                "e": exam_id[:24],
                "c": centre_id[:24],
                "vf": int(window_start.timestamp()),
                "vu": int(window_end.timestamp()),
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")

        if len(compact_payload) > MAX_OFFLINE_SIGNED_PAYLOAD_BYTES:
            raise ValueError(
                f"Compact offline authorization payload exceeded {MAX_OFFLINE_SIGNED_PAYLOAD_BYTES} bytes ({len(compact_payload)})."
            )

        priv_key = get_key_vault().authority_private_key
        sig_bytes = priv_key.sign(compact_payload)

        payload_sha256 = hashlib.sha256(compact_payload).hexdigest()
        signed_payload_b64 = base64.b64encode(compact_payload).decode("ascii")
        signature_b64 = base64.b64encode(sig_bytes).decode("ascii")

        record = OfflineBundleRecord(
            bundle_id=bundle_id,
            paper_id=paper_id,
            exam_id=exam_id,
            centre_id=centre_id,
            valid_from_utc=window_start,
            valid_until_utc=window_end,
            payload_sha256=payload_sha256,
            signed_payload_b64=signed_payload_b64,
            payload_byte_length=len(compact_payload),
            signature_b64=signature_b64,
        )
        with self._lock:
            self._bundles[bundle_id] = record
        self._persist_bundle(record)

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="OFFLINE_BUNDLE_ISSUED",
            resource_id=f"{bundle_id}:{centre_id}:{paper_id}",
            outcome="allowed",
        )

        return OfflineBundleManifest(
            bundle_id=bundle_id,
            paper_id=paper_id,
            exam_id=exam_id,
            centre_id=centre_id,
            valid_from_utc=window_start,
            valid_until_utc=window_end,
            payload_sha256=payload_sha256,
            signed_payload_b64=signed_payload_b64,
            payload_byte_length=len(compact_payload),
            signature_b64=signature_b64,
        )

    def get_bundle(self, bundle_id: str) -> OfflineBundleRecord | None:
        with self._lock:
            return self._bundles.get(bundle_id)

    def revoke_bundle(self, bundle_id: str) -> OfflineBundleRecord | None:
        with self._lock:
            record = self._bundles.get(bundle_id)
            if record:
                record.revoked = True
        if record:
            self._persist_bundle(record)
        return record

    def record_verdict(self, verdict: CentreReleaseVerdictResponse) -> None:
        with self._lock:
            self._verdicts.insert(0, verdict)
        get_db().save_item(
            "offline_verdicts",
            f"{verdict.verified_at_utc.isoformat()}:{verdict.bundle_id}:{secrets.token_hex(4)}",
            verdict.model_dump(mode="json"),
        )

    @staticmethod
    def _persist_bundle(record: OfflineBundleRecord) -> None:
        get_db().save_item(
            "offline_bundles",
            record.bundle_id,
            {
                "bundle_id": record.bundle_id,
                "paper_id": record.paper_id,
                "exam_id": record.exam_id,
                "centre_id": record.centre_id,
                "valid_from_utc": record.valid_from_utc.isoformat(),
                "valid_until_utc": record.valid_until_utc.isoformat(),
                "payload_sha256": record.payload_sha256,
                "signed_payload_b64": record.signed_payload_b64,
                "payload_byte_length": record.payload_byte_length,
                "signature_b64": record.signature_b64,
                "revoked": record.revoked,
                "used_nonces": sorted(record.used_nonces),
            },
            encrypt_at_rest=True,
        )

    def mark_nonce_used(self, bundle_id: str, nonce: str) -> None:
        with self._lock:
            record = self._bundles.get(bundle_id)
            if record:
                record.used_nonces.add(nonce)
        if record:
            self._persist_bundle(record)

    def reload_from_db(self) -> None:
        db = get_db()
        bundle_rows = db.load_namespace("offline_bundles")
        verdict_rows = db.load_namespace("offline_verdicts")
        with self._lock:
            self._bundles.clear()
            for bid, d in bundle_rows:
                self._bundles[bid] = OfflineBundleRecord(
                    bundle_id=d["bundle_id"],
                    paper_id=d["paper_id"],
                    exam_id=d["exam_id"],
                    centre_id=d["centre_id"],
                    valid_from_utc=datetime.fromisoformat(d["valid_from_utc"]),
                    valid_until_utc=datetime.fromisoformat(d["valid_until_utc"]),
                    payload_sha256=d["payload_sha256"],
                    signed_payload_b64=d["signed_payload_b64"],
                    payload_byte_length=int(d["payload_byte_length"]),
                    signature_b64=d["signature_b64"],
                    revoked=bool(d.get("revoked", False)),
                    used_nonces=set(d.get("used_nonces", [])),
                )
            self._verdicts = [
                CentreReleaseVerdictResponse.model_validate(v)
                for _, v in reversed(verdict_rows)
            ]

    def list_verdicts_for_centre(self, centre_id: str) -> list[CentreReleaseVerdictResponse]:
        with self._lock:
            return [v for v in self._verdicts if v.centre_id == centre_id]

    def reset_for_tests(self) -> None:
        with self._lock:
            self._bundles.clear()
            self._verdicts.clear()
        db = get_db()
        db.clear_namespace("offline_bundles")
        db.clear_namespace("offline_verdicts")


_offline_store = OfflineBundleStore()


def get_offline_bundle_store() -> OfflineBundleStore:
    return _offline_store
