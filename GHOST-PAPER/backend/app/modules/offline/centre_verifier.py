"""Cryptographic verification of centre-bound Ed25519 offline release authorizations."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature

from app.contracts.offline_contracts import (
    CentreReleaseVerdictResponse,
    CentreReleaseVerifyRequest,
    MAX_OFFLINE_SIGNED_PAYLOAD_BYTES,
)
from app.core.roles import UserRole
from app.modules.offline.bundle_builder import get_offline_bundle_store
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.offline.release_validator import check_release_window_and_state
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.key_vault import get_key_vault


def verify_centre_release_payload(
    payload: CentreReleaseVerifyRequest,
    *,
    actor_uid: str,
    actor_role: UserRole,
) -> CentreReleaseVerdictResponse:
    now = datetime.now(timezone.utc)
    store = get_offline_bundle_store()
    record = store.get_bundle(payload.bundle_id)

    def _verdict(valid: bool, vstatus: str, result: str, reason: str) -> CentreReleaseVerdictResponse:
        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="OFFLINE_RELEASE_VERIFIED",
            resource_id=f"{payload.bundle_id}:{payload.centre_id}",
            outcome=f"{vstatus}:{result}",
        )
        verdict = CentreReleaseVerdictResponse(
            bundle_id=payload.bundle_id,
            centre_id=payload.centre_id,
            valid=valid,
            validity_status=vstatus,  # type: ignore[arg-type]
            verification_result=result,
            reason=reason,
            verified_at_utc=now,
        )
        store.record_verdict(verdict)
        return verdict

    try:
        raw_payload = base64.b64decode(payload.signed_payload_b64, validate=True)
        raw_sig = base64.b64decode(payload.signature_b64, validate=True)
    except Exception:
        return _verdict(False, "invalid_signature", "REJECTED", "Malformed base64 payload or signature.")

    if len(raw_payload) == 0 or len(raw_payload) > MAX_OFFLINE_SIGNED_PAYLOAD_BYTES:
        return _verdict(False, "invalid_signature", "REJECTED", "Signed payload exceeded 200-byte bound.")

    pub_key = get_key_vault().authority_public_key
    try:
        pub_key.verify(raw_sig, raw_payload)
    except (InvalidSignature, ValueError):
        return _verdict(False, "invalid_signature", "REJECTED", "Ed25519 signature verification failed.")

    try:
        decoded_claims = json.loads(raw_payload.decode("utf-8"))
    except Exception:
        return _verdict(False, "invalid_signature", "REJECTED", "Signed payload is not valid UTF-8 JSON.")

    if decoded_claims.get("b") != payload.bundle_id:
        return _verdict(False, "invalid_signature", "REJECTED", "Bundle ID mismatch inside signed payload.")

    if decoded_claims.get("c") != payload.centre_id[:24]:
        return _verdict(False, "wrong_centre", "REJECTED", "Centre ID mismatch inside signed payload.")

    ok, vstatus, reason = check_release_window_and_state(
        record,
        requested_centre_id=payload.centre_id,
        now=now,
    )
    if not ok:
        return _verdict(False, vstatus, "REJECTED", reason)

    assert record is not None
    ok_exam, exam_reason, exam_rec = get_exam_lifecycle_store().check_window_for_centre(
        record.exam_id,
        require_active_window=True,
        now=now,
    )
    if not ok_exam:
        v_code = "revoked" if (exam_rec and exam_rec.status == "cancelled") else "expired"
        return _verdict(False, v_code, "REJECTED_SCHEDULE", exam_reason)

    if payload.challenge_nonce in record.used_nonces:
        return _verdict(
            False,
            "revoked",
            "REJECTED_REPLAY",
            "Challenge nonce has already been redeemed for this offline bundle.",
        )

    store.mark_nonce_used(record.bundle_id, payload.challenge_nonce)
    return _verdict(
        True,
        "valid",
        "AUTHORIZED_OFFLINE_RELEASE",
        f"Verified Ed25519 offline authorization for centre '{payload.centre_id}'.",
    )
