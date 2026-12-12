from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.offline.bundle_builder import get_offline_bundle_store
from app.modules.paper_engine.dataset_loader import load_all_archive_sets
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import (
    get_watermark_store,
    strip_watermarks,
    trace_watermarks,
)
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.key_vault import get_key_vault
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


@pytest.fixture(autouse=True)
def _reset_offline_state():
    get_auth_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_offline_bundle_store().reset_for_tests()
    get_watermark_store().reset_for_tests()
    get_fingerprint_registry().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_paper_repository().reset_for_tests()
    yield
    app.dependency_overrides.clear()
    get_auth_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_offline_bundle_store().reset_for_tests()
    get_watermark_store().reset_for_tests()
    get_fingerprint_registry().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_paper_repository().reset_for_tests()


def test_watermark_preserves_original_integrity_and_extracts_centre() -> None:
    repo = get_paper_repository()
    archive_before = load_all_archive_sets()["Set_23"]
    original_hash = archive_before.metadata.student_paper_sha256

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-wm", email="setter@institution.edu", role=UserRole.QUESTION_SETTER
    )

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/papers/watermark",
            json={"paper_id": "Set_23", "centre_ids": ["CENTRE-001", "CENTRE-002"]},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "watermarked"
    assert body["centre_count"] == 2
    assert len(body["sealed_sha256"]) == 64

    # Original archive paper remains completely unmodified
    archive_after = repo.get_archive_set("Set_23")
    assert archive_after is not None
    assert archive_after.metadata.student_paper_sha256 == original_hash

    variant = get_watermark_store().get_variant("Set_23", "CENTRE-002")
    assert variant is not None
    assert trace_watermarks(variant.watermarked_text) == ["CENTRE-002"]
    expected_plain = "\n".join(f"{q.question_id}: {q.question}" for q in archive_before.questions)
    assert strip_watermarks(variant.watermarked_text) == expected_plain
    assert get_fingerprint_registry().lookup_by_hash(variant.variant_sha256) is not None


def test_offline_bundle_issue_and_verification_edge_cases(client: TestClient) -> None:
    mgr = get_trustee_quorum_manager()
    mgr.seal_paper(
        paper_id="Set_23",
        exam_id="EXAM-OFF-1",
        quorum_threshold=3,
        total_trustees=5,
        actor_uid="admin-1",
        actor_role=UserRole.SUPER_ADMIN,
    )
    for t in ("t1", "t2", "t3"):
        mgr.record_approval(paper_id="Set_23", exam_id="EXAM-OFF-1", trustee_uid=t, approved=True)
    mgr.authorize_release(paper_id="Set_23", actor_uid="admin-1", actor_role=UserRole.SUPER_ADMIN)

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="centre-user-01",
        email="centre01@institution.edu",
        role=UserRole.EXAMINATION_CENTRE,
        centre_id="C-01",
    )

    bundle_resp = client.post(
        "/api/v1/offline/bundle",
        json={"paper_id": "Set_23", "exam_id": "EXAM-OFF-1", "centre_id": "C-01"},
    )
    assert bundle_resp.status_code == 200
    manifest = bundle_resp.json()
    assert 1 <= manifest["payload_byte_length"] <= 200

    # Valid Ed25519 signature + fresh nonce passes
    ok_verify = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-fresh-1234",
            "signature_b64": manifest["signature_b64"],
        },
    )
    assert ok_verify.status_code == 200
    assert ok_verify.json()["valid"] is True
    assert ok_verify.json()["validity_status"] == "valid"

    # Nonce replay must be rejected cleanly
    replay = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-fresh-1234",
            "signature_b64": manifest["signature_b64"],
        },
    )
    assert replay.status_code == 200
    assert replay.json()["valid"] is False
    assert replay.json()["verification_result"] == "REJECTED_REPLAY"

    # Tampered signature or tampered payload bytes must be rejected
    tampered_sig = base64.b64encode(b"tampered" * 8).decode("ascii")
    bad_sig = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-fresh-5678",
            "signature_b64": tampered_sig,
        },
    )
    assert bad_sig.status_code == 200
    assert bad_sig.json()["valid"] is False
    assert bad_sig.json()["validity_status"] == "invalid_signature"

    # Revoked bundle rejected even with valid signature and new nonce
    get_offline_bundle_store().revoke_bundle(manifest["bundle_id"])
    revoked = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-fresh-9999",
            "signature_b64": manifest["signature_b64"],
        },
    )
    assert revoked.status_code == 200
    assert revoked.json()["valid"] is False
    assert revoked.json()["validity_status"] == "revoked"
