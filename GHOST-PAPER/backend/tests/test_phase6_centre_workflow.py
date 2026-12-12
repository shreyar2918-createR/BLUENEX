from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.offline.bundle_builder import get_offline_bundle_store
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import get_watermark_store
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.key_vault import get_key_vault
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


@pytest.fixture(autouse=True)
def _reset_phase6_state():
    get_auth_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_offline_bundle_store().reset_for_tests()
    get_exam_lifecycle_store().reset_for_tests()
    get_watermark_store().reset_for_tests()
    get_paper_repository().reset_for_tests()
    yield
    app.dependency_overrides.clear()
    get_auth_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_offline_bundle_store().reset_for_tests()
    get_exam_lifecycle_store().reset_for_tests()
    get_watermark_store().reset_for_tests()
    get_paper_repository().reset_for_tests()


def _as_role(role: UserRole, uid: str, centre_id: str | None = None) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid=uid,
        email=f"{uid}@institution.edu",
        role=role,
        centre_id=centre_id if role == UserRole.EXAMINATION_CENTRE else None,
    )


def _setup_released_exam(
    client: TestClient,
    *,
    exam_id: str = "EXAM-2026-CENTRE",
    paper_id: str = "Set_23",
    centres: list[str] | None = None,
    start_offset_min: int = -15,
    end_offset_min: int = 120,
) -> None:
    now = datetime.now(timezone.utc)
    _as_role(UserRole.SUPER_ADMIN, "admin-1")
    assert (
        client.post(
            "/api/v1/admin/exams",
            json={
                "exam_id": exam_id,
                "title": "NEET Mock Physics",
                "subject_code": "PHY101",
                "scheduled_start_utc": (now + timedelta(minutes=start_offset_min)).isoformat(),
                "scheduled_end_utc": (now + timedelta(minutes=end_offset_min)).isoformat(),
                "required_trustee_quorum": 3,
                "paper_id": paper_id,
                "assigned_centre_ids": centres if centres is not None else ["C-01"],
            },
        ).status_code
        == 200
    )

    assert (
        client.post(
            "/api/v1/security/seal",
            json={"paper_id": paper_id, "exam_id": exam_id, "quorum_threshold": 3, "total_trustees": 5},
        ).status_code
        == 200
    )
    for t in ("trustee-1", "trustee-2", "trustee-3"):
        _as_role(UserRole.TRUSTEE, t)
        assert (
            client.post(
                "/api/v1/security/approve",
                json={"paper_id": paper_id, "exam_id": exam_id, "approved": True},
            ).status_code
            == 200
        )

    _as_role(UserRole.TRUSTEE, "trustee-1")
    rel = client.post(f"/api/v1/security/release/{paper_id}")
    assert rel.status_code == 200


def test_centre_distribution_offline_verification_and_isolation(client: TestClient) -> None:
    now = datetime.now(timezone.utc)

    # Unreleased paper MUST be denied to centres even if exam exists
    _as_role(UserRole.SUPER_ADMIN, "admin-1")
    client.post(
        "/api/v1/admin/exams",
        json={
            "exam_id": "EXAM-UNREL",
            "title": "Unreleased Test",
            "subject_code": "BIO101",
            "scheduled_start_utc": (now - timedelta(minutes=10)).isoformat(),
            "scheduled_end_utc": (now + timedelta(minutes=90)).isoformat(),
            "required_trustee_quorum": 3,
            "paper_id": "Set_23",
            "assigned_centre_ids": ["C-01"],
        },
    )
    _as_role(UserRole.EXAMINATION_CENTRE, "centre-a", centre_id="C-01")
    assert (
        client.post(
            "/api/v1/offline/bundle",
            json={"paper_id": "Set_23", "exam_id": "EXAM-UNREL", "centre_id": "C-01"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/offline/papers/Set_23/download").status_code == 403

    # Clear & configure a valid active exam assigned only to C-01
    get_exam_lifecycle_store().reset_for_tests()
    _setup_released_exam(client, exam_id="EXAM-PHY-1", paper_id="Set_23", centres=["C-01"])

    # Centre B (C-02) CANNOT view C-01 dashboard, bundle, or download paper
    _as_role(UserRole.EXAMINATION_CENTRE, "centre-b", centre_id="C-02")
    assert client.get("/api/v1/offline/dashboard?centre_id=C-01").status_code == 403
    assert client.get("/api/v1/offline/papers/Set_23/download").status_code == 403
    assert (
        client.post(
            "/api/v1/offline/bundle",
            json={"paper_id": "Set_23", "exam_id": "EXAM-PHY-1", "centre_id": "C-02"},
        ).status_code
        == 403
    )

    # Non-centre roles denied offline endpoints
    for bad_role in (UserRole.QUESTION_SETTER, UserRole.TRUSTEE, UserRole.INVESTIGATION_TEAM):
        _as_role(bad_role, f"uid-{bad_role.value}")
        assert client.get("/api/v1/offline/dashboard?centre_id=C-01").status_code == 403
        assert client.get("/api/v1/offline/papers/Set_23/download?centre_id=C-01").status_code == 403

    # Centre A loads dashboard, downloads watermarked student-safe paper, issues bundle, verifies
    _as_role(UserRole.EXAMINATION_CENTRE, "centre-a", centre_id="C-01")
    dash = client.get("/api/v1/offline/dashboard")
    assert dash.status_code == 200
    dash_json = dash.json()
    assert dash_json["centre_id"] == "C-01"
    assert len(dash_json["assigned_exams"]) == 1
    assert dash_json["assigned_exams"][0]["paper_released"] is True
    assert dash_json["assigned_exams"][0]["window_open"] is True

    dl = client.get("/api/v1/offline/papers/Set_23/download")
    assert dl.status_code == 200
    dl_json = dl.json()
    assert dl_json["centre_id"] == "C-01"
    assert dl_json["question_count"] == 90
    assert dl_json["watermark_sha256"]
    assert dl_json["answer_key_included"] is False
    dl_dump = json.dumps(dl_json)
    assert "correct_option" not in dl_dump
    assert "explanation" not in dl_dump

    bundle = client.post(
        "/api/v1/offline/bundle",
        json={"paper_id": "Set_23", "exam_id": "EXAM-PHY-1", "centre_id": "C-01"},
    )
    assert bundle.status_code == 200
    manifest = bundle.json()
    assert 1 <= manifest["payload_byte_length"] <= 200

    # Valid offline verify
    ok_ver = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-valid-1001",
            "signature_b64": manifest["signature_b64"],
        },
    )
    assert ok_ver.status_code == 200
    assert ok_ver.json()["valid"] is True

    # Nonce replay rejected
    replay_ver = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-valid-1001",
            "signature_b64": manifest["signature_b64"],
        },
    )
    assert replay_ver.status_code == 200
    assert replay_ver.json()["valid"] is False
    assert replay_ver.json()["verification_result"] == "REJECTED_REPLAY"

    # Tampered signature rejected
    bad_sig = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-valid-1002",
            "signature_b64": base64.b64encode(b"x" * 64).decode("ascii"),
        },
    )
    assert bad_sig.status_code == 200
    assert bad_sig.json()["validity_status"] == "invalid_signature"

    # Audit trail verified intact
    assert get_security_audit_logger().verify_chain() is True
    _as_role(UserRole.SUPER_ADMIN, "admin-1")
    logs = client.get("/api/v1/admin/audit-logs")
    assert logs.status_code == 200
    actions = {entry["action"] for entry in logs.json()}
    assert {
        "EXAM_SCHEDULED",
        "SECURITY_RELEASE_AUTHORIZED",
        "CENTRE_PAPER_DOWNLOADED",
        "OFFLINE_BUNDLE_ISSUED",
        "OFFLINE_RELEASE_VERIFIED",
    }.issubset(actions)


def test_exam_schedule_windows_and_cancellation_enforcement(client: TestClient) -> None:
    # Future exam window blocks download and offline verification (not_yet_valid)
    _setup_released_exam(
        client,
        exam_id="EXAM-FUTURE",
        paper_id="Set_23",
        centres=["C-01"],
        start_offset_min=60,
        end_offset_min=180,
    )
    _as_role(UserRole.EXAMINATION_CENTRE, "centre-a", centre_id="C-01")
    assert client.get("/api/v1/offline/papers/Set_23/download").status_code == 403

    bnd = client.post(
        "/api/v1/offline/bundle",
        json={"paper_id": "Set_23", "exam_id": "EXAM-FUTURE", "centre_id": "C-01"},
    )
    assert bnd.status_code == 200
    manifest = bnd.json()
    early_verify = client.post(
        "/api/v1/offline/verify",
        json={
            "bundle_id": manifest["bundle_id"],
            "centre_id": "C-01",
            "signed_payload_b64": manifest["signed_payload_b64"],
            "challenge_nonce": "nonce-future-123",
            "signature_b64": manifest["signature_b64"],
        },
    )
    assert early_verify.status_code == 200
    assert early_verify.json()["valid"] is False
    assert early_verify.json()["validity_status"] == "not_yet_valid"

    # Controller cancels exam -> blocks subsequent bundle issuance and verify
    _as_role(UserRole.SUPER_ADMIN, "admin-1")
    cancel = client.patch("/api/v1/admin/exams/EXAM-FUTURE/status", json={"status": "cancelled"})
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"

    _as_role(UserRole.EXAMINATION_CENTRE, "centre-a", centre_id="C-01")
    assert (
        client.post(
            "/api/v1/offline/bundle",
            json={"paper_id": "Set_23", "exam_id": "EXAM-FUTURE", "centre_id": "C-01"},
        ).status_code
        == 403
    )
