from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.paper_engine.dataset_loader import load_all_archive_sets
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import get_watermark_store, watermark_text
from app.modules.security.audit_logger import get_security_audit_logger


@pytest.fixture(autouse=True)
def _reset_leak_state():
    get_auth_store().reset_for_tests()
    get_watermark_store().reset_for_tests()
    get_fingerprint_registry().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_paper_repository().reset_for_tests()
    yield
    app.dependency_overrides.clear()
    get_auth_store().reset_for_tests()
    get_watermark_store().reset_for_tests()
    get_fingerprint_registry().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_paper_repository().reset_for_tests()


def test_ai_leak_fingerprint_watermark_and_scan_workflow(client: TestClient) -> None:
    archive_set = load_all_archive_sets()["Set_23"]
    target_q = archive_set.questions[0]

    # 1. Question setter watermarks Set_23 and registers explicit SHA-256 variant hash
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-1", email="setter1@institution.edu", role=UserRole.QUESTION_SETTER
    )
    wm_resp = client.post(
        "/api/v1/papers/watermark",
        json={"paper_id": "Set_23", "centre_ids": ["CENTRE-777"]},
    )
    assert wm_resp.status_code == 200

    custom_hash = "b" * 64
    fp_resp = client.post(
        "/api/v1/ai-leak/fingerprints",
        json={
            "paper_id": "Set_23",
            "centre_id": "CENTRE-888",
            "variant_hash": custom_hash,
            "embedding_version": "zw-unicode-v1",
        },
    )
    assert fp_resp.status_code == 200
    assert fp_resp.json()["registered"] is True

    # Investigation team forbidden from forging fingerprints; centres forbidden from scanning
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="centre-1",
        email="centre1@institution.edu",
        role=UserRole.EXAMINATION_CENTRE,
        centre_id="CENTRE-777",
    )
    assert (
        client.post(
            "/api/v1/ai-leak/scan",
            json={"exam_id": "Set_23", "document_name": "leak.txt", "suspected_text": "hello world"},
        ).status_code
        == 403
    )

    # 2. Investigation team runs clean scan -> no fabricated matches
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="inv-1", email="investigator@institution.edu", role=UserRole.INVESTIGATION_TEAM
    )
    clean_scan = client.post(
        "/api/v1/ai-leak/scan",
        json={
            "exam_id": "Set_23",
            "document_name": "unrelated_notes.txt",
            "suspected_text": "Historical notes on medieval maritime trade routes across oceans.",
        },
    )
    assert clean_scan.status_code == 200
    assert clean_scan.json()["leak_detected"] is False
    assert clean_scan.json()["matches"] == []
    assert clean_scan.json()["investigation_status"] == "completed"

    # 3. Zero-width watermarked leaked question attributes exact stem & centre without exposing answer keys
    leaked_line = watermark_text(target_q.question, "CENTRE-777")
    wm_scan = client.post(
        "/api/v1/ai-leak/scan",
        json={
            "exam_id": "Set_23",
            "document_name": "leaked_telegram.txt",
            "suspected_text": leaked_line,
        },
    )
    assert wm_scan.status_code == 200
    wm_body = wm_scan.json()
    assert wm_body["leak_detected"] is True
    assert wm_body["investigation_status"] == "confirmed_leak"
    assert wm_body["matches"][0]["centre_id"] == "CENTRE-777"
    assert wm_body["matches"][0]["question_id"] == target_q.question_id
    assert "correct_option" not in json.dumps(wm_body)

    # 4. SHA-256 document hash match identifies registered centre fingerprint
    hash_scan = client.post(
        "/api/v1/ai-leak/scan",
        json={
            "exam_id": "Set_23",
            "document_name": "leaked_bundle.pdf",
            "document_mime_type": "application/pdf",
            "document_sha256": custom_hash,
        },
    )
    assert hash_scan.status_code == 200
    hash_body = hash_scan.json()
    assert hash_body["leak_detected"] is True
    assert hash_body["matches"][0]["centre_id"] == "CENTRE-888"
    assert hash_body["matches"][0]["confidence_score"] == 1.0
