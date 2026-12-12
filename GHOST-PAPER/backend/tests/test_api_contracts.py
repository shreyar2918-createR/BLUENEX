import base64

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.contracts.ai_leak_contracts import LeakMatchItem, LeakScanRequest
from app.contracts.offline_contracts import CentreReleaseVerifyRequest
from app.contracts.paper_engine_contracts import PaperGenerateRequest
from app.contracts.security_contracts import VaultSealRequest
from app.core.config import Settings
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.logging_config import redact_sensitive_text
from app.core.roles import UserRole
from app.main import app


def test_health_endpoint_reports_ok(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["firebase_configured"] is False
    assert payload["firebase_initialized"] is False


def test_openapi_registers_all_team_integration_routes(client: TestClient) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    paths = response.json()["paths"]

    expected_paths = {
        "/api/v1/health",
        "/api/v1/auth/register",
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/me",
        "/api/v1/admin/users/role",
        "/api/v1/admin/exams",
        "/api/v1/admin/audit-logs",
        "/api/v1/papers/generate",
        "/api/v1/papers/watermark",
        "/api/v1/security/seal",
        "/api/v1/security/approve",
        "/api/v1/security/quorum/{paper_id}",
        "/api/v1/security/release/{paper_id}",
        "/api/v1/ai-leak/fingerprints",
        "/api/v1/ai-leak/scan",
        "/api/v1/offline/bundle",
        "/api/v1/offline/verify",
    }
    assert expected_paths.issubset(set(paths.keys()))


def test_paper_generation_contract_constraints() -> None:
    topics = {f"topic_{i}": 9 for i in range(1, 11)}
    setters = [f"setter_{i}" for i in range(1, 16)]

    valid_req = PaperGenerateRequest(
        exam_id="EXAM-2026-CS",
        subject_code="CS101",
        topic_distribution=topics,
        setter_ids=setters,
        difficulty_distribution={"easy": 30, "medium": 40, "hard": 20},
        total_marks=90,
    )
    assert valid_req.total_questions == 90

    with pytest.raises(ValidationError):
        PaperGenerateRequest(
            exam_id="EXAM-2026-CS",
            subject_code="CS101",
            topic_distribution={"topic_1": 10},
            setter_ids=setters,
            total_questions=10,
            total_marks=10,
        )

    with pytest.raises(ValidationError):
        PaperGenerateRequest(
            exam_id="EXAM-2026-CS",
            subject_code="CS101",
            topic_distribution=topics,
            setter_ids=["setter_1", "setter_2"],
            total_marks=90,
        )


def test_security_quorum_and_leak_contracts() -> None:
    seal_req = VaultSealRequest(paper_id="p1", exam_id="e1")
    assert seal_req.quorum_threshold == 3

    with pytest.raises(ValidationError):
        VaultSealRequest(paper_id="p1", exam_id="e1", quorum_threshold=2)

    with pytest.raises(ValidationError):
        LeakScanRequest(exam_id="e1", document_name="leak.pdf")

    with pytest.raises(ValidationError):
        LeakMatchItem(paper_id="p1", confidence_score=1.2, similarity_score=0.5)


def test_offline_signed_payload_enforces_200_byte_max() -> None:
    valid_b64 = base64.b64encode(b"x" * 200).decode("ascii")
    valid_req = CentreReleaseVerifyRequest(
        bundle_id="b1",
        centre_id="C-01",
        signed_payload_b64=valid_b64,
        challenge_nonce="nonce-123456",
        signature_b64="c2ln",
    )
    assert valid_req.centre_id == "C-01"

    oversized_b64 = base64.b64encode(b"x" * 201).decode("ascii")
    with pytest.raises(ValidationError):
        CentreReleaseVerifyRequest(
            bundle_id="b1",
            centre_id="C-01",
            signed_payload_b64=oversized_b64,
            challenge_nonce="nonce-123456",
            signature_b64="c2ln",
        )


def test_validation_error_returns_standard_error_response(client: TestClient) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-1",
        email="setter@example.com",
        role=UserRole.QUESTION_SETTER,
    )
    try:
        response = client.post("/api/v1/papers/generate", json={"exam_id": ""})
        assert response.status_code == 422
        body = response.json()
        assert body["error_code"] == "VALIDATION_ERROR"
        assert body["message"] == "Request validation failed"
        assert isinstance(body["detail"], list)
    finally:
        app.dependency_overrides.clear()


def test_logging_redacts_tokens_and_secrets() -> None:
    raw = "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.secret.sig private_key=abc123"
    sanitized = redact_sensitive_text(raw)
    assert "eyJhbGciOiJSUzI1NiJ9" not in sanitized
    assert "abc123" not in sanitized
    assert "[REDACTED]" in sanitized


def test_production_settings_harden_docs_and_cors() -> None:
    prod = Settings(
        app_env="production",
        allowed_origins="*,https://ghostpaper.example.com",
    )
    assert prod.enable_api_docs is False
    assert prod.cors_origins == ["https://ghostpaper.example.com"]
