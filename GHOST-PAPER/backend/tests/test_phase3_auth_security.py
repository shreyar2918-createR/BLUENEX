from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.api_keys import get_api_key_store
from app.core.config import Settings, get_settings
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.logging_config import redact_sensitive_text
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.schemas import QuestionBankEntry


def _make_auth_user(role: UserRole, uid: str | None = None, centre_id: str | None = None) -> AuthenticatedUser:
    return AuthenticatedUser(
        uid=uid or f"uid-{role.value}",
        email=f"{role.value}@institution.edu",
        role=role,
        centre_id=centre_id if role == UserRole.EXAMINATION_CENTRE else None,
    )


def _sample_pool() -> tuple[list[QuestionBankEntry], dict[str, int], list[str]]:
    topics = [f"Topic_{i:02d}" for i in range(1, 11)]
    setters = [f"Setter_{i:02d}" for i in range(1, 21)]
    pool: list[QuestionBankEntry] = []
    idx = 0
    for t_idx, topic in enumerate(topics):
        for diff in ("Easy", "Medium", "Hard"):
            for k in range(4):
                idx += 1
                pool.append(
                    QuestionBankEntry(
                        question_id=f"P3Q-{idx:03d}",
                        subject="Science",
                        topic=topic,
                        question=f"Unique Phase 3 question {idx} on {topic} ({diff} {k})?",
                        option_A=f"A-{idx}",
                        option_B=f"B-{idx}",
                        option_C=f"C-{idx}",
                        option_D=f"D-{idx}",
                        correct_option="ABCD"[idx % 4],  # type: ignore[arg-type]
                        explanation=f"Secret explanation {idx}",
                        difficulty=diff,  # type: ignore[arg-type]
                        setter_id=setters[(idx + t_idx) % len(setters)],
                    )
                )
    return pool, {t: 9 for t in topics}, setters


@pytest.fixture(autouse=True)
def _clean_state():
    get_auth_store().reset_for_tests()
    get_api_key_store().reset_for_tests()
    get_paper_repository().reset_for_tests()
    yield
    app.dependency_overrides.clear()
    get_auth_store().reset_for_tests()
    get_api_key_store().reset_for_tests()
    get_paper_repository().reset_for_tests()


def test_registration_rejects_weak_passwords_and_role_injection(client: TestClient) -> None:
    weak_resp = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@institution.edu", "password": "password"},
    )
    assert weak_resp.status_code == 422

    # Attempting to self-assign super_admin or centre_id in registration payload must fail closed
    escalation_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker@institution.edu",
            "password": "StrongPassword123",
            "role": "super_admin",
        },
    )
    assert escalation_resp.status_code == 422


def test_session_cookie_expiry_fixation_and_revocation(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "user1@institution.edu", "password": "StrongPassword123"},
    )
    assert reg.status_code == 201
    set_cookie_hdr = reg.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie_hdr
    assert "SameSite=lax" in set_cookie_hdr
    first_token = reg.json()["access_token"]

    # Cookie-based session restoration succeeds without Authorization header
    client.cookies.set("ghost_paper_session", first_token)
    me_cookie = client.get("/api/v1/auth/me")
    client.cookies.clear()
    assert me_cookie.status_code == 200
    assert me_cookie.json()["email"] == "user1@institution.edu"

    # Logging in while holding prior session revokes prior token (prevents session fixation)
    login2 = client.post(
        "/api/v1/auth/login",
        headers={"Authorization": f"Bearer {first_token}"},
        json={"email": "user1@institution.edu", "password": "StrongPassword123"},
    )
    assert login2.status_code == 200
    second_token = login2.json()["access_token"]
    assert second_token != first_token

    reused_first = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {first_token}"})
    assert reused_first.status_code == 401

    # Tampered signature fails closed with 401
    body, sig = second_token.split(".", 1)
    tampered = f"{body}.{'A' if sig[0] != 'A' else 'B'}{sig[1:]}"
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401

    # Expired session token rejected with 401
    store = get_auth_store()
    user = store.authenticate_user("user1@institution.edu", "StrongPassword123")
    assert user is not None
    expired_settings = Settings(session_ttl_minutes=5)
    # Build token expiring in the past via create + sign helper
    expired_payload = {
        "jti": "expiredjti123",
        "uid": user.uid,
        "email": user.email,
        "role": user.role.value,
        "centre_id": user.centre_id,
        "exp": int((datetime.now(timezone.utc) - timedelta(minutes=2)).timestamp()),
    }
    raw_exp = json.dumps(expired_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    exp_body = base64.urlsafe_b64encode(raw_exp).decode("ascii").rstrip("=")
    import hashlib
    import hmac

    exp_sig = hmac.new(
        store._signing_key(expired_settings), exp_body.encode("ascii"), hashlib.sha256
    ).digest()
    exp_token = f"{exp_body}.{base64.urlsafe_b64encode(exp_sig).decode('ascii').rstrip('=')}"
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {exp_token}"}).status_code == 401

    # Deactivated account rejected even with active session token
    user.active = False
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {second_token}"}).status_code == 401


def test_member3_api_key_lifecycle_validation_and_redaction(client: TestClient) -> None:
    test_settings = Settings(
        verify_api_key="mem3_verify_secret_value_12345",
        dual_boss_api_key="mem3_dualboss_secret_value_67890",
    )
    key_store = get_api_key_store()
    key_store.bootstrap_from_settings(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    # Missing header -> 401
    assert client.get("/api/v1/auth/api-key/verify").status_code == 401

    # Invalid key -> 403
    assert (
        client.get("/api/v1/auth/api-key/verify", headers={"x-api-key": "wrong-key"}).status_code
        == 403
    )

    # Wrong scope key (DUAL_BOSS_API_KEY on verify scope) -> 403
    assert (
        client.get(
            "/api/v1/auth/api-key/verify",
            headers={"x-api-key": "mem3_dualboss_secret_value_67890"},
        ).status_code
        == 403
    )

    # Valid Member 3 verify key via x-verify-key -> 200 without leaking raw secret
    ok_resp = client.get(
        "/api/v1/auth/api-key/verify",
        headers={"x-verify-key": "mem3_verify_secret_value_12345"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["valid"] is True
    assert "mem3_verify_secret_value_12345" not in json.dumps(ok_resp.json())

    # Non-admin role cannot list or rotate API keys
    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(UserRole.QUESTION_SETTER)
    assert client.get("/api/v1/admin/api-keys").status_code == 403
    assert client.post("/api/v1/admin/api-keys/rotate", json={"scope": "verify"}).status_code == 403

    # Super Admin lists metadata (never exposes plaintext), rotates, and revokes key
    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(UserRole.SUPER_ADMIN)
    meta_list = client.get("/api/v1/admin/api-keys")
    assert meta_list.status_code == 200
    assert "mem3_verify_secret_value_12345" not in json.dumps(meta_list.json())

    rotated = client.post("/api/v1/admin/api-keys/rotate", json={"scope": "verify"})
    assert rotated.status_code == 200
    new_key = rotated.json()["api_key"]
    new_key_id = rotated.json()["metadata"]["key_id"]

    # Old key immediately rejected; rotated key accepted
    assert (
        client.get(
            "/api/v1/auth/api-key/verify",
            headers={"x-api-key": "mem3_verify_secret_value_12345"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/auth/api-key/verify", headers={"x-api-key": new_key}).status_code == 200

    # Revoking active key rejects it immediately
    revoked = client.post(f"/api/v1/admin/api-keys/{new_key_id}/revoke")
    assert revoked.status_code == 200
    assert revoked.json()["active"] is False
    assert client.get("/api/v1/auth/api-key/verify", headers={"x-api-key": new_key}).status_code == 403

    # Log redaction strips API keys and JSON passwords
    sample_log = 'Header x-verify-key=secret_abc123 {"password":"TopSecret1","api_key":"k_999"}'
    redacted = redact_sensitive_text(sample_log)
    assert "secret_abc123" not in redacted
    assert "TopSecret1" not in redacted
    assert "k_999" not in redacted


def test_cross_user_and_object_level_paper_authorization(client: TestClient) -> None:
    pool, topic_dist, setters = _sample_pool()

    # Setter A generates a draft paper
    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(
        UserRole.QUESTION_SETTER, uid="setter-A"
    )
    gen = client.post(
        "/api/v1/papers/generate",
        json={
            "exam_id": "EXAM-OBJ-1",
            "subject_code": "SCI101",
            "topic_distribution": topic_dist,
            "setter_ids": setters,
            "total_questions": 90,
            "questions_per_topic": 9,
            "max_questions_per_setter": 6,
            "difficulty_distribution": {"easy": 30, "medium": 30, "hard": 30},
            "total_marks": 90,
            "seed": 3,
            "question_pool": [p.model_dump() for p in pool],
        },
    )
    assert gen.status_code == 200
    paper_id = gen.json()["paper_id"]

    # Setter B CANNOT access Setter A's generated paper or answer key by changing paper_id
    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(
        UserRole.QUESTION_SETTER, uid="setter-B"
    )
    assert client.get(f"/api/v1/papers/{paper_id}").status_code == 403
    assert client.get(f"/api/v1/papers/{paper_id}/preview").status_code == 403
    assert client.get(f"/api/v1/papers/{paper_id}/metadata").status_code == 403
    assert client.get(f"/api/v1/papers/{paper_id}/answer-key").status_code == 403
    assert client.post("/api/v1/papers/validate", json={"paper_id": paper_id}).status_code == 403

    # Release ONLY to C-001: C-002 must stay blocked, C-001 gets student view without keys
    get_paper_repository().set_release_assignment(
        paper_id, released=True, assigned_centre_ids=["C-001"]
    )
    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(
        UserRole.EXAMINATION_CENTRE, uid="centre-2", centre_id="C-002"
    )
    assert client.get(f"/api/v1/papers/{paper_id}").status_code == 403
    assert client.get(f"/api/v1/papers/{paper_id}/preview").status_code == 403
    assert client.get(f"/api/v1/papers/{paper_id}/metadata").status_code == 403
    assert client.get(f"/api/v1/papers/{paper_id}/answer-key").status_code == 403

    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(
        UserRole.EXAMINATION_CENTRE, uid="centre-1", centre_id="C-001"
    )
    ok_c1 = client.get(f"/api/v1/papers/{paper_id}")
    assert ok_c1.status_code == 200
    assert ok_c1.json()["answer_key_included"] is False
    assert "Secret explanation" not in json.dumps(ok_c1.json())
    assert client.get(f"/api/v1/papers/{paper_id}/answer-key").status_code == 403


@pytest.mark.parametrize(
    ("role", "expected_status_by_endpoint"),
    [
        (
            UserRole.SUPER_ADMIN,
            {
                "audit_logs": 200,
                "assign_role": 404,
                "api_keys": 200,
                "papers_sets": 200,
                "papers_model_status": 200,
                "papers_ml_stem": 503,
                "papers_answer_key_archive": 200,
                "security_approve": 403,
                "security_quorum": 404,
                "ai_leak_scan": 200,
                "offline_bundle": 403,
            },
        ),
        (
            UserRole.QUESTION_SETTER,
            {
                "audit_logs": 403,
                "assign_role": 403,
                "api_keys": 403,
                "papers_sets": 200,
                "papers_model_status": 200,
                "papers_ml_stem": 503,
                "papers_answer_key_archive": 200,
                "security_approve": 403,
                "security_quorum": 403,
                "ai_leak_scan": 403,
                "offline_bundle": 403,
            },
        ),
        (
            UserRole.TRUSTEE,
            {
                "audit_logs": 403,
                "assign_role": 403,
                "api_keys": 403,
                "papers_sets": 200,
                "papers_model_status": 403,
                "papers_ml_stem": 403,
                "papers_answer_key_archive": 403,
                "security_approve": 404,
                "security_quorum": 404,
                "ai_leak_scan": 403,
                "offline_bundle": 403,
            },
        ),
        (
            UserRole.EXAMINATION_CENTRE,
            {
                "audit_logs": 403,
                "assign_role": 403,
                "api_keys": 403,
                "papers_sets": 403,
                "papers_model_status": 403,
                "papers_ml_stem": 403,
                "papers_answer_key_archive": 403,
                "security_approve": 403,
                "security_quorum": 403,
                "ai_leak_scan": 403,
                "offline_bundle": 403,
            },
        ),
        (
            UserRole.INVESTIGATION_TEAM,
            {
                "audit_logs": 200,
                "assign_role": 403,
                "api_keys": 403,
                "papers_sets": 200,
                "papers_model_status": 403,
                "papers_ml_stem": 403,
                "papers_answer_key_archive": 403,
                "security_approve": 403,
                "security_quorum": 403,
                "ai_leak_scan": 200,
                "offline_bundle": 403,
            },
        ),
    ],
)
def test_five_role_endpoint_permission_matrix(
    client: TestClient, role: UserRole, expected_status_by_endpoint: dict[str, int]
) -> None:
    app.dependency_overrides[get_current_user] = lambda: _make_auth_user(
        role, centre_id="C-01" if role == UserRole.EXAMINATION_CENTRE else None
    )

    assert client.get("/api/v1/admin/audit-logs").status_code == expected_status_by_endpoint["audit_logs"]
    assert (
        client.post("/api/v1/admin/users/role", json={"uid": "nonexistent", "role": "trustee"}).status_code
        == expected_status_by_endpoint["assign_role"]
    )
    assert client.get("/api/v1/admin/api-keys").status_code == expected_status_by_endpoint["api_keys"]
    assert client.get("/api/v1/papers/sets").status_code == expected_status_by_endpoint["papers_sets"]
    assert (
        client.get("/api/v1/papers/model/status").status_code
        == expected_status_by_endpoint["papers_model_status"]
    )
    assert (
        client.post(
            "/api/v1/papers/ml-stem",
            json={"context": "Mitochondria generate cellular ATP through oxidative phosphorylation."},
        ).status_code
        == expected_status_by_endpoint["papers_ml_stem"]
    )
    assert (
        client.get("/api/v1/papers/Set_23/answer-key").status_code
        == expected_status_by_endpoint["papers_answer_key_archive"]
    )
    assert (
        client.post(
            "/api/v1/security/approve",
            json={"paper_id": "p1", "exam_id": "e1", "approved": True},
        ).status_code
        == expected_status_by_endpoint["security_approve"]
    )
    assert (
        client.get("/api/v1/security/quorum/p1").status_code
        == expected_status_by_endpoint["security_quorum"]
    )
    assert (
        client.post(
            "/api/v1/ai-leak/scan",
            json={"exam_id": "e1", "document_name": "doc.txt", "suspected_text": "sample"},
        ).status_code
        == expected_status_by_endpoint["ai_leak_scan"]
    )
    assert (
        client.post(
            "/api/v1/offline/bundle",
            json={"paper_id": "p1", "exam_id": "e1", "centre_id": "C-01"},
        ).status_code
        == expected_status_by_endpoint["offline_bundle"]
    )
