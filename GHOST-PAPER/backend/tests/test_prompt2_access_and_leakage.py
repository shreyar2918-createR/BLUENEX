from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.security.audit_logger import get_security_audit_logger


def _configure_two_super_admins(monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("SUPER_ADMIN_1_EMAIL", "admin1@institution.edu")
    monkeypatch.setenv("SUPER_ADMIN_1_PASSWORD", "AdminOneStrong123!")
    monkeypatch.setenv("SUPER_ADMIN_1_CODE", "SA1_CODE_" + "a1" * 16)
    monkeypatch.setenv("SUPER_ADMIN_2_EMAIL", "admin2@institution.edu")
    monkeypatch.setenv("SUPER_ADMIN_2_PASSWORD", "AdminTwoStrong123!")
    monkeypatch.setenv("SUPER_ADMIN_2_CODE", "SA2_CODE_" + "b2" * 16)
    monkeypatch.setenv("SESSION_SECRET", "prompt2-session-secret-key")
    get_settings.cache_clear()
    settings = get_settings()
    get_auth_store().reset_for_tests()
    get_auth_store().bootstrap_from_settings(settings)
    return settings


def test_dual_super_admin_registration_approval_and_rejection_workflow(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure_two_super_admins(monkeypatch)
    get_security_audit_logger().reset_for_tests()

    # 1. Super Admin role cannot be requested via normal registration
    bad_role = client.post(
        "/api/v1/auth/register-request",
        json={
            "full_name": "Attacker One",
            "email": "attacker@institution.edu",
            "password": "StrongPassword123!",
            "requested_role": "super_admin",
            "organization": "External",
            "supporting_info": "Attempt escalation",
        },
    )
    assert bad_role.status_code == 422

    # 2. Normal registration enters pending state with NO session token
    reg = client.post(
        "/api/v1/auth/register-request",
        json={
            "full_name": "Dr. Kavita Rao",
            "email": "kavita.rao@institution.edu",
            "password": "StrongPassword123!",
            "requested_role": "trustee",
            "organization": "University Board",
            "supporting_info": "EMP-4421",
        },
    )
    assert reg.status_code == 201
    reg_body = reg.json()
    assert reg_body["authenticated"] is False
    assert reg_body["approval_status"] == "pending"
    req_id = reg_body["request_id"]

    # Duplicate email registration is rejected cleanly
    dup = client.post(
        "/api/v1/auth/register-request",
        json={
            "full_name": "Dr. Kavita Rao",
            "email": "kavita.rao@institution.edu",
            "password": "StrongPassword123!",
            "requested_role": "trustee",
            "organization": "University Board",
            "supporting_info": "EMP-4421",
        },
    )
    assert dup.status_code == 409

    # Pending account CANNOT log in or access protected APIs
    pending_login = client.post(
        "/api/v1/auth/login",
        json={"email": "kavita.rao@institution.edu", "password": "StrongPassword123!"},
    )
    assert pending_login.status_code == 403

    # 3. Super Admin 1 login requires unique admin_code (reject wrong code)
    wrong_code = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "admin1@institution.edu",
            "password": "AdminOneStrong123!",
            "admin_code": "WRONG_CODE_9999",
        },
    )
    assert wrong_code.status_code == 401

    sa1_login = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "admin1@institution.edu",
            "password": "AdminOneStrong123!",
            "admin_code": "SA1_CODE_" + "a1" * 16,
        },
    )
    assert sa1_login.status_code == 200
    sa1_token = sa1_login.json()["access_token"]
    assert sa1_login.json()["user"]["admin_slot"] == 1

    sa2_login = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "admin2@institution.edu",
            "password": "AdminTwoStrong123!",
            "admin_code": "SA2_CODE_" + "b2" * 16,
        },
    )
    assert sa2_login.status_code == 200
    sa2_token = sa2_login.json()["access_token"]
    assert sa2_login.json()["user"]["admin_slot"] == 2

    # 4. Super Admin 1 approves -> still pending (1/2); Admin 1 cannot vote twice
    d1 = client.post(
        f"/api/v1/admin/registrations/{req_id}/decision",
        headers={"Authorization": f"Bearer {sa1_token}"},
        json={"approved": True, "admin_code": "SA1_CODE_" + "a1" * 16},
    )
    assert d1.status_code == 200
    assert d1.json()["status"] == "pending"
    assert d1.json()["approvals_count"] == 1

    dup_vote = client.post(
        f"/api/v1/admin/registrations/{req_id}/decision",
        headers={"Authorization": f"Bearer {sa1_token}"},
        json={"approved": True, "admin_code": "SA1_CODE_" + "a1" * 16},
    )
    assert dup_vote.status_code == 409

    # Still pending after only 1 admin approval -> login still blocked
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "kavita.rao@institution.edu", "password": "StrongPassword123!"},
        ).status_code
        == 403
    )

    # 5. Super Admin 2 approves -> 2/2 approved -> user can now log in & access trustee APIs
    d2 = client.post(
        f"/api/v1/admin/registrations/{req_id}/decision",
        headers={"Authorization": f"Bearer {sa2_token}"},
        json={"approved": True, "admin_code": "SA2_CODE_" + "b2" * 16},
    )
    assert d2.status_code == 200
    assert d2.json()["status"] == "approved"
    assert d2.json()["approvals_count"] == 2

    status_check = client.post(
        "/api/v1/auth/registration-status",
        json={"email": "kavita.rao@institution.edu", "password": "StrongPassword123!"},
    )
    assert status_check.status_code == 200
    assert status_check.json()["approval_status"] == "approved"

    approved_login = client.post(
        "/api/v1/auth/login",
        json={"email": "kavita.rao@institution.edu", "password": "StrongPassword123!"},
    )
    assert approved_login.status_code == 200
    trustee_token = approved_login.json()["access_token"]
    assert client.get(
        "/api/v1/security/pending", headers={"Authorization": f"Bearer {trustee_token}"}
    ).status_code == 200

    # Non-admin denied access to registration approval endpoints
    assert (
        client.get(
            "/api/v1/admin/registrations", headers={"Authorization": f"Bearer {trustee_token}"}
        ).status_code
        == 403
    )

    # 6. Maximum 2 Super Admin accounts enforced on backend
    promote_third = client.post(
        "/api/v1/admin/users/role",
        headers={"Authorization": f"Bearer {sa1_token}"},
        json={"uid": reg_body["uid"], "role": "super_admin"},
    )
    assert promote_third.status_code == 409

    # 7. Rejection workflow permanently blocks pending applicant
    reg2 = client.post(
        "/api/v1/auth/register-request",
        json={
            "full_name": "Unverified Applicant",
            "email": "unverified@institution.edu",
            "password": "StrongPassword123!",
            "requested_role": "question_setter",
            "organization": "Unknown",
            "supporting_info": "Invalid ID",
        },
    )
    req2_id = reg2.json()["request_id"]
    rej = client.post(
        f"/api/v1/admin/registrations/{req2_id}/decision",
        headers={"Authorization": f"Bearer {sa1_token}"},
        json={
            "approved": False,
            "reason": "Accreditation ID could not be verified",
            "admin_code": "SA1_CODE_" + "a1" * 16,
        },
    )
    assert rej.status_code == 200
    assert rej.json()["status"] == "rejected"

    after_rej_approve = client.post(
        f"/api/v1/admin/registrations/{req2_id}/decision",
        headers={"Authorization": f"Bearer {sa2_token}"},
        json={"approved": True, "admin_code": "SA2_CODE_" + "b2" * 16},
    )
    assert after_rej_approve.status_code == 409

    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "unverified@institution.edu", "password": "StrongPassword123!"},
        ).status_code
        == 403
    )

    audit_actions = {
        entry["action"]
        for entry in client.get(
            "/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {sa1_token}"}
        ).json()
    }
    assert {
        "REGISTRATION_REQUEST_SUBMITTED",
        "SUPER_ADMIN_LOGIN",
        "REGISTRATION_FIRST_APPROVAL",
        "REGISTRATION_APPROVED",
        "REGISTRATION_REJECTED",
    }.issubset(audit_actions)


def test_ten_minute_session_expiry_and_revocation(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _configure_two_super_admins(monkeypatch)
    login = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "admin1@institution.edu",
            "password": "AdminOneStrong123!",
            "admin_code": "SA1_CODE_" + "a1" * 16,
        },
    )
    assert login.status_code == 200
    body = login.json()
    exp_dt = datetime.fromisoformat(body["expires_at_utc"])
    remaining = (exp_dt - datetime.now(timezone.utc)).total_seconds()
    assert 500 <= remaining <= 605  # strictly capped at <= 10 minutes (600s)

    # Craft a token whose (exp - iat) violates the 10-minute lifetime policy
    store = get_auth_store()
    admin_user = store.list_users()[0]
    now = datetime.now(timezone.utc)
    bad_payload = {
        "jti": "over10min_jti",
        "uid": admin_user.uid,
        "email": admin_user.email,
        "role": admin_user.role.value,
        "centre_id": None,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=30)).timestamp()),
    }
    raw = json.dumps(bad_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    key = hashlib.sha256(settings.session_secret.encode("utf-8")).digest()  # type: ignore[union-attr]
    sig = base64.urlsafe_b64encode(hmac.new(key, b64.encode("ascii"), hashlib.sha256).digest()).decode("ascii").rstrip("=")
    overlong_token = f"{b64}.{sig}"

    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {overlong_token}"}).status_code
        == 401
    )

    # Valid logout revokes the active 10-minute token server-side
    token = body["access_token"]
    assert client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_question_paper_vs_bank_leakage_analysis_and_report(client: TestClient) -> None:
    get_fingerprint_registry().reset_for_tests()
    get_paper_repository().reset_for_tests()
    get_security_audit_logger().reset_for_tests()

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="inv-p2", email="inv@institution.edu", role=UserRole.INVESTIGATION_TEAM
    )
    try:
        resp = client.post(
            "/api/v1/ai-leak/analyze-paper",
            json={
                "exam_id": "EXAM-2026-COMPARE",
                "paper_id": "Set_23",
                "reference_set_ids": ["Set_23", "Set_01", "Set_02"],
                "paper_questions": [
                    {
                        "question_id": "PQ-1",
                        "set_id": "GEN",
                        "topic": "Algorithms",
                        "question": "What is the worst case time complexity of binary search on a sorted array?",
                    },
                    {
                        "question_id": "PQ-2",
                        "set_id": "GEN",
                        "topic": "Networks",
                        "question": "Calculate the shortest distance traversal using Dijkstra algorithm on weighted graph edges",
                    },
                    {
                        "question_id": "PQ-3",
                        "set_id": "GEN",
                        "topic": "Security",
                        "question": "Which completely novel cipher scheme rotates elliptic torus lattices over prime fields?",
                    },
                ],
                "bank_questions": [
                    {
                        "question_id": "BK-1",
                        "set_id": "Bank_A",
                        "topic": "Algorithms",
                        "question": "What is the worst case time complexity of binary search on a sorted array?",
                    },
                    {
                        "question_id": "BK-2",
                        "set_id": "Bank_B",
                        "topic": "Networks",
                        "question": "Determine shortest path distance using Dijkstra algorithm across weighted graph vertices",
                    },
                    {
                        "question_id": "BK-3",
                        "set_id": "Bank_C",
                        "topic": "DBMS",
                        "question": "Explain normalization to BCNF for relational schemas",
                    },
                ],
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["total_paper_questions"] == 3
        assert body["total_bank_questions"] == 3
        assert body["exact_match_count"] == 1
        assert body["exact_match_percentage"] == 33.33
        assert body["semantic_similarity_count"] + body["near_duplicate_count"] >= 1
        assert "no 100% detection accuracy" in body["evaluation_disclaimer"].lower()
        assert len(body["topic_breakdown"]) == 3
        assert len(body["question_evidence"]) == 3
        assert "correct_option" not in json.dumps(body)

        report_resp = client.get(f"/api/v1/ai-leak/paper-analyses/{body['analysis_id']}/report")
        assert report_resp.status_code == 200
        assert body["analysis_id"] in report_resp.json()["markdown"]
    finally:
        app.dependency_overrides.clear()
