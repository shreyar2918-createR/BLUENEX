import pytest
from fastapi.testclient import TestClient

from app.core import dependencies
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.main import app
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("GET", "/api/v1/admin/audit-logs", None),
        (
            "POST",
            "/api/v1/papers/generate",
            {
                "exam_id": "e1",
                "subject_code": "CS101",
                "topic_distribution": {"t1": 1},
                "setter_ids": ["s1"],
                "total_questions": 1,
                "total_marks": 10,
            },
        ),
        ("POST", "/api/v1/security/approve", {"paper_id": "p1", "exam_id": "e1", "approved": True}),
        (
            "POST",
            "/api/v1/ai-leak/scan",
            {"exam_id": "e1", "document_name": "leak.txt", "suspected_text": "q1"},
        ),
        (
            "POST",
            "/api/v1/offline/bundle",
            {"paper_id": "p1", "exam_id": "e1", "centre_id": "C-01"},
        ),
    ],
)
def test_protected_routes_reject_unauthenticated_requests(
    client: TestClient, method: str, path: str, payload: dict | None
) -> None:
    response = client.request(method, path, json=payload)
    assert response.status_code == 401
    assert response.json()["error_code"] == "HTTP_401"


def test_uninitialized_firebase_fails_closed_with_503(client: TestClient) -> None:
    response = client.get(
        "/api/v1/admin/audit-logs",
        headers={"Authorization": "Bearer fake-token", "X-Client-Role": "super_admin"},
    )
    assert response.status_code == 503


def test_invalid_firebase_token_is_rejected_with_401(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _reject(_token: str) -> dict:
        raise ValueError("Invalid token")

    monkeypatch.setattr(dependencies, "verify_firebase_token", _reject)
    response = client.get(
        "/api/v1/admin/audit-logs",
        headers={"Authorization": "Bearer tampered-token"},
    )
    assert response.status_code == 401


def test_missing_or_invalid_role_claim_is_rejected_with_403(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        dependencies,
        "verify_firebase_token",
        lambda _token: {"uid": "u-no-role", "email": "user@example.com"},
    )
    response = client.get(
        "/api/v1/admin/audit-logs",
        headers={"Authorization": "Bearer valid-without-role", "X-Role": "super_admin"},
    )
    assert response.status_code == 403


def test_trustee_cannot_access_super_admin_routes(client: TestClient) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="trustee-1",
        email="trustee@example.com",
        role=UserRole.TRUSTEE,
    )
    try:
        response = client.post(
            "/api/v1/admin/users/role",
            json={"uid": "u2", "role": "question_setter"},
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_question_setter_cannot_submit_trustee_approval(client: TestClient) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-1",
        email="setter@example.com",
        role=UserRole.QUESTION_SETTER,
    )
    try:
        response = client.post(
            "/api/v1/security/approve",
            json={"paper_id": "p1", "exam_id": "e1", "approved": True},
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_trustee_cannot_spoof_another_trustee_id(client: TestClient) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="trustee-1",
        email="trustee1@example.com",
        role=UserRole.TRUSTEE,
    )
    try:
        response = client.post(
            "/api/v1/security/approve",
            json={
                "paper_id": "p1",
                "exam_id": "e1",
                "trustee_id": "trustee-2",
                "approved": True,
            },
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_examination_centre_cannot_access_other_centre_bundle(client: TestClient) -> None:
    mgr = get_trustee_quorum_manager()
    mgr.reset_for_tests()
    mgr.seal_paper(
        paper_id="p1",
        exam_id="e1",
        quorum_threshold=3,
        total_trustees=5,
        actor_uid="admin-1",
        actor_role=UserRole.SUPER_ADMIN,
    )
    for t in ("t1", "t2", "t3"):
        mgr.record_approval(paper_id="p1", exam_id="e1", trustee_uid=t, approved=True)
    mgr.authorize_release(paper_id="p1", actor_uid="admin-1", actor_role=UserRole.SUPER_ADMIN)

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="centre-user-1",
        email="centre1@example.com",
        role=UserRole.EXAMINATION_CENTRE,
        centre_id="C-01",
    )
    try:
        denied = client.post(
            "/api/v1/offline/bundle",
            json={"paper_id": "p1", "exam_id": "e1", "centre_id": "C-99"},
        )
        assert denied.status_code == 403

        allowed = client.post(
            "/api/v1/offline/bundle",
            json={"paper_id": "p1", "exam_id": "e1", "centre_id": "C-01"},
        )
        assert allowed.status_code == 200
    finally:
        app.dependency_overrides.clear()
        mgr.reset_for_tests()


def test_investigation_team_permissions(client: TestClient) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="inv-1",
        email="investigator@example.com",
        role=UserRole.INVESTIGATION_TEAM,
    )
    try:
        allowed_scan = client.post(
            "/api/v1/ai-leak/scan",
            json={"exam_id": "e1", "document_name": "leak.txt", "suspected_text": "sample"},
        )
        assert allowed_scan.status_code == 200

        denied_papers = client.post(
            "/api/v1/papers/watermark",
            json={"paper_id": "p1", "centre_ids": ["C-01"]},
        )
        assert denied_papers.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_authorized_role_reaches_reserved_module_boundary(client: TestClient) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="trustee-1",
        email="trustee@example.com",
        role=UserRole.TRUSTEE,
    )
    try:
        response = client.post(
            "/api/v1/security/approve",
            json={"paper_id": "p1", "exam_id": "e1", "approved": True},
        )
        assert response.status_code == 404
    finally:
        app.dependency_overrides.clear()
