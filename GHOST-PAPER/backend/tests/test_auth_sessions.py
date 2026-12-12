import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app


@pytest.fixture(autouse=True)
def reset_auth_store():
    store = get_auth_store()
    store.reset_for_tests()
    yield
    store.reset_for_tests()
    app.dependency_overrides.clear()


def test_register_login_session_restore_and_logout(client: TestClient) -> None:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "setter1@institution.edu", "password": "StrongPassword123"},
    )
    assert reg.status_code == 201
    reg_body = reg.json()
    assert reg_body["authenticated"] is True
    assert reg_body["user"]["role"] == UserRole.QUESTION_SETTER.value
    token = reg_body["access_token"]
    assert token

    # Duplicate registration fails cleanly
    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "setter1@institution.edu", "password": "StrongPassword123"},
    )
    assert dup.status_code == 409

    # Wrong password rejected
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "setter1@institution.edu", "password": "wrong"},
    )
    assert bad_login.status_code == 401

    # Valid login returns session token and sets HttpOnly cookie
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "setter1@institution.edu", "password": "StrongPassword123"},
    )
    assert login.status_code == 200
    login_token = login.json()["access_token"]

    # Session restoration via Bearer token
    me_bearer = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {login_token}"},
    )
    assert me_bearer.status_code == 200
    assert me_bearer.json()["email"] == "setter1@institution.edu"
    assert me_bearer.json()["role"] == UserRole.QUESTION_SETTER.value

    # Logout revokes session token
    logout = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {login_token}"},
    )
    assert logout.status_code == 200
    assert logout.json()["authenticated"] is False

    # Revoked token is rejected (fail closed)
    after_logout = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {login_token}"},
    )
    assert after_logout.status_code == 401


def test_role_assignment_and_audit_trail_enforced_on_backend(client: TestClient) -> None:
    store = get_auth_store()
    test_settings = Settings(
        bootstrap_admin_email="controller@institution.edu",
        bootstrap_admin_password="ControllerSecretPassword!",
    )
    store.bootstrap_from_settings(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    # Register normal user (defaults to question_setter)
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "centre01@institution.edu", "password": "CentrePassword123"},
    )
    assert reg.status_code == 201
    centre_uid = reg.json()["user"]["uid"]
    centre_token = reg.json()["access_token"]

    # Non-admin cannot promote self or access admin role assignment
    self_promote = client.post(
        "/api/v1/admin/users/role",
        headers={"Authorization": f"Bearer {centre_token}"},
        json={"uid": centre_uid, "role": "super_admin"},
    )
    assert self_promote.status_code == 403

    # Sign in as bootstrapped super_admin and promote user to examination_centre
    admin_login = client.post(
        "/api/v1/auth/login",
        json={"email": "controller@institution.edu", "password": "ControllerSecretPassword!"},
    )
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]

    promote = client.post(
        "/api/v1/admin/users/role",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "uid": centre_uid,
            "role": "examination_centre",
            "centre_id": "CENTRE-01",
        },
    )
    assert promote.status_code == 200
    assert promote.json()["role"] == "examination_centre"
    assert promote.json()["centre_id"] == "CENTRE-01"

    # Restored session reflects backend-updated role immediately
    me_after = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {centre_token}"},
    )
    assert me_after.status_code == 200
    assert me_after.json()["role"] == "examination_centre"
    assert me_after.json()["centre_id"] == "CENTRE-01"

    # Audit log returns recorded auth and role assignment events
    logs = client.get(
        "/api/v1/admin/audit-logs",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert logs.status_code == 200
    actions = {item["action"] for item in logs.json()}
    assert {"AUTH_REGISTER", "AUTH_LOGIN", "ADMIN_ASSIGN_ROLE"}.issubset(actions)


def test_cors_preflight_allows_frontend_origin_with_credentials(client: TestClient) -> None:
    preflight = client.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Authorization,Content-Type",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert preflight.headers.get("access-control-allow-credentials") == "true"
