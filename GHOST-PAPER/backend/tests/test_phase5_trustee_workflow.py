from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.key_vault import get_key_vault
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


@pytest.fixture(autouse=True)
def _reset_phase5_state():
    get_auth_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_paper_repository().reset_for_tests()
    yield
    app.dependency_overrides.clear()
    get_auth_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_paper_repository().reset_for_tests()


def _as_role(role: UserRole, uid: str) -> None:
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid=uid,
        email=f"{uid}@institution.edu",
        role=role,
        centre_id="C-01" if role == UserRole.EXAMINATION_CENTRE else None,
    )


def test_complete_trustee_three_of_five_approval_release_and_audit_chain(client: TestClient) -> None:
    _as_role(UserRole.QUESTION_SETTER, "setter-1")
    seal = client.post(
        "/api/v1/security/seal",
        json={"paper_id": "Set_23", "exam_id": "EXAM-PHASE5-1", "quorum_threshold": 3, "total_trustees": 5},
    )
    assert seal.status_code == 200
    assert seal.json()["status"] == "sealed"

    # Trustee 1 views pending list & safe metadata without secret keys
    _as_role(UserRole.TRUSTEE, "trustee-1")
    pending = client.get("/api/v1/security/pending")
    assert pending.status_code == 200
    pending_body = pending.json()
    assert pending_body["total_papers"] == 1
    assert pending_body["papers"][0]["paper_id"] == "Set_23"
    assert pending_body["papers"][0]["my_decision"] is None
    assert "correct_option" not in json.dumps(pending_body)

    meta = client.get("/api/v1/papers/Set_23/metadata")
    assert meta.status_code == 200
    assert meta.json()["has_answer_key"] is True
    assert "correct_option" not in json.dumps(meta.json())

    # Spoofed trustee_id impersonation attempt is rejected (403) and logged
    spoof = client.post(
        "/api/v1/security/approve",
        json={
            "paper_id": "Set_23",
            "exam_id": "EXAM-PHASE5-1",
            "trustee_id": "trustee-99",
            "approved": True,
        },
    )
    assert spoof.status_code == 403

    # Non-trustee roles rejected from voting and /decisions/me
    for bad_role in (
        UserRole.SUPER_ADMIN,
        UserRole.QUESTION_SETTER,
        UserRole.EXAMINATION_CENTRE,
        UserRole.INVESTIGATION_TEAM,
    ):
        _as_role(bad_role, f"uid-{bad_role.value}")
        assert (
            client.post(
                "/api/v1/security/approve",
                json={"paper_id": "Set_23", "exam_id": "EXAM-PHASE5-1", "approved": True},
            ).status_code
            == 403
        )
        assert client.get("/api/v1/security/decisions/me").status_code == 403

    # Approvals 1 & 2 -> insufficient quorum blocks release (403)
    _as_role(UserRole.TRUSTEE, "trustee-1")
    v1 = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "Set_23", "exam_id": "EXAM-PHASE5-1", "approved": True, "reason": "Hash verified"},
    )
    assert v1.status_code == 200
    assert v1.json()["current_approvals"] == 1
    assert v1.json()["quorum_met"] is False

    # Duplicate vote by trustee-1 rejected cleanly (409)
    dup = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "Set_23", "exam_id": "EXAM-PHASE5-1", "approved": True},
    )
    assert dup.status_code == 409

    # Release fails closed before threshold
    assert client.post("/api/v1/security/release/Set_23").status_code == 403

    _as_role(UserRole.TRUSTEE, "trustee-2")
    v2 = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "Set_23", "exam_id": "EXAM-PHASE5-1", "approved": True},
    )
    assert v2.status_code == 200
    assert v2.json()["current_approvals"] == 2
    assert client.post("/api/v1/security/release/Set_23").status_code == 403

    # Third distinct trustee completes 3-of-5 quorum
    _as_role(UserRole.TRUSTEE, "trustee-3")
    v3 = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "Set_23", "exam_id": "EXAM-PHASE5-1", "approved": True},
    )
    assert v3.status_code == 200
    assert v3.json()["quorum_met"] is True
    assert v3.json()["status"] == "quorum_met"
    assert v3.json()["distinct_trustee_ids"] == ["trustee-1", "trustee-2", "trustee-3"]

    # Trustee 1 views own decision history (scoped exclusively to trustee-1)
    _as_role(UserRole.TRUSTEE, "trustee-1")
    my_hist = client.get("/api/v1/security/decisions/me")
    assert my_hist.status_code == 200
    hist_json = my_hist.json()
    assert hist_json["trustee_uid"] == "trustee-1"
    assert hist_json["total_decisions"] == 1
    assert hist_json["decisions"][0]["approved"] is True
    assert hist_json["decisions"][0]["reason"] == "Hash verified"

    # Authorized release succeeds with no key material or answer keys exposed
    release = client.post("/api/v1/security/release/Set_23")
    assert release.status_code == 200
    rel_body = release.json()
    assert rel_body["authorized"] is True
    assert rel_body["quorum_met"] is True
    assert rel_body["audit_hash"]
    rel_dump = json.dumps(rel_body).lower()
    assert "correct_option" not in rel_dump
    assert "dek" not in rel_dump
    assert "kek" not in rel_dump

    # Re-releasing already released paper blocked cleanly (409)
    assert client.post("/api/v1/security/release/Set_23").status_code == 409

    # Audit chain valid & visible via admin audit logs
    assert get_security_audit_logger().verify_chain() is True
    _as_role(UserRole.SUPER_ADMIN, "admin-1")
    logs_resp = client.get("/api/v1/admin/audit-logs")
    assert logs_resp.status_code == 200
    actions = {entry["action"] for entry in logs_resp.json()}
    assert {
        "SECURITY_VAULT_SEAL",
        "TRUSTEE_IMPERSONATION_ATTEMPT",
        "SECURITY_TRUSTEE_APPROVAL",
        "SECURITY_RELEASE_DENIED",
        "SECURITY_RELEASE_AUTHORIZED",
    }.issubset(actions)


def test_trustee_rejection_workflow_blocks_release(client: TestClient) -> None:
    _as_role(UserRole.SUPER_ADMIN, "admin-1")
    assert (
        client.post(
            "/api/v1/security/seal",
            json={"paper_id": "PAPER-REJ-1", "exam_id": "EXAM-REJ-1", "quorum_threshold": 3, "total_trustees": 5},
        ).status_code
        == 200
    )

    # Rejection without reason is rejected by schema validation (422)
    _as_role(UserRole.TRUSTEE, "trustee-1")
    no_reason = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "PAPER-REJ-1", "exam_id": "EXAM-REJ-1", "approved": False},
    )
    assert no_reason.status_code == 422

    # 3 trustees reject -> paper becomes rejected (quorum unreachable out of 5), release blocked
    for idx in (1, 2, 3):
        _as_role(UserRole.TRUSTEE, f"trustee-{idx}")
        rej = client.post(
            "/api/v1/security/approve",
            json={
                "paper_id": "PAPER-REJ-1",
                "exam_id": "EXAM-REJ-1",
                "approved": False,
                "reason": "Metadata checksum discrepancy",
            },
        )
        assert rej.status_code == 200

    status_resp = client.get("/api/v1/security/quorum/PAPER-REJ-1")
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "rejected"
    assert status_resp.json()["quorum_met"] is False
    assert client.post("/api/v1/security/release/PAPER-REJ-1").status_code == 403
    assert get_security_audit_logger().verify_chain() is True
