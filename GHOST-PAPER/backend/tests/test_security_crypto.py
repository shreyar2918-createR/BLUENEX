from __future__ import annotations

import os

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.core.api_keys import get_api_key_store
from app.core.config import Settings, get_settings
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app
from app.modules.security.aes_gcm import decrypt_aes_gcm, encrypt_aes_gcm, generate_aes256_key
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall
from app.modules.security.key_vault import combine_shares, get_key_vault, split_secret
from app.modules.security.split_storage import get_split_storage_engine
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


@pytest.fixture(autouse=True)
def _reset_security_state():
    get_auth_store().reset_for_tests()
    get_api_key_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_dual_boss_firewall().reset_for_tests()
    get_split_storage_engine().reset_for_tests()
    yield
    app.dependency_overrides.clear()
    get_auth_store().reset_for_tests()
    get_api_key_store().reset_for_tests()
    get_key_vault().reset_for_tests()
    get_security_audit_logger().reset_for_tests()
    get_trustee_quorum_manager().reset_for_tests()
    get_dual_boss_firewall().reset_for_tests()
    get_split_storage_engine().reset_for_tests()


def test_aes_gcm_tamper_detection_and_shamir_threshold() -> None:
    key = generate_aes256_key()
    aad = b"paper:P-1:exam:E-1"
    nonce_b64, ct_b64 = encrypt_aes_gcm(key, b"Confidential exam payload", aad)
    assert decrypt_aes_gcm(key, nonce_b64, ct_b64, aad) == b"Confidential exam payload"

    # AAD mismatch must fail authentication
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(key, nonce_b64, ct_b64, b"paper:P-1:exam:TAMPERED")

    # Shamir 3-of-5 splits and reconstructs cleanly at threshold=3, fails to recover below threshold
    shares = split_secret(key, threshold=3, num_shares=5)
    assert combine_shares(shares[:3]) == key
    assert combine_shares(shares[2:5]) == key
    assert combine_shares(shares[:2]) != key


def test_trustee_quorum_and_release_authorization_workflow(client: TestClient) -> None:
    # 1. Question setter seals paper in backend key vault
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-1", email="setter@institution.edu", role=UserRole.QUESTION_SETTER
    )
    seal = client.post(
        "/api/v1/security/seal",
        json={"paper_id": "Set_23", "exam_id": "EXAM-SEC-1", "quorum_threshold": 3, "total_trustees": 5},
    )
    assert seal.status_code == 200
    assert seal.json()["status"] == "sealed"

    # Release before quorum is rejected (403) and never leaks keys
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="controller-1", email="admin@institution.edu", role=UserRole.SUPER_ADMIN
    )
    early_rel = client.post("/api/v1/security/release/Set_23")
    assert early_rel.status_code == 403

    # 2. First two distinct trustee approvals keep quorum_met=False
    for idx in (1, 2):
        app.dependency_overrides[get_current_user] = lambda uid=f"trustee-{idx}": AuthenticatedUser(
            uid=uid, email=f"{uid}@institution.edu", role=UserRole.TRUSTEE
        )
        vote = client.post(
            "/api/v1/security/approve",
            json={"paper_id": "Set_23", "exam_id": "EXAM-SEC-1", "approved": True},
        )
        assert vote.status_code == 200
        assert vote.json()["quorum_met"] is False

    # Duplicate vote by same trustee is rejected (409)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="trustee-1", email="trustee-1@institution.edu", role=UserRole.TRUSTEE
    )
    dup_vote = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "Set_23", "exam_id": "EXAM-SEC-1", "approved": True},
    )
    assert dup_vote.status_code == 409

    # 3. Third distinct trustee approval achieves quorum
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="trustee-3", email="trustee-3@institution.edu", role=UserRole.TRUSTEE
    )
    third_vote = client.post(
        "/api/v1/security/approve",
        json={"paper_id": "Set_23", "exam_id": "EXAM-SEC-1", "approved": True},
    )
    assert third_vote.status_code == 200
    assert third_vote.json()["quorum_met"] is True
    assert third_vote.json()["current_approvals"] == 3

    # Authorized release succeeds with tamper-evident audit hash and no secret key material
    rel = client.post("/api/v1/security/release/Set_23")
    assert rel.status_code == 200
    body = rel.json()
    assert body["authorized"] is True
    assert body["quorum_met"] is True
    assert body["audit_hash"]
    assert "private" not in str(body).lower()
    assert get_security_audit_logger().verify_chain() is True


def test_dual_boss_firewall_split_combine_verify_and_tamper_rejection(client: TestClient) -> None:
    boss1_hex = "a1" * 32
    boss2_hex = "5e" * 32
    test_settings = Settings(
        dual_boss_api_key="mem3_dualboss_test_key",
        split_store_api_key="mem3_split_test_key",
        combine_api_key="mem3_combine_test_key",
        verify_api_key="mem3_verify_test_key",
        boss_1_code=f"ENC_B1_{boss1_hex}",
        boss_2_code=f"ENC_B2_{boss2_hex}",
    )
    get_api_key_store().bootstrap_from_settings(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    # Super Admin + valid DUAL_BOSS_API_KEY
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="admin-1", email="admin@institution.edu", role=UserRole.SUPER_ADMIN
    )

    # Missing or invalid API key rejected
    assert (
        client.post(
            "/api/v1/security/firewall/unlock",
            json={"encrypted_code": test_settings.boss_1_code},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/security/firewall/unlock",
            headers={"x-api-key": "invalid-key"},
            json={"encrypted_code": test_settings.boss_1_code},
        ).status_code
        == 403
    )

    # Invalid boss code rejected
    assert (
        client.post(
            "/api/v1/security/firewall/unlock",
            headers={"x-api-key": "mem3_dualboss_test_key"},
            json={"encrypted_code": f"ENC_B1_{'00' * 32}"},
        ).status_code
        == 401
    )

    # Boss 1 then Boss 2 unlock session
    b1 = client.post(
        "/api/v1/security/firewall/unlock",
        headers={"x-api-key": "mem3_dualboss_test_key"},
        json={"encrypted_code": test_settings.boss_1_code},
    )
    assert b1.status_code == 200
    assert b1.json()["status"] == "PENDING_SECOND_BOSS"

    b2 = client.post(
        "/api/v1/security/firewall/unlock",
        headers={"x-api-key": "mem3_dualboss_test_key"},
        json={"encrypted_code": test_settings.boss_2_code},
    )
    assert b2.status_code == 200
    assert b2.json()["status"] == "UNLOCKED"
    fw_sid = b2.json()["firewall_session_id"]

    # Stage 1: Split into encrypted authentic + decoy shards
    bad_split = client.post(
        "/api/v1/security/split-storage/split",
        headers={"x-split-key": "wrong-split-key"},
        json={"firewall_session_id": fw_sid, "paper_id": "P-SPLIT-1", "pages": ["Q1?"], "decoy_count": 2},
    )
    assert bad_split.status_code == 403

    split_ok = client.post(
        "/api/v1/security/split-storage/split",
        headers={"x-split-key": "mem3_split_test_key"},
        json={
            "firewall_session_id": fw_sid,
            "paper_id": "P-SPLIT-1",
            "title": "Physics Finals",
            "pages": ["Page 1 authentic question?", "Page 2 authentic question?"],
            "decoy_count": 2,
        },
    )
    assert split_ok.status_code == 201
    assert split_ok.json()["real_pages_count"] == 2
    assert split_ok.json()["decoy_papers_count"] == 2
    assert split_ok.json()["total_shards_stored"] == 6

    # Stage 2 + 3: Combine & Verify authentic pages while filtering decoys
    combined = client.post(
        "/api/v1/security/split-storage/combine",
        headers={"x-combine-key": "mem3_combine_test_key"},
        json={"firewall_session_id": fw_sid, "paper_id": "P-SPLIT-1"},
    )
    assert combined.status_code == 200
    bundle_id = combined.json()["bundle_id"]

    verified = client.post(
        "/api/v1/security/split-storage/verify",
        headers={"x-verify-key": "mem3_verify_test_key"},
        json={"firewall_session_id": fw_sid, "bundle_id": bundle_id},
    )
    assert verified.status_code == 200
    v_body = verified.json()
    assert v_body["verified_pages_count"] == 2
    assert v_body["filtered_decoys_count"] == 4
    assert v_body["pages"] == ["Page 1 authentic question?", "Page 2 authentic question?"]
    assert v_body["answer_key_included"] is False

    # Tampering a stored authentic shard's ciphertext must fail AEAD & completeness verification
    get_split_storage_engine().tamper_shard_for_tests("P-SPLIT-1", shard_index=0)
    combined_tamper = client.post(
        "/api/v1/security/split-storage/combine",
        headers={"x-combine-key": "mem3_combine_test_key"},
        json={"firewall_session_id": fw_sid, "paper_id": "P-SPLIT-1"},
    )
    assert combined_tamper.status_code == 200
    assert combined_tamper.json()["decryption_failures_count"] == 1
    verify_tamper = client.post(
        "/api/v1/security/split-storage/verify",
        headers={"x-verify-key": "mem3_verify_test_key"},
        json={"firewall_session_id": fw_sid, "bundle_id": combined_tamper.json()["bundle_id"]},
    )
    assert verify_tamper.status_code == 422

    # Locking firewall session wipes master key cleanly
    lock_resp = client.post(f"/api/v1/security/firewall/lock/{fw_sid}")
    assert lock_resp.status_code == 200
    assert lock_resp.json()["status"] == "LOCKED"
    assert client.get(f"/api/v1/security/firewall/status/{fw_sid}").status_code == 401
