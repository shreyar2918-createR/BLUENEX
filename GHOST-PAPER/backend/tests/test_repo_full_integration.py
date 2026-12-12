from __future__ import annotations

import base64
import io
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader, PdfWriter

from app.core.api_keys import get_api_key_store
from app.core.config import get_settings
from app.core.database import get_db
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.firebase_client import FirebaseStatus
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app, reload_all_persistent_stores
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import watermark_text
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall
from app.modules.security.split_storage import get_split_storage_engine


def _build_two_page_pdf_b64() -> str:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    writer.write(buf)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def test_pdf_binary_split_decoy_filter_and_reassembly(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUAL_BOSS_API_KEY", "ak_dualboss_pdf_test")
    monkeypatch.setenv("SPLIT_STORE_API_KEY", "ak_splitstore_pdf_test")
    monkeypatch.setenv("COMBINE_API_KEY", "ak_combine_pdf_test")
    monkeypatch.setenv("VERIFY_API_KEY", "ak_verify_pdf_test")
    monkeypatch.setenv("BOSS_1_CODE", "ENC_B1_" + "aa" * 32)
    monkeypatch.setenv("BOSS_2_CODE", "ENC_B2_" + "55" * 32)
    get_settings.cache_clear()
    settings = get_settings()
    get_auth_store().reset_for_tests()
    get_api_key_store().reset_for_tests()
    get_api_key_store().bootstrap_from_settings(settings)
    get_dual_boss_firewall().reset_for_tests()
    get_split_storage_engine().reset_for_tests()
    get_security_audit_logger().reset_for_tests()

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="admin-pdf", email="admin@institution.edu", role=UserRole.SUPER_ADMIN
    )
    try:
        r1 = client.post(
            "/api/v1/security/firewall/unlock",
            headers={"x-api-key": "ak_dualboss_pdf_test"},
            json={"encrypted_code": "ENC_B1_" + "aa" * 32},
        )
        assert r1.status_code == 200
        assert r1.json()["status"] == "PENDING_SECOND_BOSS"

        r2 = client.post(
            "/api/v1/security/firewall/unlock",
            headers={"x-api-key": "ak_dualboss_pdf_test"},
            json={"encrypted_code": "ENC_B2_" + "55" * 32},
        )
        assert r2.status_code == 200
        fw_id = r2.json()["firewall_session_id"]

        pdf_b64 = _build_two_page_pdf_b64()
        split_resp = client.post(
            "/api/v1/security/split-storage/split",
            headers={"x-split-key": "ak_splitstore_pdf_test"},
            json={
                "firewall_session_id": fw_id,
                "paper_id": "PDF-PAPER-001",
                "title": "Physics Final PDF",
                "pdf_base64": pdf_b64,
                "decoy_count": 2,
            },
        )
        assert split_resp.status_code == 201
        split_body = split_resp.json()
        assert split_body["real_pages_count"] == 2
        assert split_body["total_shards_stored"] == 6  # 2 authentic + 4 decoys

        comb_resp = client.post(
            "/api/v1/security/split-storage/combine",
            headers={"x-combine-key": "ak_combine_pdf_test"},
            json={"firewall_session_id": fw_id, "paper_id": "PDF-PAPER-001"},
        )
        assert comb_resp.status_code == 200
        bundle_id = comb_resp.json()["bundle_id"]

        ver_resp = client.post(
            "/api/v1/security/split-storage/verify",
            headers={"x-verify-key": "ak_verify_pdf_test"},
            json={"firewall_session_id": fw_id, "bundle_id": bundle_id},
        )
        assert ver_resp.status_code == 200
        ver_body = ver_resp.json()
        assert ver_body["format"] == "pdf"
        assert ver_body["verified_pages_count"] == 2
        assert ver_body["filtered_decoys_count"] == 4
        assert ver_body["answer_key_included"] is False
        assert ver_body["pdf_base64"]

        reassembled = PdfReader(io.BytesIO(base64.b64decode(ver_body["pdf_base64"])))
        assert len(reassembled.pages) == 2
    finally:
        app.dependency_overrides.clear()


def test_leak_classification_persisted_scans_and_markdown_report(client: TestClient) -> None:
    get_fingerprint_registry().reset_for_tests()
    get_paper_repository().reset_for_tests()

    target_q = get_paper_repository().get_archive_set("Set_23").questions[0]
    leaked = watermark_text(target_q.question, "CENTRE-501")

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="inv-full", email="inv@institution.edu", role=UserRole.INVESTIGATION_TEAM
    )
    try:
        scan_resp = client.post(
            "/api/v1/ai-leak/scan",
            json={
                "exam_id": "Set_23",
                "document_name": "telegram-dump.txt",
                "suspected_text": leaked,
            },
        )
        assert scan_resp.status_code == 200
        scan_body = scan_resp.json()
        assert scan_body["overall_risk"] == "CRITICAL"
        assert scan_body["detection_mode"] == "token_cosine"
        assert scan_body["matches"][0]["classification"] == "EXACT_MATCH"
        assert len(scan_body["recommendations"]) >= 1

        list_resp = client.get("/api/v1/ai-leak/scans")
        assert list_resp.status_code == 200
        assert any(s["scan_id"] == scan_body["scan_id"] for s in list_resp.json())

        rep_resp = client.get(f"/api/v1/ai-leak/scans/{scan_body['scan_id']}/report")
        assert rep_resp.status_code == 200
        md = rep_resp.json()["markdown"]
        assert scan_body["scan_id"] in md
        assert "CENTRE-501" in md
        assert "correct_option" not in md
    finally:
        app.dependency_overrides.clear()


def test_time_lock_cooldown_blocks_premature_centre_download(client: TestClient) -> None:
    get_exam_lifecycle_store().reset_for_tests()
    now = datetime.now(timezone.utc)

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="admin-tl", email="admin@institution.edu", role=UserRole.SUPER_ADMIN
    )
    try:
        create_resp = client.post(
            "/api/v1/admin/exams",
            json={
                "exam_id": "EXAM-TIMELOCK-1",
                "title": "Time-Locked Security Exam",
                "subject_code": "SEC101",
                "scheduled_start_utc": (now - timedelta(minutes=5)).isoformat(),
                "scheduled_end_utc": (now + timedelta(hours=2)).isoformat(),
                "required_trustee_quorum": 3,
                "paper_id": "Set_23",
                "assigned_centre_ids": ["CENTRE-TL"],
                "release_delay_seconds": 120,
            },
        )
        assert create_resp.status_code == 200
        assert create_resp.json()["release_delay_seconds"] == 120

        st_resp = client.patch(
            "/api/v1/admin/exams/EXAM-TIMELOCK-1/status",
            json={"status": "active"},
        )
        assert st_resp.status_code == 200

        ok, reason, _ = get_exam_lifecycle_store().check_window_for_centre(
            "EXAM-TIMELOCK-1",
            require_active_window=True,
        )
        assert ok is False
        assert "time-lock release cooldown" in reason
    finally:
        app.dependency_overrides.clear()


def test_firebase_hybrid_firestore_and_claim_sync(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_firestore_docs: dict[str, dict[str, dict]] = {}
    recorded_claims: list[tuple[str, str, str | None]] = []
    revoked_uids: list[str] = []

    class _FakeDocRef:
        def __init__(self, col: str, doc_id: str) -> None:
            self._col = col
            self._doc_id = doc_id

        def set(self, data: dict) -> None:
            fake_firestore_docs.setdefault(self._col, {})[self._doc_id] = dict(data)

        def delete(self) -> None:
            fake_firestore_docs.get(self._col, {}).pop(self._doc_id, None)

    class _FakeSnap:
        def __init__(self, data: dict, doc_ref: _FakeDocRef) -> None:
            self._data = data
            self.reference = doc_ref

        def to_dict(self) -> dict:
            return dict(self._data)

    class _FakeQuery:
        def __init__(self, col: str, field: str, val: str) -> None:
            self._col = col
            self._field = field
            self._val = val

        def stream(self):
            docs = fake_firestore_docs.get(self._col, {})
            return [
                _FakeSnap(d, _FakeDocRef(self._col, k))
                for k, d in docs.items()
                if d.get(self._field) == self._val
            ]

    class _FakeCollection:
        def __init__(self, col: str) -> None:
            self._col = col

        def document(self, doc_id: str) -> _FakeDocRef:
            return _FakeDocRef(self._col, doc_id)

        def where(self, field: str, _op: str, val: str) -> _FakeQuery:
            return _FakeQuery(self._col, field, val)

    class _FakeFirestoreClient:
        def collection(self, name: str) -> _FakeCollection:
            return _FakeCollection(name)

    monkeypatch.setenv("PERSISTENCE_BACKEND", "hybrid")
    get_settings.cache_clear()
    reload_all_persistent_stores(get_settings())

    monkeypatch.setattr("app.core.firebase_client.get_firestore_client", lambda: _FakeFirestoreClient())
    monkeypatch.setattr(
        "app.api.routes.admin.get_firebase_status",
        lambda: FirebaseStatus(configured=True, initialized=True, detail="ok"),
    )
    monkeypatch.setattr(
        "app.api.routes.admin.get_firebase_user",
        lambda uid: SimpleNamespace(uid=uid, email="fbtrustee@institution.edu")
        if uid == "fb-uid-900"
        else None,
    )
    monkeypatch.setattr(
        "app.api.routes.admin.set_firebase_user_claims",
        lambda uid, role, centre_id: recorded_claims.append((uid, role, centre_id)),
    )
    monkeypatch.setattr(
        "app.api.routes.auth.get_firebase_status",
        lambda: FirebaseStatus(configured=True, initialized=True, detail="ok"),
    )
    monkeypatch.setattr(
        "app.api.routes.auth.verify_firebase_token",
        lambda _tok: {"uid": "fb-uid-900", "role": "trustee"},
    )
    monkeypatch.setattr(
        "app.api.routes.auth.revoke_firebase_user_tokens",
        lambda uid: revoked_uids.append(uid),
    )

    # Non-admin denied GET /admin/users
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-1", email="s@institution.edu", role=UserRole.QUESTION_SETTER
    )
    assert client.get("/api/v1/admin/users").status_code == 403

    # Super Admin provisions Firebase user role + mirrors to SQLite & encrypted Firestore KV
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="admin-1", email="admin@institution.edu", role=UserRole.SUPER_ADMIN
    )
    try:
        assign_resp = client.post(
            "/api/v1/admin/users/role",
            json={"uid": "fb-uid-900", "role": "trustee"},
        )
        assert assign_resp.status_code == 200
        assert recorded_claims == [("fb-uid-900", "trustee", None)]

        users_resp = client.get("/api/v1/admin/users")
        assert users_resp.status_code == 200
        assert any(u["uid"] == "fb-uid-900" and u["role"] == "trustee" for u in users_resp.json())

        # Firestore gp_kv_state must contain only encrypted ciphertext for user record
        kv_docs = fake_firestore_docs.get("gp_kv_state", {})
        user_kv = [d for d in kv_docs.values() if d.get("namespace") == "users" and d.get("item_key") == "fb-uid-900"]
        assert len(user_kv) == 1
        assert user_kv[0]["encrypted"] == 1
        assert "fbtrustee@institution.edu" not in json.dumps(user_kv[0])

        # Logout with Firebase JWT revokes Firebase refresh tokens
        logout_resp = client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": "Bearer hdr.payload.sig"},
        )
        assert logout_resp.status_code == 200
        assert revoked_uids == ["fb-uid-900"]
    finally:
        app.dependency_overrides.clear()
