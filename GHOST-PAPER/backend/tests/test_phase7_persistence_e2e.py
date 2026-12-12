from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.api_keys import get_api_key_store
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.rate_limit import get_auth_rate_limiter
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.main import app, reload_all_persistent_stores
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.offline.bundle_builder import get_offline_bundle_store
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.schemas import QuestionBankEntry
from app.modules.paper_engine.watermarker import get_watermark_store, watermark_text
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall
from app.modules.security.key_vault import get_key_vault
from app.modules.security.split_storage import get_split_storage_engine
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


def _build_90q_pool() -> tuple[list[QuestionBankEntry], dict[str, int], list[str]]:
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
                        question_id=f"E2EQ-{idx:03d}",
                        subject="Combined Science",
                        topic=topic,
                        question=f"Unique E2E question {idx} about {topic} level {diff} item {k}?",
                        option_A=f"OptA-{idx}",
                        option_B=f"OptB-{idx}",
                        option_C=f"OptC-{idx}",
                        option_D=f"OptD-{idx}",
                        correct_option="ABCD"[idx % 4],  # type: ignore[arg-type]
                        explanation=f"SUPER_SECRET_RATIONALE_{idx}",
                        difficulty=diff,  # type: ignore[arg-type]
                        setter_id=setters[(idx + t_idx) % len(setters)],
                    )
                )
    return pool, {t: 9 for t in topics}, setters


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_sqlite_persistence_encryption_at_rest_and_restart_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "persistent_state.db"
    boss1_hex = "12" * 32
    boss2_hex = "34" * 32
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("MASTER_KEK_SECRET", "phase7-persist-kek-secret")
    monkeypatch.setenv("SESSION_SECRET", "phase7-persist-session-secret")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_EMAIL", "admin@ghostpaper.edu")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_PASSWORD", "AdminStrong123!")
    monkeypatch.setenv("DUAL_BOSS_API_KEY", "db_key_persist_1")
    monkeypatch.setenv("SPLIT_STORE_API_KEY", "split_key_persist_1")
    monkeypatch.setenv("COMBINE_API_KEY", "comb_key_persist_1")
    monkeypatch.setenv("VERIFY_API_KEY", "ver_key_persist_1")
    monkeypatch.setenv("BOSS_1_CODE", f"ENC_B1_{boss1_hex}")
    monkeypatch.setenv("BOSS_2_CODE", f"ENC_B2_{boss2_hex}")
    get_settings.cache_clear()
    settings = get_settings()

    now = datetime.now(timezone.utc)
    pool, topic_dist, setters = _build_90q_pool()

    with TestClient(app) as client:
        # 1. Login as bootstrapped super admin, register & promote users
        admin_token = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@ghostpaper.edu", "password": "AdminStrong123!"},
        ).json()["access_token"]

        setter_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "setter@ghostpaper.edu", "password": "SetterPass123!"},
        ).json()
        setter_token = setter_reg["access_token"]

        trustee_tokens: list[str] = []
        for idx in range(1, 4):
            t_reg = client.post(
                "/api/v1/auth/register",
                json={"email": f"trustee{idx}@ghostpaper.edu", "password": "TrusteePass123!"},
            ).json()
            client.post(
                "/api/v1/admin/users/role",
                headers=_auth_header(admin_token),
                json={"uid": t_reg["user"]["uid"], "role": "trustee"},
            )
            trustee_tokens.append(
                client.post(
                    "/api/v1/auth/login",
                    json={"email": f"trustee{idx}@ghostpaper.edu", "password": "TrusteePass123!"},
                ).json()["access_token"]
            )

        c_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "centre1@ghostpaper.edu", "password": "CentrePass123!"},
        ).json()
        client.post(
            "/api/v1/admin/users/role",
            headers=_auth_header(admin_token),
            json={"uid": c_reg["user"]["uid"], "role": "examination_centre", "centre_id": "C-01"},
        )
        centre_token = client.post(
            "/api/v1/auth/login",
            json={"email": "centre1@ghostpaper.edu", "password": "CentrePass123!"},
        ).json()["access_token"]

        inv_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "inv1@ghostpaper.edu", "password": "Investigator123!"},
        ).json()
        client.post(
            "/api/v1/admin/users/role",
            headers=_auth_header(admin_token),
            json={"uid": inv_reg["user"]["uid"], "role": "investigation_team"},
        )
        inv_token = client.post(
            "/api/v1/auth/login",
            json={"email": "inv1@ghostpaper.edu", "password": "Investigator123!"},
        ).json()["access_token"]

        # Revoke a disposable session to test revocation persistence
        disp_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "temp@ghostpaper.edu", "password": "TempUser123!"},
        ).json()
        revoked_token = disp_reg["access_token"]
        client.post("/api/v1/auth/logout", headers=_auth_header(revoked_token))

        # 2. Generate, watermark, seal, and schedule paper
        gen = client.post(
            "/api/v1/papers/generate",
            headers=_auth_header(setter_token),
            json={
                "exam_id": "EXAM-E2E-1",
                "subject_code": "SCI101",
                "topic_distribution": topic_dist,
                "setter_ids": setters,
                "total_questions": 90,
                "questions_per_topic": 9,
                "max_questions_per_setter": 6,
                "difficulty_distribution": {"easy": 30, "medium": 30, "hard": 30},
                "total_marks": 90,
                "seed": 5,
                "question_pool": [p.model_dump() for p in pool],
            },
        )
        assert gen.status_code == 200
        paper_id = gen.json()["paper_id"]
        first_q_stem = gen.json()["questions"][0]["prompt"]

        assert (
            client.post(
                "/api/v1/papers/watermark",
                headers=_auth_header(setter_token),
                json={"paper_id": paper_id, "centre_ids": ["C-01"]},
            ).status_code
            == 200
        )

        # Dual-Boss unlock + Split Storage split -> combine -> verify
        b1 = client.post(
            "/api/v1/security/firewall/unlock",
            headers={**_auth_header(admin_token), "x-api-key": "db_key_persist_1"},
            json={"encrypted_code": f"ENC_B1_{boss1_hex}"},
        )
        assert b1.status_code == 200
        b2 = client.post(
            "/api/v1/security/firewall/unlock",
            headers={**_auth_header(admin_token), "x-api-key": "db_key_persist_1"},
            json={"encrypted_code": f"ENC_B2_{boss2_hex}"},
        )
        assert b2.status_code == 200
        fw_sid = b2.json()["firewall_session_id"]

        split_r = client.post(
            "/api/v1/security/split-storage/split",
            headers={**_auth_header(setter_token), "x-split-key": "split_key_persist_1"},
            json={"firewall_session_id": fw_sid, "paper_id": paper_id, "decoy_count": 1},
        )
        assert split_r.status_code == 201
        comb_r = client.post(
            "/api/v1/security/split-storage/combine",
            headers={**_auth_header(admin_token), "x-combine-key": "comb_key_persist_1"},
            json={"firewall_session_id": fw_sid, "paper_id": paper_id},
        )
        assert comb_r.status_code == 200
        ver_shards = client.post(
            "/api/v1/security/split-storage/verify",
            headers={**_auth_header(admin_token), "x-verify-key": "ver_key_persist_1"},
            json={"firewall_session_id": fw_sid, "bundle_id": comb_r.json()["bundle_id"]},
        )
        assert ver_shards.status_code == 200
        assert ver_shards.json()["verified_pages_count"] == 90
        assert ver_shards.json()["answer_key_included"] is False

        # Schedule exam, seal, 3-of-5 approve, release
        assert (
            client.post(
                "/api/v1/admin/exams",
                headers=_auth_header(admin_token),
                json={
                    "exam_id": "EXAM-E2E-1",
                    "title": "Combined Science Assessment",
                    "subject_code": "SCI101",
                    "scheduled_start_utc": (now - timedelta(minutes=10)).isoformat(),
                    "scheduled_end_utc": (now + timedelta(minutes=90)).isoformat(),
                    "required_trustee_quorum": 3,
                    "paper_id": paper_id,
                    "assigned_centre_ids": ["C-01"],
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/security/seal",
                headers=_auth_header(setter_token),
                json={"paper_id": paper_id, "exam_id": "EXAM-E2E-1", "quorum_threshold": 3, "total_trustees": 5},
            ).status_code
            == 200
        )
        for tt in trustee_tokens:
            assert (
                client.post(
                    "/api/v1/security/approve",
                    headers=_auth_header(tt),
                    json={"paper_id": paper_id, "exam_id": "EXAM-E2E-1", "approved": True},
                ).status_code
                == 200
            )
        assert (
            client.post(
                f"/api/v1/security/release/{paper_id}",
                headers=_auth_header(trustee_tokens[0]),
            ).status_code
            == 200
        )

        # Issue offline bundle and redeem nonce-before-restart
        bnd = client.post(
            "/api/v1/offline/bundle",
            headers=_auth_header(centre_token),
            json={"paper_id": paper_id, "exam_id": "EXAM-E2E-1", "centre_id": "C-01"},
        )
        assert bnd.status_code == 200
        manifest = bnd.json()
        assert (
            client.post(
                "/api/v1/offline/verify",
                headers=_auth_header(centre_token),
                json={
                    "bundle_id": manifest["bundle_id"],
                    "centre_id": "C-01",
                    "signed_payload_b64": manifest["signed_payload_b64"],
                    "challenge_nonce": "nonce-before-restart",
                    "signature_b64": manifest["signature_b64"],
                },
            ).json()["valid"]
            is True
        )

    # Verify sensitive namespaces are encrypted at rest inside SQLite file
    raw_conn = sqlite3.connect(str(db_file))
    rows = raw_conn.execute(
        "SELECT namespace, encrypted, payload FROM kv_state WHERE namespace IN ('users', 'answer_keys', 'vault_paper_keys')"
    ).fetchall()
    raw_conn.close()
    assert len(rows) > 0
    for _ns, enc_flag, payload in rows:
        assert enc_flag == 1
        assert "SUPER_SECRET_RATIONALE" not in payload
        assert "AdminStrong123!" not in payload

    # Simulate COMPLETE process/memory wipe (in-memory dicts cleared WITHOUT deleting DB)
    get_auth_store()._users_by_uid.clear()
    get_auth_store()._uid_by_email.clear()
    get_auth_store()._revoked_jti.clear()
    get_auth_store()._audit_logs.clear()
    get_api_key_store()._keys_by_id.clear()
    get_paper_repository()._generated_papers.clear()
    get_paper_repository()._answer_keys.clear()
    get_watermark_store()._variants.clear()
    get_key_vault()._paper_keys.clear()
    get_security_audit_logger()._events.clear()
    get_trustee_quorum_manager()._records.clear()
    get_dual_boss_firewall()._sessions.clear()
    get_split_storage_engine()._node_shards.clear()
    get_offline_bundle_store()._bundles.clear()
    get_offline_bundle_store()._verdicts.clear()
    get_exam_lifecycle_store()._exams.clear()
    get_fingerprint_registry()._by_hash.clear()
    get_fingerprint_registry()._records.clear()

    # Re-initialize application stores from SQLite database
    with TestClient(app) as restarted_client:
        # Revoked session stays rejected
        assert (
            restarted_client.get("/api/v1/auth/me", headers=_auth_header(revoked_token)).status_code
            == 401
        )
        # Existing user session & setter credentials survive restart
        assert restarted_client.get("/api/v1/auth/me", headers=_auth_header(centre_token)).status_code == 200
        # Centre downloads released student-safe paper AFTER restart (zero answer keys)
        dl = restarted_client.get(
            f"/api/v1/offline/papers/{paper_id}/download",
            headers=_auth_header(centre_token),
        )
        assert dl.status_code == 200
        assert dl.json()["answer_key_included"] is False
        assert "SUPER_SECRET_RATIONALE" not in json.dumps(dl.json())
        # Original setter still accesses confidential answer keys, centre stays blocked (403)
        assert (
            restarted_client.get(
                f"/api/v1/papers/{paper_id}/answer-key",
                headers=_auth_header(setter_token),
            ).status_code
            == 200
        )
        assert (
            restarted_client.get(
                f"/api/v1/papers/{paper_id}/answer-key",
                headers=_auth_header(centre_token),
            ).status_code
            == 403
        )
        # Replaying pre-restart offline nonce STILL rejected cleanly; fresh nonce verifies against persisted authority Ed25519 key!
        replay_after = restarted_client.post(
            "/api/v1/offline/verify",
            headers=_auth_header(centre_token),
            json={
                "bundle_id": manifest["bundle_id"],
                "centre_id": "C-01",
                "signed_payload_b64": manifest["signed_payload_b64"],
                "challenge_nonce": "nonce-before-restart",
                "signature_b64": manifest["signature_b64"],
            },
        )
        assert replay_after.json()["verification_result"] == "REJECTED_REPLAY"

        fresh_after = restarted_client.post(
            "/api/v1/offline/verify",
            headers=_auth_header(centre_token),
            json={
                "bundle_id": manifest["bundle_id"],
                "centre_id": "C-01",
                "signed_payload_b64": manifest["signed_payload_b64"],
                "challenge_nonce": "nonce-after-restart",
                "signature_b64": manifest["signature_b64"],
            },
        )
        assert fresh_after.json()["valid"] is True

        # Investigation team traces watermarked leaked question stem persisted across restart
        leaked = watermark_text(first_q_stem, "C-01")
        scan = restarted_client.post(
            "/api/v1/ai-leak/scan",
            headers=_auth_header(inv_token),
            json={"exam_id": "EXAM-E2E-1", "document_name": "leaked_post_restart.txt", "suspected_text": leaked},
        )
        assert scan.status_code == 200
        assert scan.json()["leak_detected"] is True
        assert scan.json()["matches"][0]["centre_id"] == "C-01"

        # Tamper-evident hash chain remains unbroken across restart
        assert get_security_audit_logger().verify_chain() is True


def test_auth_login_and_register_rate_limiting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "rl.db"))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("AUTH_RATE_LIMIT_WINDOW_SECONDS", "60")
    get_settings.cache_clear()
    get_auth_rate_limiter().reset_for_tests()

    with TestClient(app) as client:
        for _ in range(3):
            resp = client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@ghostpaper.edu", "password": "BadPassword1"},
            )
            assert resp.status_code == 401

        blocked = client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@ghostpaper.edu", "password": "BadPassword1"},
        )
        assert blocked.status_code == 429
