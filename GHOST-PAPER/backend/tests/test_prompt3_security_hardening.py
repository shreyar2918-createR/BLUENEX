from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient

from app.core.api_keys import get_api_key_store
from app.core.config import Settings, get_settings
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.core.security_status import evaluate_security_configuration
from app.core.session_auth import get_auth_store, hash_password
from app.main import app
from app.modules.security.aes_gcm import (
    decrypt_aes_gcm,
    derive_session_crypto_material,
    encrypt_aes_gcm,
    reconstruct_master_key,
    verify_authentic_shard,
)
from app.modules.security.key_vault import combine_shares, split_secret


def test_salted_scrypt_super_admin_code_separated_from_dual_boss_keys(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    sa1_auth_code = "AuthOnlyCodeOne#2026"
    sa2_auth_code = "AuthOnlyCodeTwo#2026"
    boss1_crypto_share = "ENC_B1_" + "aa" * 32
    boss2_crypto_share = "ENC_B2_" + "55" * 32

    monkeypatch.setenv("SUPER_ADMIN_1_EMAIL", "sa1@institution.edu")
    monkeypatch.setenv("SUPER_ADMIN_1_PASSWORD", "SaOnePassword123!")
    monkeypatch.setenv("SUPER_ADMIN_1_CODE_HASH", hash_password(sa1_auth_code))
    monkeypatch.setenv("SUPER_ADMIN_2_EMAIL", "sa2@institution.edu")
    monkeypatch.setenv("SUPER_ADMIN_2_PASSWORD", "SaTwoPassword123!")
    monkeypatch.setenv("SUPER_ADMIN_2_CODE_HASH", hash_password(sa2_auth_code))
    monkeypatch.setenv("BOSS_1_CODE", boss1_crypto_share)
    monkeypatch.setenv("BOSS_2_CODE", boss2_crypto_share)
    monkeypatch.setenv("SESSION_SECRET", "prompt3-session-signing-secret")
    monkeypatch.setenv("MASTER_KEK_SECRET", "prompt3-master-kek-secret")
    monkeypatch.setenv("DUAL_BOSS_API_KEY", "ak_dualboss_prompt3_check")
    monkeypatch.setenv("SPLIT_STORE_API_KEY", "ak_splitstore_prompt3_check")
    monkeypatch.setenv("COMBINE_API_KEY", "ak_combine_prompt3_check")
    monkeypatch.setenv("VERIFY_API_KEY", "ak_verify_prompt3_check")

    get_settings.cache_clear()
    settings = get_settings()
    get_auth_store().reset_for_tests()
    get_auth_store().bootstrap_from_settings(settings)

    # 1. Dual-Boss crypto share is rejected as a Super Admin authentication code
    rejected_boss_as_auth = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "sa1@institution.edu",
            "password": "SaOnePassword123!",
            "admin_code": boss1_crypto_share,
        },
    )
    assert rejected_boss_as_auth.status_code == 401

    # 2. Stored user holds only salted scrypt hash, never raw code or crypto share
    stored_sa1 = next(u for u in get_auth_store().list_users() if u.email == "sa1@institution.edu")
    assert stored_sa1.admin_code_hash and ":" in stored_sa1.admin_code_hash
    assert sa1_auth_code not in stored_sa1.admin_code_hash

    # 3. Valid salted scrypt authentication succeeds and status endpoint hides secrets
    ok_sa1 = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "sa1@institution.edu",
            "password": "SaOnePassword123!",
            "admin_code": sa1_auth_code,
        },
    )
    assert ok_sa1.status_code == 200
    sa1_token = ok_sa1.json()["access_token"]

    status_resp = client.get(
        "/api/v1/admin/security-status",
        headers={"Authorization": f"Bearer {sa1_token}"},
    )
    assert status_resp.status_code == 200
    status_body = status_resp.json()
    assert status_body["SUPER_ADMIN_1_CODE"] == "CONFIGURED"
    assert status_body["SUPER_ADMIN_2_CODE"] == "CONFIGURED"
    assert status_body["BOSS_1_CODE"] == "CONFIGURED"
    assert status_body["BOSS_2_CODE"] == "CONFIGURED"
    assert status_body["DUAL_BOSS_API_KEY"] == "CONFIGURED"
    assert status_body["MASTER_KEK_SECRET"] == "CONFIGURED"
    dumped = json.dumps(status_body)
    assert sa1_auth_code not in dumped
    assert boss1_crypto_share not in dumped
    assert "prompt3-master-kek-secret" not in dumped


def test_real_cryptographic_primitives_and_tamper_rejection() -> None:
    # Real Dual-Boss XOR 256-bit key reconstruction -> HKDF -> HMAC -> Ed25519 -> AES-256-GCM
    master = reconstruct_master_key("ENC_B1_" + "11" * 32, "ENC_B2_" + "22" * 32)
    assert len(master) == 32
    mat = derive_session_crypto_material(master, "PAPER-CRYPTO-1")

    plaintext = b"Confidential question paper page bytes"
    aad = b"PAPER-CRYPTO-1|shard0"
    nonce_b64, ct_b64 = encrypt_aes_gcm(mat.encryption_key, plaintext, aad)
    assert decrypt_aes_gcm(mat.encryption_key, nonce_b64, ct_b64, aad) == plaintext

    # Modified ciphertext must fail AEAD tag check
    tampered_ct = bytearray(base64.b64decode(ct_b64))
    tampered_ct[0] ^= 0x01
    with pytest.raises(Exception):
        decrypt_aes_gcm(mat.encryption_key, nonce_b64, base64.b64encode(bytes(tampered_ct)).decode(), aad)

    # Shamir 3-of-5 recovery and wrong-threshold rejection
    shares = split_secret(master, threshold=3, num_shares=5)
    assert combine_shares(shares[:3]) == master
    assert combine_shares([shares[0], shares[2], shares[4]]) == master
    assert combine_shares(shares[:2]) != master

    # Duplicate/wrong Shamir index fails
    with pytest.raises(ValueError):
        combine_shares([shares[0], shares[0], shares[1]])

    # Tampered Ed25519 signature rejected
    sig = mat.ed25519_private_key.sign(plaintext)
    mat.ed25519_public_key.verify(sig, plaintext)
    with pytest.raises(InvalidSignature):
        mat.ed25519_public_key.verify(sig, plaintext + b"!")


def test_security_status_flags_invalid_boss_share_and_code_reuse() -> None:
    bad_settings = Settings(
        boss_1_code="short_invalid_code",
        boss_2_code="ENC_B2_" + "ff" * 32,
        super_admin_1_email="a1@edu",
        super_admin_1_password="StrongPassword123!",
        super_admin_1_code="short_invalid_code",  # forbidden reuse of BOSS_1_CODE
        firebase_credentials_path="nonexistent_file_path_for_test.json",
    )
    report = evaluate_security_configuration(bad_settings)
    assert report["BOSS_1_CODE"] == "INVALID"
    assert report["BOSS_2_CODE"] == "CONFIGURED"
    assert report["SUPER_ADMIN_1_CODE"] == "INVALID"
    assert report["FIREBASE_CREDENTIALS_PATH"] == "INVALID"


def test_config_anchors_env_file_and_rejects_boss_code_as_admin_code(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    from app.core.config import BACKEND_ROOT_DIR

    assert Settings.model_config.get("env_file") is not None
    assert BACKEND_ROOT_DIR.name == "backend"

    boss1_crypto_share = "ENC_B1_" + "aa" * 32
    sa1_raw_non_colon_code = "ADM_S1_" + "cc" * 32
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("SUPER_ADMIN_1_EMAIL", "sa1dev@institution.edu")
    monkeypatch.setenv("SUPER_ADMIN_1_PASSWORD", "SaOnePassword123!")
    monkeypatch.setenv("SUPER_ADMIN_1_CODE_HASH", sa1_raw_non_colon_code)
    monkeypatch.setenv("BOSS_1_CODE", boss1_crypto_share)
    monkeypatch.setenv("SESSION_SECRET", "dev-session-secret-check")
    get_settings.cache_clear()
    settings = get_settings()
    get_auth_store().reset_for_tests()
    get_auth_store().bootstrap_from_settings(settings)

    # Dual-Boss key share is strictly forbidden as admin code even if present
    assert (
        client.post(
            "/api/v1/auth/super-admin/login",
            json={
                "email": "sa1dev@institution.edu",
                "password": "SaOnePassword123!",
                "admin_code": boss1_crypto_share,
            },
        ).status_code
        == 401
    )

    ok_resp = client.post(
        "/api/v1/auth/super-admin/login",
        json={
            "email": "sa1dev@institution.edu",
            "password": "SaOnePassword123!",
            "admin_code": sa1_raw_non_colon_code,
        },
    )
    assert ok_resp.status_code == 200
    monkeypatch.chdir(tmp_path)
    assert Settings(app_env="development").app_env == "development"


def test_production_mode_rejects_missing_or_invalid_security_configuration() -> None:
    from app.core.security_status import validate_production_security
    from app.core.session_auth import is_valid_scrypt_hash

    assert is_valid_scrypt_hash("not:hex") is False
    assert is_valid_scrypt_hash("aa" * 16 + ":" + "bb" * 32) is False  # digest < 128 hex
    assert is_valid_scrypt_hash(hash_password("ValidSecret#1")) is True

    # Non-salted raw 71-char code under SUPER_ADMIN_*_CODE_HASH MUST be rejected in production
    prod_bad = Settings(
        app_env="production",
        allowed_origins="https://ciphervault.example.com",
        session_secret="prod-session-secret-0001",
        master_kek_secret="prod-master-kek-secret-0001",
        dual_boss_api_key="ak_db_1",
        split_store_api_key="ak_ss_1",
        combine_api_key="ak_cb_1",
        verify_api_key="ak_vf_1",
        boss_1_code="ENC_B1_" + "11" * 32,
        boss_2_code="ENC_B2_" + "22" * 32,
        super_admin_1_email="sa1@institution.edu",
        super_admin_1_password="StrongPassword123!",
        super_admin_1_code_hash="ADM_S1_" + "33" * 32,  # invalid raw non-scrypt
        super_admin_2_email="sa2@institution.edu",
        super_admin_2_password="StrongPassword123!",
        super_admin_2_code_hash=hash_password("ValidCodeTwo#2026"),
    )
    assert evaluate_security_configuration(prod_bad)["SUPER_ADMIN_1_CODE"] == "INVALID"
    failures = validate_production_security(prod_bad)
    assert "SUPER_ADMIN_1_CODE" in failures
    assert "SUPER_ADMIN_2_CODE" not in failures

    # Valid production configuration with salted scrypt hashes passes completely
    prod_good = prod_bad.model_copy(
        update={"super_admin_1_code_hash": hash_password("ValidCodeOne#2026")}
    )
    assert validate_production_security(prod_good) == []


def test_non_destructive_admin_code_hash_migration_preserves_other_secrets(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MASTER_KEK_SECRET", raising=False)
    from app.core.session_auth import verify_password
    from scripts.migrate_admin_code_hashes import migrate_env_admin_code_hashes

    raw_sa1 = "ADM_S1_" + "aa" * 32
    raw_sa2 = "ADM_S2_" + "bb" * 32
    boss1 = "ENC_B1_" + "11" * 32
    boss2 = "ENC_B2_" + "22" * 32
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "APP_ENV=development",
                "SESSION_SECRET=unchanged_session_secret_value",
                "MASTER_KEK_SECRET=unchanged_master_kek_value",
                "DUAL_BOSS_API_KEY=ak_dualboss_unchanged",
                f"BOSS_1_CODE={boss1}",
                f"BOSS_2_CODE={boss2}",
                "SUPER_ADMIN_1_EMAIL=admin1@institution.edu",
                "SUPER_ADMIN_1_PASSWORD=AdminOnePass!123",
                f"SUPER_ADMIN_1_CODE_HASH={raw_sa1}",
                "SUPER_ADMIN_2_EMAIL=admin2@institution.edu",
                "SUPER_ADMIN_2_PASSWORD=AdminTwoPass!456",
                f"SUPER_ADMIN_2_CODE_HASH={raw_sa2}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Dry-run makes zero disk changes
    dry = migrate_env_admin_code_hashes(
        env_file,
        apply=False,
        db_hashes_by_slot={1: hash_password(raw_sa1), 2: hash_password(raw_sa2)},
    )
    assert [r.action for r in dry] == ["migrated_from_env", "migrated_from_env"]
    assert f"SUPER_ADMIN_1_CODE_HASH={raw_sa1}" in env_file.read_text(encoding="utf-8")

    # Apply upgrades both hashes cleanly while preserving emails, passwords, keys, and Dual-Boss codes
    applied = migrate_env_admin_code_hashes(
        env_file,
        apply=True,
        db_hashes_by_slot={1: hash_password(raw_sa1), 2: hash_password(raw_sa2)},
    )
    assert all(r.status == "CONFIGURED" for r in applied)

    loaded = Settings(_env_file=str(env_file))
    assert loaded.session_secret == "unchanged_session_secret_value"
    assert loaded.master_kek_secret == "unchanged_master_kek_value"
    assert loaded.dual_boss_api_key == "ak_dualboss_unchanged"
    assert loaded.boss_1_code == boss1
    assert loaded.boss_2_code == boss2
    assert loaded.super_admin_1_email == "admin1@institution.edu"
    assert loaded.super_admin_1_password == "AdminOnePass!123"
    assert loaded.super_admin_2_email == "admin2@institution.edu"
    assert loaded.super_admin_2_password == "AdminTwoPass!456"
    assert verify_password(raw_sa1, loaded.super_admin_1_code_hash or "")
    assert verify_password(raw_sa2, loaded.super_admin_2_code_hash or "")

    # Masked-input migration path works if hashes are cleared without modifying other keys
    env_file2 = tmp_path / ".env.masked"
    env_file2.write_text(
        "\n".join(
            [
                f"BOSS_1_CODE={boss1}",
                f"BOSS_2_CODE={boss2}",
                "SUPER_ADMIN_1_CODE_HASH=",
                "SUPER_ADMIN_2_CODE_HASH=",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    answers = iter([raw_sa1, raw_sa2])
    masked_res = migrate_env_admin_code_hashes(
        env_file2,
        apply=True,
        interactive=True,
        secret_prompt=lambda _p: next(answers),
        db_hashes_by_slot={1: hash_password(raw_sa1), 2: hash_password(raw_sa2)},
    )
    assert [r.action for r in masked_res] == [
        "migrated_via_masked_input",
        "migrated_via_masked_input",
    ]
    loaded2 = Settings(_env_file=str(env_file2))
    assert verify_password(raw_sa1, loaded2.super_admin_1_code_hash or "")
    assert verify_password(raw_sa2, loaded2.super_admin_2_code_hash or "")

    # Dual-Boss key reuse in migration is strictly rejected
    env_file2.write_text(f"BOSS_1_CODE={boss1}\nSUPER_ADMIN_1_CODE_HASH=\n", encoding="utf-8")
    with pytest.raises(ValueError, match="distinct from Dual-Boss"):
        migrate_env_admin_code_hashes(
            env_file2,
            apply=True,
            interactive=True,
            secret_prompt=lambda _p: boss1,
        )
