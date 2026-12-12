"""Read-only configuration verification returning status codes only (never exposing values)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from app.core.config import Settings
from app.core.firebase_client import get_firebase_status
from app.core.session_auth import is_valid_scrypt_hash

ConfigState = Literal[
    "CONFIGURED",
    "NOT CONFIGURED",
    "INVALID",
    "CONNECTION FAILED",
    "NOT REQUIRED",
]

_BOSS_1_RE = re.compile(r"^ENC_B1_[0-9a-fA-F]{64}$")
_BOSS_2_RE = re.compile(r"^ENC_B2_[0-9a-fA-F]{64}$")


def _is_non_placeholder(val: str | None) -> bool:
    if not val or not val.strip():
        return False
    lowered = val.strip().lower()
    return (
        "your-" not in lowered
        and "placeholder" not in lowered
        and "replace_with" not in lowered
    )


def evaluate_security_configuration(settings: Settings) -> dict[str, ConfigState]:
    """Evaluate required Prompt 3 integrations without ever revealing secret values."""
    statuses: dict[str, ConfigState] = {}

    for env_key, attr in (
        ("DUAL_BOSS_API_KEY", "dual_boss_api_key"),
        ("SPLIT_STORE_API_KEY", "split_store_api_key"),
        ("COMBINE_API_KEY", "combine_api_key"),
        ("VERIFY_API_KEY", "verify_api_key"),
        ("SESSION_SECRET", "session_secret"),
        ("MASTER_KEK_SECRET", "master_kek_secret"),
    ):
        raw = getattr(settings, attr, None)
        statuses[env_key] = "CONFIGURED" if _is_non_placeholder(raw) else "NOT CONFIGURED"

    b1 = (settings.boss_1_code or "").strip()
    b2 = (settings.boss_2_code or "").strip()
    statuses["BOSS_1_CODE"] = (
        "NOT CONFIGURED" if not b1 else ("CONFIGURED" if _BOSS_1_RE.match(b1) else "INVALID")
    )
    statuses["BOSS_2_CODE"] = (
        "NOT CONFIGURED"
        if not b2
        else ("CONFIGURED" if (_BOSS_2_RE.match(b2) and b2 != b1) else "INVALID")
    )

    forbidden_admin_secrets = {v for v in (b1, b2) if v}

    sa1_email = _is_non_placeholder(settings.super_admin_1_email or settings.bootstrap_admin_email)
    sa1_pass = _is_non_placeholder(settings.super_admin_1_password or settings.bootstrap_admin_password)
    sa1_code = (settings.super_admin_1_code or "").strip()
    sa1_hash = (settings.super_admin_1_code_hash or "").strip()
    statuses["SUPER_ADMIN_1_ACCOUNT"] = "CONFIGURED" if (sa1_email and sa1_pass) else "NOT CONFIGURED"
    if not sa1_code and not sa1_hash:
        statuses["SUPER_ADMIN_1_CODE"] = "NOT CONFIGURED"
    elif (sa1_code and sa1_code in forbidden_admin_secrets) or (
        sa1_hash and sa1_hash in forbidden_admin_secrets
    ):
        # Admin auth codes must never equal Dual-Boss cryptographic shares
        statuses["SUPER_ADMIN_1_CODE"] = "INVALID"
    elif sa1_hash:
        statuses["SUPER_ADMIN_1_CODE"] = "CONFIGURED" if is_valid_scrypt_hash(sa1_hash) else "INVALID"
    elif settings.is_production:
        # Production requires salted scrypt hashes rather than plaintext SUPER_ADMIN_*_CODE
        statuses["SUPER_ADMIN_1_CODE"] = "INVALID"
    else:
        statuses["SUPER_ADMIN_1_CODE"] = "CONFIGURED"

    sa2_email = _is_non_placeholder(settings.super_admin_2_email)
    sa2_pass = _is_non_placeholder(settings.super_admin_2_password)
    sa2_code = (settings.super_admin_2_code or "").strip()
    sa2_hash = (settings.super_admin_2_code_hash or "").strip()
    statuses["SUPER_ADMIN_2_ACCOUNT"] = "CONFIGURED" if (sa2_email and sa2_pass) else "NOT CONFIGURED"
    if not sa2_code and not sa2_hash:
        statuses["SUPER_ADMIN_2_CODE"] = "NOT CONFIGURED"
    elif (
        (sa2_code and (sa2_code in forbidden_admin_secrets or (sa1_code and sa2_code == sa1_code)))
        or (sa2_hash and (sa2_hash in forbidden_admin_secrets or (sa1_hash and sa2_hash == sa1_hash)))
    ):
        statuses["SUPER_ADMIN_2_CODE"] = "INVALID"
    elif sa2_hash:
        statuses["SUPER_ADMIN_2_CODE"] = "CONFIGURED" if is_valid_scrypt_hash(sa2_hash) else "INVALID"
    elif settings.is_production:
        statuses["SUPER_ADMIN_2_CODE"] = "INVALID"
    else:
        statuses["SUPER_ADMIN_2_CODE"] = "CONFIGURED"

    if _is_non_placeholder(settings.firebase_project_id):
        statuses["FIREBASE_PROJECT_ID"] = "CONFIGURED"
    else:
        statuses["FIREBASE_PROJECT_ID"] = "NOT CONFIGURED"

    cred_path = (settings.firebase_credentials_path or "").strip()
    if not cred_path:
        statuses["FIREBASE_CREDENTIALS_PATH"] = "NOT CONFIGURED"
    elif Path(cred_path).is_file():
        fb = get_firebase_status()
        statuses["FIREBASE_CREDENTIALS_PATH"] = (
            "CONFIGURED" if fb.initialized or settings.is_firebase_configured else "CONNECTION FAILED"
        )
    else:
        statuses["FIREBASE_CREDENTIALS_PATH"] = "INVALID"

    statuses["FIREBASE_ADMIN_SDK"] = (
        "CONFIGURED" if get_firebase_status().initialized else "NOT CONFIGURED"
    )
    if _is_non_placeholder(settings.hf_token):
        statuses["HF_TOKEN"] = "CONFIGURED"
    elif not settings.enable_ml_model_download:
        statuses["HF_TOKEN"] = "NOT REQUIRED"
    else:
        statuses["HF_TOKEN"] = "NOT REQUIRED"

    return statuses


_PRODUCTION_REQUIRED_KEYS: tuple[str, ...] = (
    "DUAL_BOSS_API_KEY",
    "SPLIT_STORE_API_KEY",
    "COMBINE_API_KEY",
    "VERIFY_API_KEY",
    "SESSION_SECRET",
    "MASTER_KEK_SECRET",
    "BOSS_1_CODE",
    "BOSS_2_CODE",
    "SUPER_ADMIN_1_ACCOUNT",
    "SUPER_ADMIN_1_CODE",
    "SUPER_ADMIN_2_ACCOUNT",
    "SUPER_ADMIN_2_CODE",
)


def validate_production_security(settings: Settings) -> list[str]:
    """Return failing security variable names when settings.is_production is enabled (empty when valid)."""
    statuses = evaluate_security_configuration(settings)
    failures = [
        key for key in _PRODUCTION_REQUIRED_KEYS if statuses.get(key) != "CONFIGURED"
    ]
    if not settings.cors_origins:
        failures.append("ALLOWED_ORIGINS")
    return failures
