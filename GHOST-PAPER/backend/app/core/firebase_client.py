from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import firebase_admin
from firebase_admin import auth as firebase_auth
from firebase_admin import credentials, firestore

from app.core.config import Settings

logger = logging.getLogger("ghost_paper.firebase")


@dataclass(frozen=True)
class FirebaseStatus:
    configured: bool
    initialized: bool
    detail: str


_status = FirebaseStatus(
    configured=False,
    initialized=False,
    detail="Firebase Admin not initialized",
)


def init_firebase(settings: Settings) -> FirebaseStatus:
    """Initialize Firebase Admin SDK only when valid non-placeholder config is provided."""
    global _status

    if firebase_admin._apps:
        _status = FirebaseStatus(
            configured=settings.is_firebase_configured,
            initialized=True,
            detail="Firebase Admin initialized",
        )
        return _status

    if not settings.is_firebase_configured:
        _status = FirebaseStatus(
            configured=False,
            initialized=False,
            detail="Firebase configuration placeholders not set",
        )
        return _status

    cred: credentials.Base | None = None
    if settings.firebase_credentials_path:
        cred_path = Path(settings.firebase_credentials_path)
        if not cred_path.is_file():
            _status = FirebaseStatus(
                configured=True,
                initialized=False,
                detail="Configured FIREBASE_CREDENTIALS_PATH file not found",
            )
            return _status
        cred = credentials.Certificate(str(cred_path))

    options: dict[str, Any] = {}
    if settings.firebase_project_id:
        options["projectId"] = settings.firebase_project_id

    firebase_admin.initialize_app(credential=cred, options=options or None)
    _status = FirebaseStatus(
        configured=True,
        initialized=True,
        detail="Firebase Admin initialized",
    )
    return _status


def get_firebase_status() -> FirebaseStatus:
    return _status


def verify_firebase_token(id_token: str) -> dict[str, Any]:
    """Verify a Firebase ID token and check revocation status."""
    if not firebase_admin._apps:
        raise RuntimeError("Firebase Admin SDK is not initialized")
    return firebase_auth.verify_id_token(id_token, check_revoked=True)


def get_firestore_client() -> Any:
    """Return Cloud Firestore client when Firebase Admin SDK is initialized."""
    if not firebase_admin._apps:
        raise RuntimeError("Firebase Admin SDK is not initialized")
    return firestore.client()


def get_firebase_user(uid: str) -> Any | None:
    """Look up a Firebase Auth user by UID; returns None if missing or credentials lack Admin IAM."""
    if not firebase_admin._apps:
        return None
    try:
        return firebase_auth.get_user(uid)
    except firebase_auth.UserNotFoundError:
        return None
    except Exception as exc:
        logger.warning("Firebase get_user skipped (%s)", exc.__class__.__name__)
        return None


def reset_firebase_for_tests() -> None:
    """Clear Firebase Admin app registry cleanly between isolated unit tests."""
    global _status
    for app_instance in list(firebase_admin._apps.values()):
        try:
            firebase_admin.delete_app(app_instance)
        except Exception:
            pass
    _status = FirebaseStatus(
        configured=False,
        initialized=False,
        detail="Firebase Admin not initialized",
    )


def set_firebase_user_claims(uid: str, role: str, centre_id: str | None = None) -> None:
    """Set authoritative role claims on Firebase Auth user and revoke stale refresh tokens."""
    if not firebase_admin._apps:
        raise RuntimeError("Firebase Admin SDK is not initialized")
    claims: dict[str, Any] = {"role": role}
    if centre_id:
        claims["centre_id"] = centre_id
    firebase_auth.set_custom_user_claims(uid, claims)
    firebase_auth.revoke_refresh_tokens(uid)


def revoke_firebase_user_tokens(uid: str) -> None:
    """Revoke refresh tokens for a signed-out Firebase user."""
    if not firebase_admin._apps:
        return
    firebase_auth.revoke_refresh_tokens(uid)


def sync_bootstrap_admin_claims(email: str | None) -> bool:
    """Ensure BOOTSTRAP_ADMIN_EMAIL holds super_admin custom claim in Firebase Auth when present."""
    if not firebase_admin._apps or not email or not email.strip():
        return False
    try:
        user = firebase_auth.get_user_by_email(email.strip().lower())
    except firebase_auth.UserNotFoundError:
        return False
    except Exception as exc:
        logger.warning("Skipping Firebase bootstrap admin claim sync: %s", exc.__class__.__name__)
        return False

    existing = dict(user.custom_claims or {})
    if existing.get("role") == "super_admin":
        return False
    set_firebase_user_claims(user.uid, "super_admin", None)
    return True
