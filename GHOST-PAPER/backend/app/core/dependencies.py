from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timezone

from fastapi import Cookie, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.core.api_keys import ApiKeyRecord, ApiKeyScope, get_api_key_store
from app.core.config import Settings, get_settings
from app.core.firebase_client import verify_firebase_token
from app.core.roles import UserRole
from app.core.session_auth import SESSION_COOKIE_NAME, get_auth_store

bearer_scheme = HTTPBearer(auto_error=False)


class AuthenticatedUser(BaseModel):
    """Verified identity extracted from a server-verified Firebase ID token or backend session."""

    uid: str
    email: str | None = None
    role: UserRole
    centre_id: str | None = None
    admin_slot: int | None = None
    expires_at_utc: datetime | None = None


def extract_raw_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> str | None:
    if credentials and credentials.credentials:
        return credentials.credentials
    if session_cookie:
        return session_cookie
    return None


def get_current_user(
    raw_token: str | None = Depends(extract_raw_token),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """Validate Bearer/cookie token and enforce a valid CIPHERVAULT role claim."""
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Backend-issued HMAC session tokens contain exactly one '.' separator (body_b64.sig_b64).
    if raw_token.count(".") == 1:
        try:
            stored, expires_at = get_auth_store().verify_session_token_with_expiry(
                raw_token, settings
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        return AuthenticatedUser(
            uid=stored.uid,
            email=stored.email,
            role=stored.role,
            centre_id=stored.centre_id,
            admin_slot=stored.admin_slot,
            expires_at_utc=expires_at,
        )

    # Otherwise verify as a Firebase ID token (3-part JWT or opaque test string).
    try:
        decoded = verify_firebase_token(raw_token)
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    # Enforce strict 10-minute (600s) session age ceiling when Firebase auth_time claim is present
    auth_time = decoded.get("auth_time")
    if isinstance(auth_time, (int, float)) and (time.time() - float(auth_time)) > 600:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired (10-minute maximum exceeded)",
            headers={"WWW-Authenticate": "Bearer"},
        )

    uid = decoded.get("uid") or decoded.get("sub")
    if not uid or not isinstance(uid, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject identifier",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_role = decoded.get("role")
    try:
        role = UserRole(raw_role)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User lacks a valid CIPHERVAULT role claim",
        ) from exc

    exp_claim = decoded.get("exp")
    expires_at: datetime | None = None
    if isinstance(exp_claim, (int, float)):
        expires_at = datetime.fromtimestamp(float(exp_claim), tz=timezone.utc)
        if isinstance(auth_time, (int, float)):
            capped = datetime.fromtimestamp(float(auth_time) + 600, tz=timezone.utc)
            if capped < expires_at:
                expires_at = capped

    centre_id = decoded.get("centre_id")
    return AuthenticatedUser(
        uid=uid,
        email=decoded.get("email"),
        role=role,
        centre_id=centre_id if isinstance(centre_id, str) and centre_id.strip() else None,
        expires_at_utc=expires_at,
    )


def require_roles(*allowed_roles: UserRole) -> Callable[[AuthenticatedUser], AuthenticatedUser]:
    """Dependency factory enforcing fail-closed server-side role authorization."""

    def _dependency(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role.value}' is not authorized for this operation",
            )
        return user

    return _dependency


def enforce_centre_scope(actor: AuthenticatedUser, requested_centre_id: str) -> None:
    """Ensure examination_centre accounts can only act for their bound centre_id."""
    if actor.role == UserRole.EXAMINATION_CENTRE:
        if not actor.centre_id or actor.centre_id != requested_centre_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Examination centre account is not authorized for this centre_id",
            )


def require_api_key(
    scope: ApiKeyScope,
    header_names: tuple[str, ...] = ("x-api-key",),
) -> Callable[[Request], ApiKeyRecord]:
    """Dependency factory enforcing Member 3 stage API-key authentication."""

    def _dependency(request: Request) -> ApiKeyRecord:
        provided: str | None = None
        for header in header_names:
            val = request.headers.get(header)
            if val and val.strip():
                provided = val.strip()
                break

        if not provided:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Missing required {scope} API key header",
            )

        record = get_api_key_store().verify_key(provided, scope=scope)
        if record is None:
            get_auth_store().record_audit(
                actor_uid="api_key_client",
                actor_role=UserRole.SUPER_ADMIN,
                action="API_KEY_REJECTED",
                resource_id=scope,
                outcome="denied",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Invalid or revoked {scope} API key",
            )

        get_auth_store().record_audit(
            actor_uid=record.key_id,
            actor_role=UserRole.SUPER_ADMIN,
            action="API_KEY_VERIFIED",
            resource_id=f"{scope}:{record.key_id}",
            outcome="allowed",
        )
        return record

    return _dependency
