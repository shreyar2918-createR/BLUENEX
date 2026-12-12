from fastapi import APIRouter, Depends, HTTPException, Response, status

from app.contracts.auth_contracts import (
    AuthLoginRequest,
    AuthLogoutResponse,
    AuthRegisterRequest,
    AuthSessionResponse,
    AuthUserPayload,
    PendingRegisterRequest,
    PendingRegisterResponse,
    RegistrationStatusCheckRequest,
    RegistrationStatusCheckResponse,
    SuperAdminLoginRequest,
)
from app.core.api_keys import ApiKeyRecord
from app.core.config import Settings, get_settings
from app.core.dependencies import (
    AuthenticatedUser,
    extract_raw_token,
    get_current_user,
    require_api_key,
)
from app.core.firebase_client import (
    get_firebase_status,
    revoke_firebase_user_tokens,
    verify_firebase_token,
)
from app.core.rate_limit import rate_limit_auth_endpoint
from app.core.session_auth import SESSION_COOKIE_NAME, get_auth_store

router = APIRouter()


def _set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    ttl_minutes = min(max(1, settings.session_ttl_minutes), 10)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.is_production,
        max_age=ttl_minutes * 60,
        path="/",
    )


@router.post("/register", response_model=AuthSessionResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: AuthRegisterRequest,
    response: Response,
    _rate_limit: None = Depends(rate_limit_auth_endpoint),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    store = get_auth_store()
    try:
        user = store.register_user(
            email=payload.email,
            password=payload.password,
            full_name=payload.full_name,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    token, expires_at = store.create_session_token(user, settings)
    _set_session_cookie(response, token, settings)
    return AuthSessionResponse(
        authenticated=True,
        user=AuthUserPayload(
            uid=user.uid,
            email=user.email,
            role=user.role,
            centre_id=user.centre_id,
            active=user.active,
            admin_slot=user.admin_slot,
            approval_status=user.approval_status,  # type: ignore[arg-type]
            expires_at_utc=expires_at,
        ),
        access_token=token,
        expires_at_utc=expires_at,
    )


@router.post("/register-request", response_model=PendingRegisterResponse, status_code=status.HTTP_201_CREATED)
def submit_registration_request(
    payload: PendingRegisterRequest,
    _rate_limit: None = Depends(rate_limit_auth_endpoint),
) -> PendingRegisterResponse:
    from app.core.roles import UserRole

    store = get_auth_store()
    try:
        record = store.submit_pending_registration(
            full_name=payload.full_name,
            email=payload.email,
            password=payload.password,
            requested_role=UserRole(payload.requested_role),
            organization=payload.organization,
            supporting_info=payload.supporting_info,
            centre_id=payload.centre_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    return PendingRegisterResponse(
        request_id=record.request_id,
        uid=record.uid,
        email=record.email,
        full_name=record.full_name,
        requested_role=record.requested_role,
        organization=record.organization,
        approval_status=record.status,  # type: ignore[arg-type]
        authenticated=False,
        message=record.notification_message,
    )


@router.post("/registration-status", response_model=RegistrationStatusCheckResponse)
def check_registration_status(
    payload: RegistrationStatusCheckRequest,
    _rate_limit: None = Depends(rate_limit_auth_endpoint),
) -> RegistrationStatusCheckResponse:
    record = get_auth_store().check_registration_status(payload.email, payload.password)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password for registration status check.",
        )
    approvals_count = sum(1 for d in record.decisions if d.approved)
    return RegistrationStatusCheckResponse(
        request_id=record.request_id,
        email=record.email,
        requested_role=record.requested_role,
        approval_status=record.status,  # type: ignore[arg-type]
        approvals_count=approvals_count,
        rejection_reason=record.rejection_reason,
        notification_message=record.notification_message,
    )


@router.post("/super-admin/login", response_model=AuthSessionResponse)
def super_admin_login(
    payload: SuperAdminLoginRequest,
    response: Response,
    _rate_limit: None = Depends(rate_limit_auth_endpoint),
    prior_token: str | None = Depends(extract_raw_token),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    store = get_auth_store()
    try:
        user = store.authenticate_super_admin(
            payload.email,
            payload.password,
            payload.admin_code,
            settings,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if prior_token and prior_token.count(".") == 1:
        try:
            prior_user = store.verify_session_token(prior_token, settings)
            if prior_user.uid == user.uid:
                store.revoke_session_token(prior_token, settings)
        except ValueError:
            pass

    token, expires_at = store.create_session_token(user, settings)
    _set_session_cookie(response, token, settings)
    return AuthSessionResponse(
        authenticated=True,
        user=AuthUserPayload(
            uid=user.uid,
            email=user.email,
            role=user.role,
            centre_id=user.centre_id,
            active=user.active,
            admin_slot=user.admin_slot,
            approval_status=user.approval_status,  # type: ignore[arg-type]
            expires_at_utc=expires_at,
        ),
        access_token=token,
        expires_at_utc=expires_at,
    )


@router.post("/login", response_model=AuthSessionResponse)
def login(
    payload: AuthLoginRequest,
    response: Response,
    _rate_limit: None = Depends(rate_limit_auth_endpoint),
    prior_token: str | None = Depends(extract_raw_token),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    store = get_auth_store()
    try:
        user = store.authenticate_user_checked(payload.email, payload.password)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if prior_token and prior_token.count(".") == 1:
        try:
            prior_user = store.verify_session_token(prior_token, settings)
            if prior_user.uid == user.uid:
                store.revoke_session_token(prior_token, settings)
        except ValueError:
            pass

    token, expires_at = store.create_session_token(user, settings)
    _set_session_cookie(response, token, settings)
    return AuthSessionResponse(
        authenticated=True,
        user=AuthUserPayload(
            uid=user.uid,
            email=user.email,
            role=user.role,
            centre_id=user.centre_id,
            active=user.active,
            admin_slot=user.admin_slot,
            approval_status=user.approval_status,  # type: ignore[arg-type]
            expires_at_utc=expires_at,
        ),
        access_token=token,
        expires_at_utc=expires_at,
    )


@router.post("/logout", response_model=AuthLogoutResponse)
def logout(
    response: Response,
    raw_token: str | None = Depends(extract_raw_token),
    settings: Settings = Depends(get_settings),
) -> AuthLogoutResponse:
    store = get_auth_store()
    if raw_token and raw_token.count(".") == 1:
        store.revoke_session_token(raw_token, settings)
    elif raw_token and get_firebase_status().initialized:
        try:
            decoded = verify_firebase_token(raw_token)
            uid = decoded.get("uid") or decoded.get("sub")
            if isinstance(uid, str) and uid:
                revoke_firebase_user_tokens(uid)
        except Exception:
            pass
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.is_production,
    )
    return AuthLogoutResponse(authenticated=False, message="Session terminated")


@router.get("/api-key/verify")
def verify_stage_api_key_header(
    record: ApiKeyRecord = Depends(require_api_key("verify", ("x-verify-key", "x-api-key"))),
) -> dict[str, object]:
    """Validate a Member 3 stage API key without exposing raw secrets."""
    return {
        "valid": True,
        "key_id": record.key_id,
        "scope": record.scope,
        "key_prefix": record.key_prefix,
    }


@router.get("/me", response_model=AuthUserPayload)
def get_me(user: AuthenticatedUser = Depends(get_current_user)) -> AuthUserPayload:
    store = get_auth_store()
    stored = store.get_user(user.uid)
    if stored is None:
        stored = store.upsert_external_user(
            uid=user.uid,
            email=user.email or "",
            role=user.role,
            centre_id=user.centre_id,
        )
    return AuthUserPayload(
        uid=user.uid,
        email=user.email or "",
        role=user.role,
        centre_id=user.centre_id,
        active=stored.active,
        admin_slot=user.admin_slot or stored.admin_slot,
        approval_status=stored.approval_status,  # type: ignore[arg-type]
        expires_at_utc=user.expires_at_utc,
    )
