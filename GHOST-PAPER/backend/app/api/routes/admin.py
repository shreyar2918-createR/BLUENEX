from fastapi import APIRouter, Depends, HTTPException, status

from app.contracts.admin_contracts import (
    AdminDecisionRecord,
    ApiKeyMetadataResponse,
    ApiKeyRevokeResponse,
    ApiKeyRotateRequest,
    ApiKeyRotateResponse,
    AuditLogEntry,
    DualAdminDecisionRequest,
    ExamAssignCentresRequest,
    ExamCreateRequest,
    ExamStatusResponse,
    ExamStatusUpdateRequest,
    RegistrationApprovalItem,
    UserProfileResponse,
    UserRoleAssignRequest,
)
from app.core.api_keys import get_api_key_store
from app.core.config import Settings, get_settings
from app.core.dependencies import AuthenticatedUser, require_roles
from app.core.firebase_client import (
    get_firebase_status,
    get_firebase_user,
    set_firebase_user_claims,
)
from app.core.roles import UserRole
from app.core.security_status import evaluate_security_configuration
from app.core.session_auth import get_auth_store
from app.modules.offline.exam_lifecycle import ExamLifecycleRecord, get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository

router = APIRouter()


def _to_exam_response(record: ExamLifecycleRecord) -> ExamStatusResponse:
    return ExamStatusResponse(
        exam_id=record.exam_id,
        title=record.title,
        subject_code=record.subject_code,
        status=record.status,
        scheduled_start_utc=record.scheduled_start_utc,
        scheduled_end_utc=record.scheduled_end_utc,
        required_trustee_quorum=record.required_trustee_quorum,
        paper_id=record.paper_id,
        assigned_centre_ids=record.assigned_centre_ids,
        release_delay_seconds=record.release_delay_seconds,
    )


@router.get("/users", response_model=list[UserProfileResponse])
def list_users(
    _actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> list[UserProfileResponse]:
    return [
        UserProfileResponse(
            uid=u.uid,
            email=u.email,
            role=u.role,
            centre_id=u.centre_id,
            active=u.active,
            admin_slot=u.admin_slot,
            approval_status=u.approval_status,  # type: ignore[arg-type]
            full_name=u.full_name,
            organization=u.organization,
        )
        for u in get_auth_store().list_users()
    ]


@router.get("/registrations", response_model=list[RegistrationApprovalItem])
def list_registration_requests(
    _actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> list[RegistrationApprovalItem]:
    records = get_auth_store().list_registrations()
    return [
        RegistrationApprovalItem(
            request_id=r.request_id,
            uid=r.uid,
            email=r.email,
            full_name=r.full_name,
            requested_role=r.requested_role,
            organization=r.organization,
            supporting_info=r.supporting_info,
            centre_id=r.centre_id,
            status=r.status,  # type: ignore[arg-type]
            approvals_count=sum(1 for d in r.decisions if d.approved),
            decisions=[
                AdminDecisionRecord(
                    admin_uid=d.admin_uid,
                    admin_slot=d.admin_slot,
                    approved=d.approved,
                    reason=d.reason,
                    decided_at_utc=d.decided_at_utc,
                )
                for d in r.decisions
            ],
            rejection_reason=r.rejection_reason,
            notification_message=r.notification_message,
            created_at_utc=r.created_at_utc,
        )
        for r in records
    ]


@router.post("/registrations/{request_id}/decision", response_model=RegistrationApprovalItem)
def decide_registration_request(
    request_id: str,
    payload: DualAdminDecisionRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
    settings: Settings = Depends(get_settings),
) -> RegistrationApprovalItem:
    store = get_auth_store()
    actor_user = store.get_user(actor.uid)
    actor_slot = actor.admin_slot or (actor_user.admin_slot if actor_user else None)
    try:
        r = store.decide_registration(
            request_id=request_id,
            actor_uid=actor.uid,
            actor_slot=actor_slot,
            approved=payload.approved,
            reason=payload.reason,
            admin_code=payload.admin_code,
            settings=settings,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    if r.status == "approved" and get_firebase_status().initialized:
        fb_user = get_firebase_user(r.uid)
        if fb_user is not None:
            effective_centre = r.centre_id if r.requested_role == UserRole.EXAMINATION_CENTRE else None
            try:
                set_firebase_user_claims(r.uid, r.requested_role.value, effective_centre)
            except Exception:
                pass

    return RegistrationApprovalItem(
        request_id=r.request_id,
        uid=r.uid,
        email=r.email,
        full_name=r.full_name,
        requested_role=r.requested_role,
        organization=r.organization,
        supporting_info=r.supporting_info,
        centre_id=r.centre_id,
        status=r.status,  # type: ignore[arg-type]
        approvals_count=sum(1 for d in r.decisions if d.approved),
        decisions=[
            AdminDecisionRecord(
                admin_uid=d.admin_uid,
                admin_slot=d.admin_slot,
                approved=d.approved,
                reason=d.reason,
                decided_at_utc=d.decided_at_utc,
            )
            for d in r.decisions
        ],
        rejection_reason=r.rejection_reason,
        notification_message=r.notification_message,
        created_at_utc=r.created_at_utc,
    )


@router.post("/users/role", response_model=UserProfileResponse)
def assign_user_role(
    payload: UserRoleAssignRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> UserProfileResponse:
    store = get_auth_store()
    fb_status = get_firebase_status()
    effective_centre = payload.centre_id if payload.role == UserRole.EXAMINATION_CENTRE else None

    if fb_status.initialized:
        fb_user = get_firebase_user(payload.uid)
        if fb_user is not None:
            set_firebase_user_claims(payload.uid, payload.role.value, effective_centre)
            updated = store.upsert_external_user(
                uid=payload.uid,
                email=getattr(fb_user, "email", None) or "",
                role=payload.role,
                centre_id=effective_centre,
            )
            store.record_audit(
                actor_uid=actor.uid,
                actor_role=actor.role,
                action="ADMIN_ASSIGN_FIREBASE_ROLE",
                resource_id=payload.uid,
                outcome="allowed",
            )
            return UserProfileResponse(
                uid=updated.uid,
                email=updated.email,
                role=updated.role,
                centre_id=updated.centre_id,
                active=updated.active,
            )

    try:
        updated = store.assign_role(
            actor_uid=actor.uid,
            actor_role=actor.role,
            target_uid=payload.uid,
            new_role=payload.role,
            centre_id=payload.centre_id,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    return UserProfileResponse(
        uid=updated.uid,
        email=updated.email,
        role=updated.role,
        centre_id=updated.centre_id,
        active=updated.active,
    )


@router.post("/exams", response_model=ExamStatusResponse)
def create_exam(
    payload: ExamCreateRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> ExamStatusResponse:
    try:
        record = get_exam_lifecycle_store().create_exam(
            exam_id=payload.exam_id,
            title=payload.title,
            subject_code=payload.subject_code,
            scheduled_start_utc=payload.scheduled_start_utc,
            scheduled_end_utc=payload.scheduled_end_utc,
            required_trustee_quorum=payload.required_trustee_quorum,
            paper_id=payload.paper_id,
            assigned_centre_ids=payload.assigned_centre_ids,
            release_delay_seconds=payload.release_delay_seconds,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _to_exam_response(record)


@router.get("/exams", response_model=list[ExamStatusResponse])
def list_exams(
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.TRUSTEE, UserRole.INVESTIGATION_TEAM)
    ),
) -> list[ExamStatusResponse]:
    return [_to_exam_response(r) for r in get_exam_lifecycle_store().list_exams()]


@router.patch("/exams/{exam_id}/status", response_model=ExamStatusResponse)
def update_exam_status(
    exam_id: str,
    payload: ExamStatusUpdateRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> ExamStatusResponse:
    try:
        record = get_exam_lifecycle_store().update_status(
            exam_id=exam_id,
            new_status=payload.status,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return _to_exam_response(record)


@router.post("/exams/{exam_id}/assign", response_model=ExamStatusResponse)
def assign_exam_centres(
    exam_id: str,
    payload: ExamAssignCentresRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> ExamStatusResponse:
    try:
        record = get_exam_lifecycle_store().assign_centres_and_paper(
            exam_id=exam_id,
            paper_id=payload.paper_id,
            centre_ids=payload.centre_ids,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    repo = get_paper_repository()
    stored = repo.get_generated_paper(payload.paper_id)
    if stored is not None:
        repo.set_release_assignment(
            payload.paper_id,
            released=stored.released,
            assigned_centre_ids=record.assigned_centre_ids,
        )
    return _to_exam_response(record)


@router.get("/audit-logs", response_model=list[AuditLogEntry])
def list_audit_logs(
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.INVESTIGATION_TEAM)
    ),
) -> list[AuditLogEntry]:
    records = get_auth_store().list_audit_logs()
    return [
        AuditLogEntry(
            log_id=r.log_id,
            timestamp_utc=r.timestamp_utc,
            actor_uid=r.actor_uid,
            actor_role=r.actor_role,
            action=r.action,
            resource_id=r.resource_id,
            outcome=r.outcome,
            integrity_hash=r.integrity_hash,
        )
        for r in records
    ]


@router.get("/api-keys", response_model=list[ApiKeyMetadataResponse])
def list_api_keys(
    _actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> list[ApiKeyMetadataResponse]:
    records = get_api_key_store().list_metadata()
    return [
        ApiKeyMetadataResponse(
            key_id=r.key_id,
            scope=r.scope,
            description=r.description,
            key_prefix=r.key_prefix,
            active=r.active,
            created_at_utc=r.created_at_utc,
            revoked_at_utc=r.revoked_at_utc,
            last_used_at_utc=r.last_used_at_utc,
        )
        for r in records
    ]


@router.post("/api-keys/rotate", response_model=ApiKeyRotateResponse)
def rotate_api_key(
    payload: ApiKeyRotateRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> ApiKeyRotateResponse:
    record, raw_secret = get_api_key_store().rotate_key(
        scope=payload.scope,
        actor_uid=actor.uid,
        actor_role=actor.role,
    )
    return ApiKeyRotateResponse(
        metadata=ApiKeyMetadataResponse(
            key_id=record.key_id,
            scope=record.scope,
            description=record.description,
            key_prefix=record.key_prefix,
            active=record.active,
            created_at_utc=record.created_at_utc,
            revoked_at_utc=record.revoked_at_utc,
            last_used_at_utc=record.last_used_at_utc,
        ),
        api_key=raw_secret,
    )


@router.post("/api-keys/{key_id}/revoke", response_model=ApiKeyRevokeResponse)
def revoke_api_key(
    key_id: str,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
) -> ApiKeyRevokeResponse:
    try:
        record = get_api_key_store().revoke_key(
            key_id=key_id,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return ApiKeyRevokeResponse(
        key_id=record.key_id,
        scope=record.scope,
        active=record.active,
        revoked_at_utc=record.revoked_at_utc,
    )


@router.get("/security-status")
def get_security_configuration_status(
    _actor: AuthenticatedUser = Depends(require_roles(UserRole.SUPER_ADMIN)),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Return strictly non-secret configuration statuses (never values)."""
    return evaluate_security_configuration(settings)
