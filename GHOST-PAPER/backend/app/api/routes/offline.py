from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.contracts.offline_contracts import (
    CentreDashboardResponse,
    CentreExamAssignmentItem,
    CentreNotificationItem,
    CentrePaperDownloadResponse,
    CentreReleaseVerdictResponse,
    CentreReleaseVerifyRequest,
    OfflineBundleManifest,
    OfflineBundleRequest,
)
from app.core.dependencies import AuthenticatedUser, enforce_centre_scope, require_roles
from app.core.roles import UserRole
from app.modules.offline.bundle_builder import get_offline_bundle_store
from app.modules.offline.centre_verifier import verify_centre_release_payload
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import get_watermark_store
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.trustee_quorum import get_trustee_quorum_manager

router = APIRouter()


def _resolve_verified_centre_id(actor: AuthenticatedUser, requested_centre_id: str | None) -> str:
    if actor.role == UserRole.EXAMINATION_CENTRE:
        if not actor.centre_id or not actor.centre_id.strip():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Examination centre account has no bound centre_id.",
            )
        if requested_centre_id and requested_centre_id != actor.centre_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Examination centre account is not authorized for this centre_id",
            )
        return actor.centre_id

    if not requested_centre_id or not requested_centre_id.strip():
        raise HTTPException(
            status_code=422,
            detail="centre_id query parameter is required when querying as super_admin.",
        )
    return requested_centre_id.strip()


def _ensure_centre_paper_authorized(
    *,
    paper_id: str,
    exam_id: str | None,
    centre_id: str,
    require_active_window: bool,
) -> tuple[str | None, datetime | None, datetime | None]:
    quorum_mgr = get_trustee_quorum_manager()
    repo = get_paper_repository()
    exam_store = get_exam_lifecycle_store()

    vault_released = False
    vault_exam_id: str | None = None
    try:
        q_rec = quorum_mgr.get_status(paper_id)
        vault_exam_id = q_rec.exam_id
        vault_released = q_rec.status == "released"
        if q_rec.status == "rejected":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Paper '{paper_id}' was rejected by trustees and cannot be distributed.",
            )
    except KeyError:
        pass

    stored = repo.get_generated_paper(paper_id)
    repo_released = bool(stored and stored.released)

    if not (vault_released or repo_released):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Paper '{paper_id}' has not completed trustee quorum release authorization.",
        )

    effective_exam_id = exam_id or vault_exam_id or (stored.exam_id if stored else None)
    exam_rec = (
        exam_store.get_exam(effective_exam_id)
        if effective_exam_id
        else exam_store.find_exam_for_paper(paper_id)
    )

    if stored is not None and stored.assigned_centre_ids and centre_id not in stored.assigned_centre_ids:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Paper '{paper_id}' is not assigned to examination centre '{centre_id}'.",
        )

    if exam_rec is not None:
        if centre_id not in exam_rec.assigned_centre_ids:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Examination '{exam_rec.exam_id}' is not assigned to centre '{centre_id}'.",
            )
        if exam_rec.paper_id and exam_rec.paper_id != paper_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Paper '{paper_id}' does not match assigned paper for exam '{exam_rec.exam_id}'.",
            )
        ok_win, reason, _ = exam_store.check_window_for_centre(
            exam_rec.exam_id,
            require_active_window=require_active_window,
        )
        if not ok_win:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)
        return (
            exam_rec.exam_id,
            exam_rec.scheduled_start_utc,
            exam_rec.scheduled_end_utc,
        )

    return effective_exam_id, None, None


@router.get("/dashboard", response_model=CentreDashboardResponse)
def get_centre_dashboard(
    centre_id: str | None = Query(default=None),
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.EXAMINATION_CENTRE, UserRole.SUPER_ADMIN)
    ),
) -> CentreDashboardResponse:
    verified_centre = _resolve_verified_centre_id(actor, centre_id)
    exam_store = get_exam_lifecycle_store()
    quorum_mgr = get_trustee_quorum_manager()
    repo = get_paper_repository()
    now = datetime.now(timezone.utc)

    assigned_exams: list[CentreExamAssignmentItem] = []
    notifications: list[CentreNotificationItem] = []

    for ex in exam_store.list_exams_for_centre(verified_centre):
        quorum_met = False
        paper_released = False
        if ex.paper_id:
            try:
                q_rec = quorum_mgr.get_status(ex.paper_id)
                quorum_met = q_rec.quorum_met
                paper_released = q_rec.status == "released"
            except KeyError:
                pass
            stored = repo.get_generated_paper(ex.paper_id)
            if stored and stored.released and verified_centre in stored.assigned_centre_ids:
                paper_released = True
                quorum_met = True

        window_open, note, _ = exam_store.check_window_for_centre(
            ex.exam_id, require_active_window=True, now=now
        )
        assigned_exams.append(
            CentreExamAssignmentItem(
                exam_id=ex.exam_id,
                title=ex.title,
                subject_code=ex.subject_code,
                exam_status=ex.status,
                scheduled_start_utc=ex.scheduled_start_utc,
                scheduled_end_utc=ex.scheduled_end_utc,
                paper_id=ex.paper_id,
                quorum_met=quorum_met,
                paper_released=paper_released,
                window_open=window_open,
                availability_note=note,
            )
        )
        if ex.status == "cancelled":
            notifications.append(
                CentreNotificationItem(
                    timestamp_utc=now,
                    level="error",
                    title=f"Exam Cancelled: {ex.exam_id}",
                    message=f"{ex.title} has been cancelled by controller.",
                )
            )
        elif paper_released and window_open:
            notifications.append(
                CentreNotificationItem(
                    timestamp_utc=now,
                    level="success",
                    title=f"Paper Ready for {ex.exam_id}",
                    message=f"Paper {ex.paper_id} passed trustee quorum and is inside active exam window.",
                )
            )
        elif paper_released:
            notifications.append(
                CentreNotificationItem(
                    timestamp_utc=now,
                    level="info",
                    title=f"Released Pending Window: {ex.exam_id}",
                    message=note,
                )
            )

    verdicts = get_offline_bundle_store().list_verdicts_for_centre(verified_centre)
    return CentreDashboardResponse(
        centre_id=verified_centre,
        assigned_exams=assigned_exams,
        recent_verifications=verdicts[:20],
        notifications=notifications,
    )


@router.get("/papers/{paper_id}/download", response_model=CentrePaperDownloadResponse)
def download_centre_paper(
    paper_id: str,
    centre_id: str | None = Query(default=None),
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.EXAMINATION_CENTRE, UserRole.SUPER_ADMIN)
    ),
) -> CentrePaperDownloadResponse:
    verified_centre = _resolve_verified_centre_id(actor, centre_id)
    effective_exam_id, _, _ = _ensure_centre_paper_authorized(
        paper_id=paper_id,
        exam_id=None,
        centre_id=verified_centre,
        require_active_window=True,
    )

    repo = get_paper_repository()
    stored = repo.get_generated_paper(paper_id)
    if stored is not None:
        questions = stored.questions
        paper_sha = stored.paper_sha256
    else:
        archive = repo.get_archive_set(paper_id)
        if archive is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Paper '{paper_id}' content not found.",
            )
        questions = archive.questions
        paper_sha = archive.metadata.student_paper_sha256

    wm_store = get_watermark_store()
    variant = wm_store.get_variant(paper_id, verified_centre)
    if variant is None:
        lines = [f"{q.question_id}: {q.question}" for q in questions]
        _, variants = wm_store.embed_for_centres(
            paper_id=paper_id,
            canonical_lines=lines,
            original_sha256=paper_sha,
            centre_ids=[verified_centre],
        )
        variant = variants[0] if variants else None

    get_security_audit_logger().log_event(
        actor_uid=actor.uid,
        actor_role=actor.role,
        action="CENTRE_PAPER_DOWNLOADED",
        resource_id=f"{paper_id}:{verified_centre}",
        outcome="allowed",
    )

    return CentrePaperDownloadResponse(
        paper_id=paper_id,
        exam_id=effective_exam_id,
        centre_id=verified_centre,
        question_count=len(questions),
        paper_sha256=paper_sha,
        watermark_sha256=variant.variant_sha256 if variant else None,
        questions=questions,
        answer_key_included=False,
        downloaded_at_utc=datetime.now(timezone.utc),
    )


@router.post("/bundle", response_model=OfflineBundleManifest)
def request_offline_bundle(
    payload: OfflineBundleRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.EXAMINATION_CENTRE, UserRole.SUPER_ADMIN)
    ),
) -> OfflineBundleManifest:
    verified_centre = _resolve_verified_centre_id(actor, payload.centre_id)
    enforce_centre_scope(actor, verified_centre)

    _, sched_start, sched_end = _ensure_centre_paper_authorized(
        paper_id=payload.paper_id,
        exam_id=payload.exam_id,
        centre_id=verified_centre,
        require_active_window=False,
    )

    return get_offline_bundle_store().build_bundle(
        paper_id=payload.paper_id,
        exam_id=payload.exam_id,
        centre_id=verified_centre,
        actor_uid=actor.uid,
        actor_role=actor.role,
        valid_from_utc=sched_start,
        valid_until_utc=sched_end,
    )


@router.post("/verify", response_model=CentreReleaseVerdictResponse)
def verify_centre_release(
    payload: CentreReleaseVerifyRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.EXAMINATION_CENTRE, UserRole.SUPER_ADMIN)
    ),
) -> CentreReleaseVerdictResponse:
    verified_centre = _resolve_verified_centre_id(actor, payload.centre_id)
    enforce_centre_scope(actor, verified_centre)
    return verify_centre_release_payload(
        payload,
        actor_uid=actor.uid,
        actor_role=actor.role,
    )
