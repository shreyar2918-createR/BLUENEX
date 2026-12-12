from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status

from app.contracts.security_contracts import (
    CombineShardsRequest,
    CombineShardsResponse,
    DualBossStatusResponse,
    DualBossUnlockRequest,
    PendingApprovalPaperItem,
    PendingApprovalsListResponse,
    QuorumStatusResponse,
    ReleaseAuthorizationResponse,
    SplitPaperRequest,
    SplitPaperResponse,
    TrusteeApprovalRequest,
    TrusteeDecisionHistoryResponse,
    TrusteeDecisionItem,
    VaultSealRequest,
    VerifyShardsRequest,
    VerifyShardsResponse,
)
from app.core.api_keys import ApiKeyRecord
from app.core.config import Settings, get_settings
from app.core.dependencies import AuthenticatedUser, require_api_key, require_roles
from app.core.roles import UserRole
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import get_watermark_store
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall
from app.modules.security.split_storage import get_split_storage_engine
from app.modules.security.trustee_quorum import get_trustee_quorum_manager

router = APIRouter()


@router.post("/seal", response_model=QuorumStatusResponse)
def seal_paper_in_vault(
    payload: VaultSealRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.QUESTION_SETTER, UserRole.SUPER_ADMIN)
    ),
) -> QuorumStatusResponse:
    if payload.quorum_threshold > payload.total_trustees:
        raise HTTPException(
            status_code=422,
            detail="quorum_threshold cannot exceed total_trustees.",
        )
    try:
        record = get_trustee_quorum_manager().seal_paper(
            paper_id=payload.paper_id,
            exam_id=payload.exam_id,
            quorum_threshold=payload.quorum_threshold,
            total_trustees=payload.total_trustees,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return QuorumStatusResponse(
        paper_id=record.paper_id,
        exam_id=record.exam_id,
        required_approvals=record.required_approvals,
        current_approvals=record.current_approvals,
        distinct_trustee_ids=record.distinct_approved_trustees,
        quorum_met=record.quorum_met,
        status=record.status,
    )


@router.post("/approve", response_model=QuorumStatusResponse)
def submit_trustee_approval(
    payload: TrusteeApprovalRequest,
    actor: AuthenticatedUser = Depends(require_roles(UserRole.TRUSTEE)),
) -> QuorumStatusResponse:
    if payload.trustee_id and payload.trustee_id != actor.uid:
        get_security_audit_logger().log_event(
            actor_uid=actor.uid,
            actor_role=actor.role,
            action="TRUSTEE_IMPERSONATION_ATTEMPT",
            resource_id=f"{payload.paper_id}:{payload.trustee_id}",
            outcome="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Trustee identity must match authenticated token subject",
        )
    try:
        record = get_trustee_quorum_manager().record_approval(
            paper_id=payload.paper_id,
            exam_id=payload.exam_id,
            trustee_uid=actor.uid,
            approved=payload.approved,
            reason=payload.reason,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return QuorumStatusResponse(
        paper_id=record.paper_id,
        exam_id=record.exam_id,
        required_approvals=record.required_approvals,
        current_approvals=record.current_approvals,
        distinct_trustee_ids=record.distinct_approved_trustees,
        quorum_met=record.quorum_met,
        status=record.status,
    )


@router.get("/pending", response_model=PendingApprovalsListResponse)
def list_papers_awaiting_approval(
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.TRUSTEE, UserRole.SUPER_ADMIN)
    ),
) -> PendingApprovalsListResponse:
    records = get_trustee_quorum_manager().list_sealed_papers()
    items: list[PendingApprovalPaperItem] = []
    for rec in records:
        own_vote = rec.approvals.get(actor.uid)
        items.append(
            PendingApprovalPaperItem(
                paper_id=rec.paper_id,
                exam_id=rec.exam_id,
                status=rec.status,
                required_approvals=rec.required_approvals,
                current_approvals=rec.current_approvals,
                total_trustees=rec.total_trustees,
                distinct_trustee_ids=rec.distinct_approved_trustees,
                quorum_met=rec.quorum_met,
                audit_hash=rec.audit_hash,
                released_at_utc=rec.released_at_utc,
                my_decision=(
                    TrusteeDecisionItem(
                        paper_id=rec.paper_id,
                        exam_id=rec.exam_id,
                        approved=own_vote.approved,
                        reason=own_vote.reason,
                        decided_at_utc=own_vote.decided_at_utc,
                        paper_status=rec.status,
                    )
                    if own_vote is not None
                    else None
                ),
            )
        )
    return PendingApprovalsListResponse(total_papers=len(items), papers=items)


@router.get("/decisions/me", response_model=TrusteeDecisionHistoryResponse)
def get_my_trustee_decisions(
    actor: AuthenticatedUser = Depends(require_roles(UserRole.TRUSTEE)),
) -> TrusteeDecisionHistoryResponse:
    pairs = get_trustee_quorum_manager().list_decisions_by_trustee(actor.uid)
    decisions = [
        TrusteeDecisionItem(
            paper_id=rec.paper_id,
            exam_id=rec.exam_id,
            approved=vote.approved,
            reason=vote.reason,
            decided_at_utc=vote.decided_at_utc,
            paper_status=rec.status,
        )
        for rec, vote in pairs
    ]
    return TrusteeDecisionHistoryResponse(
        trustee_uid=actor.uid,
        total_decisions=len(decisions),
        decisions=decisions,
    )


@router.get("/quorum/{paper_id}", response_model=QuorumStatusResponse)
def get_quorum_status(
    paper_id: str,
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.TRUSTEE, UserRole.SUPER_ADMIN)
    ),
) -> QuorumStatusResponse:
    try:
        record = get_trustee_quorum_manager().get_status(paper_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return QuorumStatusResponse(
        paper_id=record.paper_id,
        exam_id=record.exam_id,
        required_approvals=record.required_approvals,
        current_approvals=record.current_approvals,
        distinct_trustee_ids=record.distinct_approved_trustees,
        quorum_met=record.quorum_met,
        status=record.status,
    )


@router.post("/release/{paper_id}", response_model=ReleaseAuthorizationResponse)
def authorize_release(
    paper_id: str,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.TRUSTEE, UserRole.SUPER_ADMIN)
    ),
) -> ReleaseAuthorizationResponse:
    quorum_mgr = get_trustee_quorum_manager()
    exam_store = get_exam_lifecycle_store()
    try:
        existing = quorum_mgr.get_status(paper_id)
        ok_exam, exam_msg, exam_rec = exam_store.check_window_for_centre(
            existing.exam_id, require_active_window=False
        )
        if not ok_exam:
            raise PermissionError(exam_msg)
        record = quorum_mgr.authorize_release(
            paper_id=paper_id,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    # Sync released status & assigned centres across generated papers and exam schedule
    variants = get_watermark_store().list_variants_for_paper(paper_id)
    assigned = list(
        dict.fromkeys(
            [*(exam_rec.assigned_centre_ids if exam_rec else []), *(v.centre_id for v in variants)]
        )
    )
    repo = get_paper_repository()
    stored = repo.get_generated_paper(paper_id)
    if stored is not None:
        merged = list(dict.fromkeys([*stored.assigned_centre_ids, *assigned]))
        repo.set_release_assignment(paper_id, released=True, assigned_centre_ids=merged)

    if exam_rec is not None and exam_rec.status == "scheduled":
        exam_store.update_status(
            exam_id=exam_rec.exam_id,
            new_status="ready",
            actor_uid=actor.uid,
            actor_role=actor.role,
        )

    return ReleaseAuthorizationResponse(
        paper_id=record.paper_id,
        exam_id=record.exam_id,
        authorized=True,
        quorum_met=record.quorum_met,
        audit_hash=record.audit_hash,
        released_at_utc=record.released_at_utc,
    )


@router.post("/firewall/unlock", response_model=DualBossStatusResponse)
def unlock_dual_boss_firewall(
    payload: DualBossUnlockRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.TRUSTEE)
    ),
    _api_key: ApiKeyRecord = Depends(require_api_key("dual_boss", ("x-api-key",))),
    settings: Settings = Depends(get_settings),
) -> DualBossStatusResponse:
    try:
        state, session, message = get_dual_boss_firewall().submit_boss_code(
            encrypted_code=payload.encrypted_code,
            actor_uid=actor.uid,
            actor_role=actor.role,
            settings=settings,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if session is None:
        return DualBossStatusResponse(status="PENDING_SECOND_BOSS", message=message)

    remaining = max(0, int((session.expires_at_utc - datetime.now(timezone.utc)).total_seconds()))
    return DualBossStatusResponse(
        status="UNLOCKED",
        firewall_session_id=session.firewall_session_id,
        expires_at_utc=session.expires_at_utc,
        remaining_seconds=remaining,
        message=message,
    )


@router.get("/firewall/status/{firewall_session_id}", response_model=DualBossStatusResponse)
def get_firewall_session_status(
    firewall_session_id: str,
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.TRUSTEE)
    ),
) -> DualBossStatusResponse:
    try:
        session = get_dual_boss_firewall().get_active_session(firewall_session_id)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    remaining = max(0, int((session.expires_at_utc - datetime.now(timezone.utc)).total_seconds()))
    return DualBossStatusResponse(
        status="UNLOCKED",
        firewall_session_id=session.firewall_session_id,
        expires_at_utc=session.expires_at_utc,
        remaining_seconds=remaining,
        message="Dual-Boss firewall session active.",
    )


@router.post("/firewall/lock/{firewall_session_id}", response_model=DualBossStatusResponse)
def lock_firewall_session(
    firewall_session_id: str,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.TRUSTEE)
    ),
) -> DualBossStatusResponse:
    get_dual_boss_firewall().lock_session(
        firewall_session_id,
        actor_uid=actor.uid,
        actor_role=actor.role,
    )
    return DualBossStatusResponse(
        status="LOCKED",
        message="Firewall session closed and 256-bit master key wiped from memory.",
    )


@router.post("/split-storage/split", response_model=SplitPaperResponse, status_code=status.HTTP_201_CREATED)
def split_and_store_paper_shards(
    payload: SplitPaperRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.QUESTION_SETTER)
    ),
    _api_key: ApiKeyRecord = Depends(require_api_key("split_store", ("x-split-key", "x-api-key"))),
) -> SplitPaperResponse:
    try:
        result = get_split_storage_engine().split_and_distribute(
            firewall_session_id=payload.firewall_session_id,
            paper_id=payload.paper_id,
            pages=payload.pages,
            pdf_base64=payload.pdf_base64,
            title=payload.title,
            decoy_count=payload.decoy_count,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return SplitPaperResponse(**result)


@router.post("/split-storage/combine", response_model=CombineShardsResponse)
def combine_split_shards(
    payload: CombineShardsRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.TRUSTEE)
    ),
    _api_key: ApiKeyRecord = Depends(require_api_key("combine", ("x-combine-key", "x-api-key"))),
) -> CombineShardsResponse:
    try:
        result = get_split_storage_engine().combine_shards(
            firewall_session_id=payload.firewall_session_id,
            paper_id=payload.paper_id,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return CombineShardsResponse(**result)


@router.post("/split-storage/verify", response_model=VerifyShardsResponse)
def verify_combined_shards(
    payload: VerifyShardsRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.TRUSTEE)
    ),
    _api_key: ApiKeyRecord = Depends(require_api_key("verify", ("x-verify-key", "x-api-key"))),
) -> VerifyShardsResponse:
    try:
        result = get_split_storage_engine().verify_and_filter_bundle(
            firewall_session_id=payload.firewall_session_id,
            bundle_id=payload.bundle_id,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return VerifyShardsResponse(**result)
