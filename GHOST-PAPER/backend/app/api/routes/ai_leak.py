from fastapi import APIRouter, Depends, HTTPException, status

from app.contracts.ai_leak_contracts import (
    FingerprintRegisterRequest,
    FingerprintRegisterResponse,
    LeakScanRequest,
    LeakTraceReportResponse,
    PaperLeakageAnalysisResponse,
    PaperLeakageAnalyzeRequest,
)
from app.core.dependencies import AuthenticatedUser, require_roles
from app.core.roles import UserRole
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.ai_leak.investigator import format_scan_report_markdown, investigate_suspected_leak
from app.modules.ai_leak.paper_leakage import (
    analyze_paper_against_bank,
    format_paper_analysis_markdown,
)

router = APIRouter()


@router.post("/fingerprints", response_model=FingerprintRegisterResponse)
def register_fingerprint(
    payload: FingerprintRegisterRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.QUESTION_SETTER, UserRole.SUPER_ADMIN)
    ),
) -> FingerprintRegisterResponse:
    rec = get_fingerprint_registry().register(
        paper_id=payload.paper_id,
        centre_id=payload.centre_id,
        variant_hash=payload.variant_hash,
        embedding_version=payload.embedding_version,
        actor_uid=actor.uid,
        actor_role=actor.role,
    )
    return FingerprintRegisterResponse(
        registered=True,
        paper_id=rec.paper_id,
        centre_id=rec.centre_id,
    )


@router.post("/scan", response_model=LeakTraceReportResponse)
def scan_suspected_leak(
    payload: LeakScanRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.INVESTIGATION_TEAM, UserRole.SUPER_ADMIN)
    ),
) -> LeakTraceReportResponse:
    return investigate_suspected_leak(
        payload,
        actor_uid=actor.uid,
        actor_role=actor.role,
    )


@router.get("/scans")
def list_leak_scans(
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.INVESTIGATION_TEAM, UserRole.SUPER_ADMIN)
    ),
) -> list[dict[str, object]]:
    return get_fingerprint_registry().list_scan_reports()


@router.get("/scans/{scan_id}/report")
def get_leak_scan_report(
    scan_id: str,
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.INVESTIGATION_TEAM, UserRole.SUPER_ADMIN)
    ),
) -> dict[str, object]:
    report = get_fingerprint_registry().get_scan_report(scan_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Leak investigation scan '{scan_id}' not found.",
        )
    return {
        "scan_id": scan_id,
        "report": report,
        "markdown": format_scan_report_markdown(report),
    }


@router.post("/analyze-paper", response_model=PaperLeakageAnalysisResponse)
def analyze_generated_paper_leakage(
    payload: PaperLeakageAnalyzeRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.INVESTIGATION_TEAM, UserRole.SUPER_ADMIN)
    ),
) -> PaperLeakageAnalysisResponse:
    try:
        return analyze_paper_against_bank(
            payload,
            actor_uid=actor.uid,
            actor_role=actor.role,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/paper-analyses")
def list_paper_leakage_analyses(
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.INVESTIGATION_TEAM, UserRole.SUPER_ADMIN)
    ),
) -> list[dict[str, object]]:
    return get_fingerprint_registry().list_paper_analyses()


@router.get("/paper-analyses/{analysis_id}/report")
def get_paper_leakage_analysis_report(
    analysis_id: str,
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.INVESTIGATION_TEAM, UserRole.SUPER_ADMIN)
    ),
) -> dict[str, object]:
    analysis = get_fingerprint_registry().get_paper_analysis(analysis_id)
    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Paper leakage analysis '{analysis_id}' not found.",
        )
    return {
        "analysis_id": analysis_id,
        "analysis": analysis,
        "markdown": format_paper_analysis_markdown(analysis),
    }
