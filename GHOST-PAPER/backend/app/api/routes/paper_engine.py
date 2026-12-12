from collections import Counter
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.contracts.paper_engine_contracts import (
    ArchiveSetListResponse,
    ConfidentialAnswerKeyResponse,
    PaperDraftResponse,
    PaperGenerateRequest,
    PaperMetadataResponse,
    PaperPreviewResponse,
    PaperValidateRequest,
    QuestionItem,
    SealPaperResponse,
    StudentPaperResponse,
    T5ModelStatusResponse,
    T5StemGenerateRequest,
    T5StemGenerateResponse,
    WatermarkEmbedRequest,
)
from app.core.dependencies import AuthenticatedUser, require_roles
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.dataset_loader import ORIGINAL_SET_NUMBER
from app.modules.paper_engine.generator import (
    InsufficientValidQuestionsError,
    generate_constrained_paper,
)
from app.modules.paper_engine.model_loader import format_t5_prompt, get_model_loader
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.schemas import PaperValidationReport, StoredGeneratedPaper
from app.modules.paper_engine.validator import validate_paper_structure
from app.modules.paper_engine.watermarker import get_watermark_store
from app.modules.security.audit_logger import get_security_audit_logger

router = APIRouter()


def _authorize_generated_paper_access(
    stored: StoredGeneratedPaper,
    actor: AuthenticatedUser,
    *,
    require_answer_key: bool = False,
) -> None:
    """Enforce object-level authorization for generated papers and confidential answer keys."""
    if actor.role == UserRole.SUPER_ADMIN:
        return

    if require_answer_key:
        if actor.role == UserRole.QUESTION_SETTER and stored.created_by_uid == actor.uid:
            return
        get_auth_store().record_audit(
            actor_uid=actor.uid,
            actor_role=actor.role,
            action="ANSWER_KEY_ACCESS_DENIED",
            resource_id=stored.paper_id,
            outcome="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access the confidential answer key for this paper.",
        )

    if actor.role in (UserRole.TRUSTEE, UserRole.INVESTIGATION_TEAM):
        return

    if actor.role == UserRole.QUESTION_SETTER:
        if stored.created_by_uid == actor.uid:
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Question setters can only access generated papers they authored.",
        )

    if actor.role == UserRole.EXAMINATION_CENTRE:
        if stored.released and actor.centre_id and actor.centre_id in stored.assigned_centre_ids:
            ok_win, msg, _ = get_exam_lifecycle_store().check_window_for_centre(
                stored.exam_id, require_active_window=True
            )
            if not ok_win:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=msg)
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Paper is not released or not assigned to this examination centre.",
        )

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied.",
    )


@router.get("/sets", response_model=ArchiveSetListResponse)
def list_archive_sets(
    _actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> ArchiveSetListResponse:
    repo = get_paper_repository()
    sets = repo.list_archive_metadata()
    return ArchiveSetListResponse(
        total_sets=len(sets),
        original_set_id=f"Set_{ORIGINAL_SET_NUMBER:02d}",
        sets=sets,
    )


@router.get("/sets/{set_id}/metadata", response_model=PaperMetadataResponse)
def get_archive_set_metadata(
    set_id: str,
    _actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> PaperMetadataResponse:
    repo = get_paper_repository()
    loaded = repo.get_archive_set(set_id)
    if loaded is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Archive set '{set_id}' not found.",
        )
    topic_dist = dict(Counter(q.topic for q in loaded.questions))
    return PaperMetadataResponse(
        paper_id=loaded.metadata.set_id,
        source="archive",
        set_number=loaded.metadata.set_number,
        is_original_set=loaded.metadata.is_original_set,
        question_count=loaded.metadata.question_count,
        topics_count=loaded.metadata.topics_count,
        topic_distribution=topic_dist,
        setter_distribution=None,
        difficulty_distribution=None,
        paper_sha256=loaded.metadata.student_paper_sha256,
        validation_valid=loaded.metadata.validation_valid,
        has_answer_key=len(loaded.answer_keys) > 0,
    )


@router.get("/sets/{set_id}", response_model=StudentPaperResponse)
def get_archive_set_paper(
    set_id: str,
    _actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.EXAMINATION_CENTRE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> StudentPaperResponse:
    repo = get_paper_repository()
    loaded = repo.get_archive_set(set_id)
    if loaded is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Archive set '{set_id}' not found.",
        )
    return StudentPaperResponse(
        paper_id=loaded.metadata.set_id,
        source="archive",
        set_number=loaded.metadata.set_number,
        is_original_set=loaded.metadata.is_original_set,
        question_count=len(loaded.questions),
        paper_sha256=loaded.metadata.student_paper_sha256,
        questions=loaded.questions,
        validation=loaded.validation,
        answer_key_included=False,
    )


@router.get("/model/status", response_model=T5ModelStatusResponse)
def get_ml_model_status(
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.QUESTION_SETTER)
    ),
) -> T5ModelStatusResponse:
    return get_model_loader().get_status()


@router.post("/ml-stem", response_model=T5StemGenerateResponse)
def generate_ml_question_stem(
    payload: T5StemGenerateRequest,
    _actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.QUESTION_SETTER)
    ),
) -> T5StemGenerateResponse:
    loader = get_model_loader()
    prompt_used = format_t5_prompt(
        qtype=payload.qtype,
        difficulty=payload.difficulty,
        context=payload.context,
        answer=payload.answer,
    )
    try:
        generated = loader.generate_question_stem(
            context=payload.context,
            difficulty=payload.difficulty,
            qtype=payload.qtype,
            answer=payload.answer,
            max_length=payload.max_length,
            num_beams=payload.num_beams,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    return T5StemGenerateResponse(
        model_name=loader.model_name,
        prompt_used=prompt_used,
        generated_question=generated,
    )


@router.post("/validate", response_model=PaperValidationReport)
def validate_paper(
    payload: PaperValidateRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> PaperValidationReport:
    repo = get_paper_repository()

    if payload.set_id:
        loaded = repo.get_archive_set(payload.set_id)
        if loaded is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Archive set '{payload.set_id}' not found.",
            )
        questions = loaded.questions
        answer_keys = loaded.answer_keys
        source_id = loaded.metadata.set_id
    elif payload.paper_id:
        stored = repo.get_generated_paper(payload.paper_id)
        if stored is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Generated paper '{payload.paper_id}' not found.",
            )
        _authorize_generated_paper_access(stored, actor, require_answer_key=False)
        questions = stored.questions
        answer_keys = repo.get_answer_keys(payload.paper_id) or []
        source_id = stored.paper_id
    else:
        questions = payload.questions or []
        answer_keys = payload.answer_keys or []
        source_id = "submitted_paper"

    return validate_paper_structure(
        questions,
        answer_keys,
        source_id,
        expected_total=payload.expected_topics * payload.per_topic,
        expected_topics=payload.expected_topics,
        expected_per_topic=payload.per_topic,
        expected_per_difficulty=payload.per_difficulty,
        max_per_setter=payload.max_per_setter,
        require_difficulty=payload.require_difficulty_and_setter,
        require_setter=payload.require_difficulty_and_setter,
    )


@router.post("/generate", response_model=PaperDraftResponse)
def generate_paper(
    payload: PaperGenerateRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.QUESTION_SETTER, UserRole.SUPER_ADMIN)
    ),
) -> PaperDraftResponse:
    if not payload.question_pool:
        raise HTTPException(
            status_code=422,
            detail=(
                "A validated question_pool containing difficulty and setter_id metadata is required. "
                "The 33 archive CSV sets omit difficulty and setter_id and contain duplicate texts across sets, "
                "so strict constraint-compliant papers cannot be generated without an enriched question_pool."
            ),
        )

    expected_topics = len(payload.topic_distribution)
    per_topic = payload.questions_per_topic
    if expected_topics == 0 or sum(payload.topic_distribution.values()) != expected_topics * per_topic:
        raise HTTPException(
            status_code=422,
            detail="Each requested topic must receive exactly questions_per_topic questions.",
        )

    if payload.difficulty_distribution is not None:
        e_cnt = payload.difficulty_distribution.get("easy", 0)
        m_cnt = payload.difficulty_distribution.get("medium", 0)
        h_cnt = payload.difficulty_distribution.get("hard", 0)
        if not (e_cnt == m_cnt == h_cnt) or e_cnt != expected_topics * (per_topic // 3):
            raise HTTPException(
                status_code=422,
                detail="Difficulty distribution must allocate equal easy, medium, and hard counts per topic.",
            )
        per_difficulty = per_topic // 3
    else:
        if per_topic % 3 != 0:
            raise HTTPException(
                status_code=422,
                detail="questions_per_topic must be divisible by 3 to balance Easy, Medium, and Hard.",
            )
        per_difficulty = per_topic // 3

    paper_id = f"PAPER-{uuid4().hex[:12].upper()}"
    try:
        stored_paper, answer_keys = generate_constrained_paper(
            payload.question_pool,
            paper_id=paper_id,
            exam_id=payload.exam_id,
            subject_code=payload.subject_code,
            expected_topics=expected_topics,
            per_topic=per_topic,
            per_difficulty=per_difficulty,
            max_per_setter=payload.max_questions_per_setter,
            allowed_topics=list(payload.topic_distribution.keys()),
            allowed_setters=payload.setter_ids,
            seed=payload.seed,
            created_by_uid=actor.uid,
        )
    except InsufficientValidQuestionsError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    get_paper_repository().save_generated_paper(stored_paper, answer_keys)

    items = [
        QuestionItem(
            question_id=q.question_id,
            prompt=q.question,
            marks=1,
            topic=q.topic,
            setter_id=q.setter_id or "unknown",
            difficulty=(q.difficulty or "Medium").lower(),  # type: ignore[arg-type]
        )
        for q in stored_paper.questions
    ]

    return PaperDraftResponse(
        paper_id=stored_paper.paper_id,
        exam_id=stored_paper.exam_id,
        version=stored_paper.version,
        status=stored_paper.status,
        validation_status="valid" if stored_paper.validation.valid else "invalid",
        total_questions=len(stored_paper.questions),
        topic_distribution=stored_paper.topic_distribution,
        setter_distribution=stored_paper.setter_distribution,
        difficulty_distribution=stored_paper.difficulty_distribution,
        paper_sha256=stored_paper.paper_sha256,
        questions=items,
        validation=stored_paper.validation,
    )


@router.post("/watermark", response_model=SealPaperResponse)
def embed_watermarks(
    payload: WatermarkEmbedRequest,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.QUESTION_SETTER, UserRole.SUPER_ADMIN)
    ),
) -> SealPaperResponse:
    repo = get_paper_repository()
    stored = repo.get_generated_paper(payload.paper_id)
    if stored is not None:
        _authorize_generated_paper_access(stored, actor, require_answer_key=True)
        lines = [f"{q.question_id}: {q.question}" for q in stored.questions]
        exam_id = stored.exam_id
        original_sha = stored.paper_sha256
    else:
        loaded = repo.get_archive_set(payload.paper_id)
        if loaded is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Paper '{payload.paper_id}' not found for watermarking.",
            )
        lines = [f"{q.question_id}: {q.question}" for q in loaded.questions]
        exam_id = loaded.metadata.set_id
        original_sha = loaded.metadata.student_paper_sha256

    sealed_sha256, variants = get_watermark_store().embed_for_centres(
        paper_id=payload.paper_id,
        canonical_lines=lines,
        original_sha256=original_sha,
        centre_ids=payload.centre_ids,
    )

    from app.modules.ai_leak.fingerprint import get_fingerprint_registry

    registry = get_fingerprint_registry()
    for variant in variants:
        registry.register(
            paper_id=variant.paper_id,
            centre_id=variant.centre_id,
            variant_hash=variant.variant_sha256,
            embedding_version="zw-unicode-v1",
            actor_uid=actor.uid,
            actor_role=actor.role,
        )

    get_security_audit_logger().log_event(
        actor_uid=actor.uid,
        actor_role=actor.role,
        action="PAPER_WATERMARKED",
        resource_id=payload.paper_id,
        outcome=f"allowed:centres={len(variants)}",
    )

    return SealPaperResponse(
        paper_id=payload.paper_id,
        exam_id=exam_id,
        sealed_sha256=sealed_sha256,
        centre_count=len(variants),
        status="watermarked",
    )


@router.get("/{paper_id}/metadata", response_model=PaperMetadataResponse)
def get_paper_metadata(
    paper_id: str,
    actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.EXAMINATION_CENTRE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> PaperMetadataResponse:
    repo = get_paper_repository()
    stored = repo.get_generated_paper(paper_id)
    if stored is not None:
        _authorize_generated_paper_access(stored, actor, require_answer_key=False)
        return PaperMetadataResponse(
            paper_id=stored.paper_id,
            source="generated",
            exam_id=stored.exam_id,
            question_count=len(stored.questions),
            topics_count=len(stored.topic_distribution),
            topic_distribution=stored.topic_distribution,
            setter_distribution=stored.setter_distribution,
            difficulty_distribution=stored.difficulty_distribution,
            paper_sha256=stored.paper_sha256,
            validation_valid=stored.validation.valid,
            has_answer_key=(repo.get_answer_keys(paper_id) is not None),
        )

    loaded = repo.get_archive_set(paper_id)
    if loaded is not None:
        return PaperMetadataResponse(
            paper_id=loaded.metadata.set_id,
            source="archive",
            set_number=loaded.metadata.set_number,
            is_original_set=loaded.metadata.is_original_set,
            question_count=loaded.metadata.question_count,
            topics_count=loaded.metadata.topics_count,
            topic_distribution=dict(Counter(q.topic for q in loaded.questions)),
            setter_distribution=None,
            difficulty_distribution=None,
            paper_sha256=loaded.metadata.student_paper_sha256,
            validation_valid=loaded.metadata.validation_valid,
            has_answer_key=len(loaded.answer_keys) > 0,
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Paper '{paper_id}' not found.",
    )


@router.get("/{paper_id}/preview", response_model=PaperPreviewResponse)
def preview_paper(
    paper_id: str,
    limit: int = Query(default=10, ge=1, le=90),
    actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.EXAMINATION_CENTRE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> PaperPreviewResponse:
    repo = get_paper_repository()
    stored = repo.get_generated_paper(paper_id)
    if stored is not None:
        _authorize_generated_paper_access(stored, actor, require_answer_key=False)
        sample = stored.questions[:limit]
        return PaperPreviewResponse(
            paper_id=stored.paper_id,
            source="generated",
            question_count=len(stored.questions),
            sample_size=len(sample),
            questions=sample,
            validation=stored.validation,
            answer_key_included=False,
        )

    loaded = repo.get_archive_set(paper_id)
    if loaded is not None:
        sample = loaded.questions[:limit]
        return PaperPreviewResponse(
            paper_id=loaded.metadata.set_id,
            source="archive",
            question_count=len(loaded.questions),
            sample_size=len(sample),
            questions=sample,
            validation=loaded.validation,
            answer_key_included=False,
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Paper '{paper_id}' not found.",
    )


@router.get("/{paper_id}/answer-key", response_model=ConfidentialAnswerKeyResponse)
def get_confidential_answer_key(
    paper_id: str,
    actor: AuthenticatedUser = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.QUESTION_SETTER)
    ),
) -> ConfidentialAnswerKeyResponse:
    repo = get_paper_repository()
    stored = repo.get_generated_paper(paper_id)
    if stored is not None:
        _authorize_generated_paper_access(stored, actor, require_answer_key=True)
        keys = repo.get_answer_keys(paper_id) or []
        get_auth_store().record_audit(
            actor_uid=actor.uid,
            actor_role=actor.role,
            action="ANSWER_KEY_ACCESSED",
            resource_id=paper_id,
            outcome="allowed",
        )
        return ConfidentialAnswerKeyResponse(
            paper_id=paper_id,
            source="generated",
            answer_key_count=len(keys),
            confidential=True,
            answer_keys=keys,
        )

    loaded = repo.get_archive_set(paper_id)
    if loaded is not None:
        get_auth_store().record_audit(
            actor_uid=actor.uid,
            actor_role=actor.role,
            action="ANSWER_KEY_ACCESSED",
            resource_id=loaded.metadata.set_id,
            outcome="allowed",
        )
        return ConfidentialAnswerKeyResponse(
            paper_id=loaded.metadata.set_id,
            source="archive",
            answer_key_count=len(loaded.answer_keys),
            confidential=True,
            answer_keys=loaded.answer_keys,
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Answer key for paper '{paper_id}' not found.",
    )


@router.get("/{paper_id}", response_model=StudentPaperResponse)
def retrieve_student_paper(
    paper_id: str,
    actor: AuthenticatedUser = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.QUESTION_SETTER,
            UserRole.TRUSTEE,
            UserRole.EXAMINATION_CENTRE,
            UserRole.INVESTIGATION_TEAM,
        )
    ),
) -> StudentPaperResponse:
    repo = get_paper_repository()
    stored = repo.get_generated_paper(paper_id)
    if stored is not None:
        _authorize_generated_paper_access(stored, actor, require_answer_key=False)
        return StudentPaperResponse(
            paper_id=stored.paper_id,
            source="generated",
            exam_id=stored.exam_id,
            question_count=len(stored.questions),
            paper_sha256=stored.paper_sha256,
            questions=stored.questions,
            validation=stored.validation,
            answer_key_included=False,
        )

    loaded = repo.get_archive_set(paper_id)
    if loaded is not None:
        return StudentPaperResponse(
            paper_id=loaded.metadata.set_id,
            source="archive",
            set_number=loaded.metadata.set_number,
            is_original_set=loaded.metadata.is_original_set,
            question_count=len(loaded.questions),
            paper_sha256=loaded.metadata.student_paper_sha256,
            questions=loaded.questions,
            validation=loaded.validation,
            answer_key_included=False,
        )

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Paper '{paper_id}' not found.",
    )
