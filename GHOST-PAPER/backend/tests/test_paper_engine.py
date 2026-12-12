from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.dependencies import AuthenticatedUser, get_current_user
from app.core.roles import UserRole
from app.main import app
from app.modules.paper_engine.dataset_loader import load_all_archive_sets
from app.modules.paper_engine.generator import (
    InsufficientValidQuestionsError,
    generate_constrained_paper,
)
from app.modules.paper_engine.model_loader import (
    DEFAULT_HF_MODEL_NAME,
    T5ModelLoader,
    format_t5_prompt,
)
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.schemas import (
    AnswerKeyRecord,
    PaperQuestionRecord,
    QuestionBankEntry,
)
from app.modules.paper_engine.validator import (
    validate_mcq_options,
    validate_paper_structure,
    validate_question_entry,
)


def _build_compliant_pool(
    *,
    topics_count: int = 10,
    per_difficulty_per_topic: int = 4,
    setters_count: int = 20,
) -> tuple[list[QuestionBankEntry], list[str], list[str]]:
    topics = [f"Topic_{t:02d}" for t in range(1, topics_count + 1)]
    setters = [f"Setter_{s:02d}" for s in range(1, setters_count + 1)]
    difficulties: tuple[str, ...] = ("Easy", "Medium", "Hard")

    pool: list[QuestionBankEntry] = []
    idx = 0
    for t_idx, topic in enumerate(topics):
        for diff in difficulties:
            for k in range(per_difficulty_per_topic):
                idx += 1
                setter = setters[(idx + t_idx) % setters_count]
                pool.append(
                    QuestionBankEntry(
                        question_id=f"QBANK-{idx:04d}",
                        subject="NEET Mock Science",
                        topic=topic,
                        question=f"Unique {topic} {diff} question stem number {idx} ({k})?",
                        option_A=f"Option A for {idx}",
                        option_B=f"Option B for {idx}",
                        option_C=f"Option C for {idx}",
                        option_D=f"Option D for {idx}",
                        correct_option="ABCD"[idx % 4],  # type: ignore[arg-type]
                        explanation=f"Confidential rationale for {idx}.",
                        difficulty=diff,  # type: ignore[arg-type]
                        setter_id=setter,
                    )
                )
    return pool, topics, setters


@pytest.fixture(autouse=True)
def _reset_paper_repo() -> None:
    repo = get_paper_repository()
    repo.reset_for_tests()
    yield
    app.dependency_overrides.clear()
    repo.reset_for_tests()


def test_t5_prompt_formatting_matches_notebook_sentinels() -> None:
    prompt = format_t5_prompt(
        qtype="multiple choice question",
        difficulty="hard",
        context="Mitochondria generate ATP via oxidative phosphorylation.",
        answer="Mitochondria",
    )
    assert prompt.startswith("<extra_id_97>multiple choice question ")
    assert "<extra_id_98>hard " in prompt
    assert "<extra_id_99>[Mitochondria] " in prompt


def test_t5_model_loader_fallback_and_mocked_inference() -> None:
    loader = T5ModelLoader(
        Settings(
            hf_model_name=DEFAULT_HF_MODEL_NAME,
            enable_ml_model_download=False,
        )
    )
    status = loader.get_status()
    assert status.model_name == "Avinash250325/T5BaseQuestionGeneration"
    assert status.loaded is False
    assert status.fallback_reason is not None

    with pytest.raises(RuntimeError):
        loader.generate_question_stem("Newton's second law relates force and acceleration.")

    # Mock loaded tokenizer + model without downloading real weights
    class _FakeTokenizer:
        def __call__(self, prompt: str, return_tensors: str = "pt") -> dict:
            assert "<extra_id_97>multiple choice question" in prompt
            assert return_tensors == "pt"
            return {"input_ids": [[1, 2, 3]]}

        def decode(self, _tokens: object, skip_special_tokens: bool = True) -> str:
            assert skip_special_tokens is True
            return "Which organelle produces cellular ATP?"

    class _FakeModel:
        def generate(self, **kwargs: object) -> list[list[int]]:
            assert kwargs["max_length"] == 128
            assert kwargs["num_beams"] == 4
            assert kwargs["early_stopping"] is True
            return [[10, 11, 12]]

    loader._tokenizer = _FakeTokenizer()
    loader._model = _FakeModel()
    loader._device = "cpu"
    stem = loader.generate_question_stem(
        "Mitochondria are organelles that generate ATP.",
        difficulty="medium",
    )
    assert stem == "Which organelle produces cellular ATP?"


def test_dataset_loader_reads_all_33_archive_sets_cleanly() -> None:
    sets = load_all_archive_sets()
    assert len(sets) == 33
    assert "Set_01" in sets
    assert "Set_23" in sets
    assert "Set_33" in sets

    set_23 = sets["Set_23"]
    assert set_23.metadata.is_original_set is True
    assert set_23.metadata.set_number == 23
    assert len(set_23.questions) == 90
    assert len(set_23.answer_keys) == 90
    assert len({q.topic for q in set_23.questions}) == 10
    # ZIP lacks difficulty & setter_id and has cross-topic duplicate stems -> validation stays honest False
    assert set_23.validation.valid is False
    assert set_23.validation.difficulty_metadata_present is False
    assert set_23.validation.setter_metadata_present is False
    assert set_23.validation.subject_matter_verified is False


def test_question_and_paper_validator_rejects_invalid_entries() -> None:
    ok_dup, reason = validate_mcq_options(["Alpha", "alpha", "Gamma", "Delta"])
    assert ok_dup is False
    assert reason == "Duplicate MCQ options detected"

    bad_entry = QuestionBankEntry(
        question_id="Q-BAD-1",
        topic="Kinematics",
        question="   ",
        option_A="10 m/s",
        option_B="10 m/s",
        option_C="20 m/s",
        option_D="30 m/s",
        correct_option="A",
    )
    valid, reasons = validate_question_entry(bad_entry)
    assert valid is False
    assert "Empty question stem" in reasons
    assert "Duplicate MCQ options detected" in reasons

    q1 = PaperQuestionRecord(
        question_number=1,
        question_id="Q-1",
        subject="Physics",
        topic="Kinematics",
        question="Same stem",
        option_A="1",
        option_B="2",
        option_C="3",
        option_D="4",
        difficulty="Easy",
        setter_id="S-1",
    )
    q2 = PaperQuestionRecord(
        question_number=2,
        question_id="Q-1",
        subject="Physics",
        topic="Kinematics",
        question="  same   stem ",
        option_A="1",
        option_B="2",
        option_C="3",
        option_D="4",
        difficulty="Easy",
        setter_id="S-1",
    )
    report = validate_paper_structure(
        [q1, q2],
        [AnswerKeyRecord(question_id="Q-1", correct_option="A")],
        source_id="bad_paper",
        expected_total=2,
        expected_topics=1,
        expected_per_topic=2,
        expected_per_difficulty=1,
        max_per_setter=1,
    )
    assert report.valid is False
    assert report.duplicate_question_ids == 1
    assert report.duplicate_question_texts == 1


def test_generator_enforces_90_questions_topic_difficulty_and_setter_limits() -> None:
    pool, topics, setters = _build_compliant_pool()
    paper, keys = generate_constrained_paper(
        pool,
        paper_id="PAPER-TEST-001",
        exam_id="EXAM-NEET-2026",
        subject_code="NEET101",
        allowed_topics=topics,
        allowed_setters=setters,
        seed=42,
    )
    assert len(paper.questions) == 90
    assert len(keys) == 90
    assert paper.validation.valid is True
    assert len(paper.topic_distribution) == 10
    assert all(count == 9 for count in paper.topic_distribution.values())
    assert paper.difficulty_distribution == {"Easy": 30, "Medium": 30, "Hard": 30}
    assert all(count <= 6 for count in paper.setter_distribution.values())
    assert len({q.question_id for q in paper.questions}) == 90

    # Too few setters to respect max 6 per setter -> fails cleanly
    small_setter_pool, topics_s, _ = _build_compliant_pool(setters_count=10)
    with pytest.raises(InsufficientValidQuestionsError):
        generate_constrained_paper(
            small_setter_pool,
            paper_id="PAPER-FAIL",
            exam_id="EXAM-FAIL",
            subject_code="NEET101",
            allowed_topics=topics_s,
            seed=7,
        )


def test_paper_endpoints_and_answer_key_rbac(client: TestClient) -> None:
    pool, topics, setters = _build_compliant_pool()
    topic_dist = {t: 9 for t in topics}

    # Unauthenticated request rejected
    unauth = client.get("/api/v1/papers/sets")
    assert unauth.status_code == 401

    # Question setter generates a valid paper
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="setter-1",
        email="setter@example.com",
        role=UserRole.QUESTION_SETTER,
    )
    gen_resp = client.post(
        "/api/v1/papers/generate",
        json={
            "exam_id": "EXAM-2026-01",
            "subject_code": "SCI101",
            "topic_distribution": topic_dist,
            "setter_ids": setters,
            "total_questions": 90,
            "questions_per_topic": 9,
            "max_questions_per_setter": 6,
            "difficulty_distribution": {"easy": 30, "medium": 30, "hard": 30},
            "total_marks": 90,
            "seed": 11,
            "question_pool": [item.model_dump() for item in pool],
        },
    )
    assert gen_resp.status_code == 200
    generated = gen_resp.json()
    paper_id = generated["paper_id"]
    assert generated["total_questions"] == 90
    assert generated["validation_status"] == "valid"
    assert "correct_option" not in json.dumps(generated)

    # Generating without enriched question_pool fails with 422 rather than fabricating data
    no_pool = client.post(
        "/api/v1/papers/generate",
        json={
            "exam_id": "EXAM-2026-02",
            "subject_code": "SCI101",
            "topic_distribution": topic_dist,
            "setter_ids": setters,
            "total_marks": 90,
        },
    )
    assert no_pool.status_code == 422

    # Archive sets list & Set_23 metadata
    sets_resp = client.get("/api/v1/papers/sets")
    assert sets_resp.status_code == 200
    assert sets_resp.json()["total_sets"] == 33
    assert sets_resp.json()["original_set_id"] == "Set_23"

    # Confidential answer key allowed for question_setter
    ak_setter = client.get(f"/api/v1/papers/{paper_id}/answer-key")
    assert ak_setter.status_code == 200
    assert ak_setter.json()["answer_key_count"] == 90
    assert ak_setter.json()["confidential"] is True

    # ML model status reports honestly when downloads are disabled
    status_resp = client.get("/api/v1/papers/model/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["model_name"] == DEFAULT_HF_MODEL_NAME

    # Switch to examination_centre: unreleased generated paper must be rejected (403);
    # once released & assigned to C-001, centre retrieves student paper WITHOUT answer keys,
    # and MUST receive 403 on answer-key and generate endpoints.
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="centre-01",
        email="centre01@example.com",
        role=UserRole.EXAMINATION_CENTRE,
        centre_id="C-001",
    )
    unreleased_attempt = client.get(f"/api/v1/papers/{paper_id}")
    assert unreleased_attempt.status_code == 403

    get_paper_repository().set_release_assignment(
        paper_id, released=True, assigned_centre_ids=["C-001"]
    )
    centre_paper = client.get(f"/api/v1/papers/{paper_id}")
    assert centre_paper.status_code == 200
    body_text = json.dumps(centre_paper.json())
    assert centre_paper.json()["answer_key_included"] is False
    assert "correct_option" not in body_text
    assert "Confidential rationale" not in body_text

    archive_preview = client.get("/api/v1/papers/Set_23/preview?limit=5")
    assert archive_preview.status_code == 200
    assert archive_preview.json()["sample_size"] == 5
    assert "correct_option" not in json.dumps(archive_preview.json())

    ak_centre = client.get(f"/api/v1/papers/{paper_id}/answer-key")
    assert ak_centre.status_code == 403

    gen_centre = client.post(
        "/api/v1/papers/generate",
        json={
            "exam_id": "EXAM-2026-03",
            "subject_code": "SCI101",
            "topic_distribution": topic_dist,
            "setter_ids": setters,
            "total_marks": 90,
        },
    )
    assert gen_centre.status_code == 403

    # Trustee also forbidden from confidential answer key
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        uid="trustee-1",
        email="trustee1@example.com",
        role=UserRole.TRUSTEE,
    )
    ak_trustee = client.get("/api/v1/papers/Set_23/answer-key")
    assert ak_trustee.status_code == 403
    val_archive = client.post(
        "/api/v1/papers/validate",
        json={"set_id": "Set_23"},
    )
    assert val_archive.status_code == 200
    assert val_archive.json()["valid"] is False
    assert val_archive.json()["subject_matter_verified"] is False
