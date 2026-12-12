from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class PaperQuestionRecord(BaseModel):
    """Student-safe MCQ record (strictly excludes answer key and explanation)."""

    question_number: int = Field(..., ge=1)
    question_id: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1)
    topic: str = Field(..., min_length=1)
    question: str = Field(..., min_length=1)
    option_A: str = Field(..., min_length=1)
    option_B: str = Field(..., min_length=1)
    option_C: str = Field(..., min_length=1)
    option_D: str = Field(..., min_length=1)
    difficulty: Literal["Easy", "Medium", "Hard"] | None = None
    setter_id: str | None = None


class AnswerKeyRecord(BaseModel):
    """Confidential answer key record stored separately from student papers."""

    question_id: str = Field(..., min_length=1)
    correct_option: Literal["A", "B", "C", "D"]
    explanation: str = ""


class QuestionBankEntry(BaseModel):
    """Full source question record used internally for validation and generation."""

    question_id: str = Field(..., min_length=1)
    subject: str = Field(default="General", min_length=1)
    topic: str = Field(..., min_length=1)
    question: str = Field(..., min_length=1)
    option_A: str = Field(..., min_length=1)
    option_B: str = Field(..., min_length=1)
    option_C: str = Field(..., min_length=1)
    option_D: str = Field(..., min_length=1)
    correct_option: Literal["A", "B", "C", "D"]
    explanation: str = ""
    difficulty: Literal["Easy", "Medium", "Hard"] | None = None
    setter_id: str | None = None


class ValidationCheckItem(BaseModel):
    name: str
    passed: bool
    detail: str


class PaperValidationReport(BaseModel):
    source_id: str
    valid: bool
    total_questions: int
    unique_question_ids: int
    unique_question_texts: int
    duplicate_question_ids: int
    duplicate_question_texts: int
    invalid_options_count: int
    missing_or_invalid_answers_count: int
    topic_counts: dict[str, int]
    difficulty_metadata_present: bool
    setter_metadata_present: bool
    checks: list[ValidationCheckItem]
    subject_matter_verified: bool = False
    disclaimer: str = (
        "Structural and constraint validation only; subject-matter correctness requires human review."
    )


class ArchiveSetMetadata(BaseModel):
    set_id: str
    set_number: int
    is_original_set: bool
    question_count: int
    answer_key_count: int
    topics_count: int
    duplicate_question_texts: int
    student_paper_sha256: str
    validation_valid: bool


class LoadedPaperSet(BaseModel):
    metadata: ArchiveSetMetadata
    questions: list[PaperQuestionRecord]
    answer_keys: list[AnswerKeyRecord]
    validation: PaperValidationReport


class StoredGeneratedPaper(BaseModel):
    paper_id: str
    exam_id: str
    subject_code: str
    version: int = 1
    status: Literal["draft", "validated", "watermarked", "sealed"] = "validated"
    created_at_utc: datetime
    paper_sha256: str
    questions: list[PaperQuestionRecord]
    topic_distribution: dict[str, int]
    setter_distribution: dict[str, int]
    difficulty_distribution: dict[str, int]
    validation: PaperValidationReport
    created_by_uid: str = "system"
    assigned_centre_ids: list[str] = Field(default_factory=list)
    released: bool = False


class T5ModelStatus(BaseModel):
    model_name: str
    transformers_installed: bool
    torch_installed: bool
    download_enabled: bool
    loaded: bool
    device: str
    fallback_reason: str | None = None
