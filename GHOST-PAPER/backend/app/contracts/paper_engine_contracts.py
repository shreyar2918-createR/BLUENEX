from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.modules.paper_engine.schemas import (
    AnswerKeyRecord,
    ArchiveSetMetadata,
    PaperQuestionRecord,
    PaperValidationReport,
    QuestionBankEntry,
    T5ModelStatus,
)


class QuestionItem(BaseModel):
    question_id: str = Field(..., min_length=1, max_length=64)
    prompt: str = Field(..., min_length=1)
    marks: int = Field(..., gt=0)
    topic: str = Field(..., min_length=1, max_length=120)
    setter_id: str = Field(..., min_length=1, max_length=64)
    difficulty: Literal["easy", "medium", "hard"]


class PaperGenerateRequest(BaseModel):
    exam_id: str = Field(..., min_length=1, max_length=64)
    subject_code: str = Field(..., min_length=1, max_length=32)
    topic_distribution: dict[str, int] = Field(..., min_length=1)
    setter_ids: list[str] = Field(..., min_length=1)
    total_questions: int = Field(default=90, ge=1, le=90)
    questions_per_topic: int = Field(default=9, ge=1, le=9)
    max_questions_per_setter: int = Field(default=6, ge=1, le=6)
    difficulty_distribution: dict[Literal["easy", "medium", "hard"], int] | None = None
    total_marks: int = Field(..., gt=0)
    question_pool: list[QuestionBankEntry] | None = None
    seed: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def validate_distributions(self) -> "PaperGenerateRequest":
        for topic, count in self.topic_distribution.items():
            if not topic.strip():
                raise ValueError("Topic names must not be empty")
            if count <= 0 or count > self.questions_per_topic:
                raise ValueError(
                    f"Topic '{topic}' count must be between 1 and {self.questions_per_topic}"
                )
        if sum(self.topic_distribution.values()) != self.total_questions:
            raise ValueError("Sum of topic_distribution counts must equal total_questions")
        if len(self.setter_ids) * self.max_questions_per_setter < self.total_questions:
            raise ValueError(
                "Insufficient setters to satisfy max_questions_per_setter constraint"
            )
        if self.difficulty_distribution is not None:
            if any(v < 0 for v in self.difficulty_distribution.values()):
                raise ValueError("Difficulty counts must be non-negative")
            if sum(self.difficulty_distribution.values()) != self.total_questions:
                raise ValueError(
                    "Sum of difficulty_distribution counts must equal total_questions"
                )
        return self


class PaperDraftResponse(BaseModel):
    paper_id: str
    exam_id: str
    version: int = Field(..., ge=1)
    status: Literal["draft", "validated", "watermarked", "sealed"]
    validation_status: Literal["pending", "valid", "invalid"]
    total_questions: int = Field(..., ge=1)
    topic_distribution: dict[str, int]
    setter_distribution: dict[str, int]
    difficulty_distribution: dict[str, int] | None = None
    paper_sha256: str | None = None
    questions: list[QuestionItem]
    validation: PaperValidationReport | None = None


class ArchiveSetListResponse(BaseModel):
    total_sets: int = Field(..., ge=0)
    original_set_id: str
    sets: list[ArchiveSetMetadata]


class PaperMetadataResponse(BaseModel):
    paper_id: str
    source: Literal["archive", "generated"]
    exam_id: str | None = None
    set_number: int | None = None
    is_original_set: bool = False
    question_count: int = Field(..., ge=0)
    topics_count: int = Field(..., ge=0)
    topic_distribution: dict[str, int]
    setter_distribution: dict[str, int] | None = None
    difficulty_distribution: dict[str, int] | None = None
    paper_sha256: str
    validation_valid: bool
    has_answer_key: bool


class StudentPaperResponse(BaseModel):
    """Student/centre-safe paper view: never includes correct_option or explanation."""

    paper_id: str
    source: Literal["archive", "generated"]
    set_number: int | None = None
    is_original_set: bool = False
    exam_id: str | None = None
    question_count: int = Field(..., ge=0)
    paper_sha256: str
    questions: list[PaperQuestionRecord]
    validation: PaperValidationReport
    answer_key_included: bool = False


class PaperPreviewResponse(BaseModel):
    paper_id: str
    source: Literal["archive", "generated"]
    question_count: int = Field(..., ge=0)
    sample_size: int = Field(..., ge=0)
    questions: list[PaperQuestionRecord]
    validation: PaperValidationReport
    answer_key_included: bool = False


class ConfidentialAnswerKeyResponse(BaseModel):
    paper_id: str
    source: Literal["archive", "generated"]
    answer_key_count: int = Field(..., ge=0)
    confidential: bool = True
    answer_keys: list[AnswerKeyRecord]


class PaperValidateRequest(BaseModel):
    set_id: str | None = Field(default=None, min_length=1, max_length=64)
    paper_id: str | None = Field(default=None, min_length=1, max_length=64)
    questions: list[PaperQuestionRecord] | None = None
    answer_keys: list[AnswerKeyRecord] | None = None
    expected_topics: int = Field(default=10, ge=1, le=50)
    per_topic: int = Field(default=9, ge=1, le=50)
    per_difficulty: int = Field(default=3, ge=0, le=50)
    max_per_setter: int = Field(default=6, ge=1, le=50)
    require_difficulty_and_setter: bool = False

    @model_validator(mode="after")
    def validate_target(self) -> "PaperValidateRequest":
        if not self.set_id and not self.paper_id and not self.questions:
            raise ValueError("Provide set_id, paper_id, or questions to validate.")
        return self


class T5StemGenerateRequest(BaseModel):
    context: str = Field(..., min_length=10, max_length=2000)
    difficulty: Literal["easy", "medium", "hard"] = "medium"
    qtype: str = Field(default="multiple choice question", min_length=1, max_length=80)
    answer: str = Field(default="", max_length=200)
    max_length: int = Field(default=128, ge=16, le=256)
    num_beams: int = Field(default=4, ge=1, le=8)


class T5StemGenerateResponse(BaseModel):
    model_name: str
    prompt_used: str
    generated_question: str
    note: str = (
        "Generated stem only from Avinash250325/T5BaseQuestionGeneration; "
        "requires human review and does not fabricate options or answer keys."
    )


T5ModelStatusResponse = T5ModelStatus


class WatermarkEmbedRequest(BaseModel):
    paper_id: str = Field(..., min_length=1, max_length=64)
    centre_ids: list[str] = Field(..., min_length=1)


class SealPaperResponse(BaseModel):
    paper_id: str
    exam_id: str
    sealed_sha256: str = Field(..., min_length=64, max_length=64)
    centre_count: int = Field(default=0, ge=0)
    status: str
