from typing import Literal

from pydantic import BaseModel, Field, model_validator


class FingerprintRegisterRequest(BaseModel):
    paper_id: str = Field(..., min_length=1, max_length=64)
    centre_id: str = Field(..., min_length=1, max_length=64)
    variant_hash: str = Field(..., min_length=16, max_length=128)
    embedding_version: str | None = Field(default=None, max_length=32)


class FingerprintRegisterResponse(BaseModel):
    registered: bool
    paper_id: str
    centre_id: str


class LeakScanRequest(BaseModel):
    exam_id: str = Field(..., min_length=1, max_length=64)
    document_name: str = Field(..., min_length=1, max_length=255)
    document_mime_type: Literal["text/plain", "application/pdf", "image/png", "image/jpeg"] = (
        "text/plain"
    )
    suspected_text: str | None = Field(default=None, min_length=1)
    document_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    source_label: str | None = Field(default=None, max_length=120)

    @model_validator(mode="after")
    def validate_input_present(self) -> "LeakScanRequest":
        if not self.suspected_text and not self.document_sha256:
            raise ValueError("Either suspected_text or document_sha256 must be provided")
        return self


class LeakMatchItem(BaseModel):
    paper_id: str
    question_id: str | None = None
    centre_id: str | None = None
    candidate_source: str | None = None
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    similarity_score: float = Field(..., ge=0.0, le=1.0)
    matched_fingerprint: str | None = None
    classification: Literal["EXACT_MATCH", "PARAPHRASED_LEAK", "SUSPICIOUS", "NO_LEAK"] | None = None


class LeakTraceReportResponse(BaseModel):
    scan_id: str
    exam_id: str
    document_name: str
    investigation_status: Literal["queued", "completed", "inconclusive", "confirmed_leak"]
    leak_detected: bool
    overall_risk: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = "LOW"
    detection_mode: Literal["token_cosine", "semantic_embeddings", "fingerprint_only"] = "token_cosine"
    recommendations: list[str] = Field(default_factory=list)
    matches: list[LeakMatchItem]


class LeakageThresholdsInput(BaseModel):
    exact_threshold: float = Field(default=0.95, ge=0.70, le=1.0)
    near_duplicate_threshold: float = Field(default=0.80, ge=0.50, le=0.99)
    semantic_threshold: float = Field(default=0.55, ge=0.30, le=0.95)


class BankReferenceQuestionInput(BaseModel):
    question_id: str = Field(..., min_length=1, max_length=64)
    set_id: str = Field(default="BANK", min_length=1, max_length=64)
    topic: str = Field(default="General", min_length=1, max_length=120)
    question: str = Field(..., min_length=5, max_length=2000)


class PaperLeakageAnalyzeRequest(BaseModel):
    exam_id: str = Field(..., min_length=1, max_length=64)
    paper_id: str = Field(..., min_length=1, max_length=64)
    reference_set_ids: list[str] | None = None
    paper_questions: list[BankReferenceQuestionInput] | None = None
    bank_questions: list[BankReferenceQuestionInput] | None = None
    thresholds: LeakageThresholdsInput = Field(default_factory=LeakageThresholdsInput)


class QuestionLeakEvidenceItem(BaseModel):
    question_id: str
    question_number: int
    topic: str
    question_stem: str
    match_category: Literal["exact_match", "near_duplicate", "semantic_similarity", "no_match"]
    similarity_score: float = Field(..., ge=0.0, le=1.0)
    ngram_overlap_score: float = Field(..., ge=0.0, le=1.0)
    matched_source_set_id: str | None = None
    matched_source_question_id: str | None = None
    matched_source_stem: str | None = None
    evidence_note: str


class TopicLeakageBreakdown(BaseModel):
    topic: str
    paper_questions_count: int
    exact_count: int
    near_duplicate_count: int
    semantic_count: int
    overlap_percentage: float


class PaperLeakageAnalysisResponse(BaseModel):
    analysis_id: str
    exam_id: str
    paper_id: str
    total_paper_questions: int
    total_bank_questions: int
    exact_match_count: int
    near_duplicate_count: int
    semantic_similarity_count: int
    no_match_count: int
    exact_match_percentage: float
    near_duplicate_percentage: float
    semantic_similarity_percentage: float
    overall_overlap_percentage: float
    denominator_definition: str
    thresholds_used: LeakageThresholdsInput
    detection_mode: str
    evaluation_disclaimer: str
    topic_breakdown: list[TopicLeakageBreakdown]
    question_evidence: list[QuestionLeakEvidenceItem]
    generated_at_utc: str
