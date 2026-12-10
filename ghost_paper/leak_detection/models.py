"""Data models for the GHOST PAPER AI Leak Detection engine."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator


class LeakClassification(str, Enum):
    """Classification of a suspect question against the reference question bank."""

    EXACT_MATCH = "EXACT_MATCH"
    PARAPHRASED_LEAK = "PARAPHRASED_LEAK"
    SUSPICIOUS = "SUSPICIOUS"
    NO_LEAK = "NO_LEAK"


class RiskSeverity(str, Enum):
    """Overall investigation risk level."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ThresholdConfig(BaseModel):
    """Configurable similarity thresholds per exam or subject."""

    exact_threshold: float = Field(default=0.95, ge=0.0, le=1.0)
    paraphrase_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    suspicious_threshold: float = Field(default=0.60, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_order(self) -> "ThresholdConfig":
        if not (self.suspicious_threshold <= self.paraphrase_threshold <= self.exact_threshold):
            raise ValueError(
                "Thresholds must satisfy: suspicious_threshold <= paraphrase_threshold <= exact_threshold"
            )
        return self


class ReferenceQuestion(BaseModel):
    """An official question from the exam paper or question bank."""

    question_id: str = Field(..., min_length=1)
    text: str = Field(..., min_length=1)
    section: str = Field(default="A")
    marks: Optional[float] = Field(default=None, gt=0)


class SuspectQuestion(BaseModel):
    """A question found in an external/leaked source to be checked."""

    suspect_id: str = Field(..., min_length=1)
    text: str = Field(..., min_length=1)
    source: str = Field(default="unknown", description="Where the suspect text was found")
    metadata: dict[str, Any] = Field(default_factory=dict)


class QuestionMatch(BaseModel):
    """Similarity match between a suspect question and a reference question."""

    reference_question_id: str
    reference_text: str
    reference_section: str
    similarity_score: float = Field(..., ge=-1.0, le=1.0)
    normalized_text_exact: bool = False
    classification: LeakClassification


class SuspectFinding(BaseModel):
    """Detection outcome for a single suspect question."""

    suspect_id: str
    suspect_text: str
    source: str
    classification: LeakClassification
    highest_similarity: float
    best_match: Optional[QuestionMatch] = None
    top_candidates: list[QuestionMatch] = Field(default_factory=list)
    traced_centres: list[str] = Field(default_factory=list)


class ReportSummary(BaseModel):
    """Aggregate statistics for a leak investigation."""

    total_reference_questions: int
    total_suspect_questions: int
    exact_match_count: int
    paraphrased_leak_count: int
    suspicious_count: int
    no_leak_count: int
    confirmed_leak_count: int
    leak_percentage: float
    overall_risk: RiskSeverity


class LeakInvestigationReport(BaseModel):
    """Complete structured investigation report for an exam leak check."""

    report_id: str
    exam_id: str
    subject: str
    centre_id: Optional[str] = None
    model_name: str
    thresholds: ThresholdConfig
    generated_at: datetime
    summary: ReportSummary
    findings: list[SuspectFinding]
    recommendations: list[str]
    traced_centres: list[str] = Field(default_factory=list)
