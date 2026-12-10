"""AI Leak Detection engine using semantic similarity (all-MiniLM-L6-v2)."""

from .detector import (
    DEFAULT_MODEL_NAME,
    EmbeddingEncoder,
    LeakDetector,
    classify_similarity,
    normalize_question_text,
)
from .models import (
    LeakClassification,
    LeakInvestigationReport,
    QuestionMatch,
    ReferenceQuestion,
    ReportSummary,
    RiskSeverity,
    SuspectFinding,
    SuspectQuestion,
    ThresholdConfig,
)
from .report import (
    render_report_html,
    render_report_json,
    render_report_markdown,
    save_report_bundle,
)

__all__ = [
    "DEFAULT_MODEL_NAME",
    "EmbeddingEncoder",
    "LeakClassification",
    "LeakDetector",
    "LeakInvestigationReport",
    "QuestionMatch",
    "ReferenceQuestion",
    "ReportSummary",
    "RiskSeverity",
    "SuspectFinding",
    "SuspectQuestion",
    "ThresholdConfig",
    "classify_similarity",
    "normalize_question_text",
    "render_report_html",
    "render_report_json",
    "render_report_markdown",
    "save_report_bundle",
]
