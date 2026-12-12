"""AI leak normalization, zero-width watermark extraction, threshold classification, and similarity scoring."""

from __future__ import annotations

import importlib.util
import math
import re
from collections import Counter
from dataclasses import dataclass

from app.modules.paper_engine.watermarker import strip_watermarks, trace_watermarks

_WORD_RE = re.compile(r"[a-z0-9]+")
DEFAULT_SEMANTIC_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


@dataclass(frozen=True)
class ThresholdConfig:
    """Similarity classification thresholds preserved from ghost_paper.leak_detection."""

    exact_threshold: float = 0.92
    paraphrase_threshold: float = 0.78
    suspicious_threshold: float = 0.65


def normalize_for_matching(text: str) -> str:
    cleaned = re.sub(r"[^\w\s]", " ", strip_watermarks(text).strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def extract_embedded_centres(text: str) -> list[str]:
    """Extract zero-width Unicode centre_ids embedded in leaked text."""
    return trace_watermarks(text)


def extract_candidate_lines(suspected_text: str) -> list[str]:
    return [line.strip() for line in suspected_text.splitlines() if len(strip_watermarks(line).strip()) >= 8]


def cosine_token_similarity(text_a: str, text_b: str) -> float:
    """Compute normalized token-frequency cosine similarity in [0.0, 1.0]."""
    norm_a = normalize_for_matching(text_a)
    norm_b = normalize_for_matching(text_b)
    if not norm_a or not norm_b:
        return 0.0
    if norm_a == norm_b:
        return 1.0

    tokens_a = _WORD_RE.findall(norm_a)
    tokens_b = _WORD_RE.findall(norm_b)
    if not tokens_a or not tokens_b:
        return 0.0

    vec_a = Counter(tokens_a)
    vec_b = Counter(tokens_b)
    shared = set(vec_a.keys()) & set(vec_b.keys())
    dot = sum(vec_a[t] * vec_b[t] for t in shared)
    mag_a = math.sqrt(sum(v * v for v in vec_a.values()))
    mag_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if mag_a == 0.0 or mag_b == 0.0:
        return 0.0
    return min(1.0, max(0.0, dot / (mag_a * mag_b)))


def classify_similarity(
    score: float,
    is_exact_text: bool,
    thresholds: ThresholdConfig | None = None,
) -> str:
    """Classify a similarity score into EXACT_MATCH / PARAPHRASED_LEAK / SUSPICIOUS / NO_LEAK."""
    cfg = thresholds or ThresholdConfig()
    if is_exact_text or score >= cfg.exact_threshold:
        return "EXACT_MATCH"
    if score >= cfg.paraphrase_threshold:
        return "PARAPHRASED_LEAK"
    if score >= cfg.suspicious_threshold:
        return "SUSPICIOUS"
    return "NO_LEAK"


def compute_overall_risk(
    *,
    exact_count: int,
    paraphrased_count: int,
    suspicious_count: int,
    total_reference: int,
) -> str:
    """Compute overall leak severity matching Member 3 leak_detection risk tiers."""
    confirmed = exact_count + paraphrased_count
    if exact_count >= 1 or (total_reference > 0 and confirmed / total_reference >= 0.30):
        return "CRITICAL"
    if paraphrased_count >= 1:
        return "HIGH"
    if suspicious_count >= 1:
        return "MEDIUM"
    return "LOW"


def build_recommendations(overall_risk: str) -> list[str]:
    """Generate human-review recommendations aligned to leak severity."""
    if overall_risk == "CRITICAL":
        return [
            "Immediately quarantine the compromised question paper set and switch to a backup set.",
            "Audit centre-level package distribution logs and revoke active offline authorization nonces.",
            "Preserve matched watermark provenance for mandatory human investigation review.",
        ]
    if overall_risk == "HIGH":
        return [
            "Escalate paraphrased matches for human subject-matter expert review.",
            "Review centre distribution logs and prepare contingency backup paper.",
        ]
    if overall_risk == "MEDIUM":
        return [
            "Monitor flagged sources and verify whether overlaps stem from standard syllabus phrasing.",
        ]
    return [
        "No leak matches exceeded forensic detection thresholds.",
    ]


def has_semantic_encoder() -> bool:
    """Return True only if optional sentence_transformers + numpy dependencies are installed."""
    return (
        importlib.util.find_spec("sentence_transformers") is not None
        and importlib.util.find_spec("numpy") is not None
    )
