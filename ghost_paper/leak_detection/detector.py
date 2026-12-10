"""Semantic leak detection using sentence-transformers/all-MiniLM-L6-v2."""

from __future__ import annotations

import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Protocol, Sequence

import numpy as np

from ghost_paper.offline_system.models import (
    EncryptedPackage,
    QuestionPaper,
    SignedAuthToken,
)
from ghost_paper.offline_system.validator import OfflinePackageValidator
from ghost_paper.offline_system.watermark import strip_watermarks, trace_watermarks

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

DEFAULT_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
_ENCODER_CACHE: dict[str, EmbeddingEncoder] = {}
_ENCODER_LOCK = threading.Lock()


class EmbeddingEncoder(Protocol):
    """Protocol for embedding models (allows dependency injection in tests)."""

    def encode(
        self,
        sentences: list[str],
        normalize_embeddings: bool = True,
    ) -> np.ndarray: ...


def normalize_question_text(text: str) -> str:
    """Normalize whitespace, casing, and punctuation for exact-text comparison."""
    cleaned = re.sub(r"[^\w\s]", " ", strip_watermarks(text).strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def classify_similarity(
    score: float,
    is_exact_text: bool,
    thresholds: ThresholdConfig,
) -> LeakClassification:
    """Map a cosine similarity score and exact-text flag to a LeakClassification."""
    if is_exact_text or score >= thresholds.exact_threshold:
        return LeakClassification.EXACT_MATCH
    if score >= thresholds.paraphrase_threshold:
        return LeakClassification.PARAPHRASED_LEAK
    if score >= thresholds.suspicious_threshold:
        return LeakClassification.SUSPICIOUS
    return LeakClassification.NO_LEAK


def _compute_overall_risk(
    exact_count: int,
    paraphrased_count: int,
    suspicious_count: int,
    total_reference: int,
) -> RiskSeverity:
    confirmed = exact_count + paraphrased_count
    if exact_count >= 1 or (total_reference > 0 and confirmed / total_reference >= 0.30):
        return RiskSeverity.CRITICAL
    if paraphrased_count >= 1:
        return RiskSeverity.HIGH
    if suspicious_count >= 1:
        return RiskSeverity.MEDIUM
    return RiskSeverity.LOW


def _build_recommendations(summary: ReportSummary) -> list[str]:
    if summary.overall_risk == RiskSeverity.CRITICAL:
        return [
            "Immediately quarantine the compromised question paper set and switch to a backup set.",
            "Audit centre-level package distribution logs and revoke active authorization tokens.",
            "Preserve all matched suspect sources and timestamps as forensic evidence.",
        ]
    if summary.overall_risk == RiskSeverity.HIGH:
        return [
            "Escalate paraphrased matches for human subject-matter expert review.",
            "Review access logs for the affected exam and prepare contingency paper.",
        ]
    if summary.overall_risk == RiskSeverity.MEDIUM:
        return [
            "Monitor flagged sources for additional corroborating questions.",
            "Verify whether suspicious overlaps stem from standard syllabus phrasing.",
        ]
    return [
        "No semantic or exact leaks detected above configured thresholds.",
        "Continue routine pre-exam monitoring.",
    ]


class LeakDetector:
    """Detects exact and paraphrased question leaks using semantic embeddings."""

    def __init__(
        self,
        model_name: str = DEFAULT_MODEL_NAME,
        encoder: EmbeddingEncoder | None = None,
    ) -> None:
        self.model_name = model_name
        self._injected_encoder = encoder

    def _get_encoder(self) -> EmbeddingEncoder:
        """Return injected encoder or a thread-safe cached SentenceTransformer instance."""
        if self._injected_encoder is not None:
            return self._injected_encoder
        if self.model_name not in _ENCODER_CACHE:
            with _ENCODER_LOCK:
                if self.model_name not in _ENCODER_CACHE:
                    from sentence_transformers import SentenceTransformer

                    try:
                        _ENCODER_CACHE[self.model_name] = SentenceTransformer(
                            self.model_name, local_files_only=True
                        )
                    except Exception:
                        _ENCODER_CACHE[self.model_name] = SentenceTransformer(self.model_name)
        return _ENCODER_CACHE[self.model_name]

    def detect(
        self,
        reference_questions: Sequence[ReferenceQuestion],
        suspect_questions: Sequence[SuspectQuestion],
        exam_id: str,
        subject: str,
        thresholds: ThresholdConfig | None = None,
        centre_id: str | None = None,
        top_k: int = 3,
    ) -> LeakInvestigationReport:
        """Compare suspect questions against reference questions and return a report."""
        if not reference_questions:
            raise ValueError("reference_questions must not be empty.")
        if not suspect_questions:
            raise ValueError("suspect_questions must not be empty.")

        cfg = thresholds or ThresholdConfig()
        encoder = self._get_encoder()

        ref_texts = [strip_watermarks(q.text) for q in reference_questions]
        sus_texts = [strip_watermarks(q.text) for q in suspect_questions]

        ref_embeddings = np.atleast_2d(
            np.asarray(encoder.encode(ref_texts, normalize_embeddings=True), dtype=np.float32)
        )
        sus_embeddings = np.atleast_2d(
            np.asarray(encoder.encode(sus_texts, normalize_embeddings=True), dtype=np.float32)
        )

        # Ensure L2 normalization even if a custom encoder didn't normalize
        ref_norms = np.linalg.norm(ref_embeddings, axis=1, keepdims=True)
        sus_norms = np.linalg.norm(sus_embeddings, axis=1, keepdims=True)
        ref_embeddings = ref_embeddings / np.maximum(ref_norms, 1e-12)
        sus_embeddings = sus_embeddings / np.maximum(sus_norms, 1e-12)

        similarity_matrix = np.matmul(sus_embeddings, ref_embeddings.T)
        ref_normalized = [normalize_question_text(q.text) for q in reference_questions]

        findings: list[SuspectFinding] = []
        traced_all: set[str] = set()
        exact_count = 0
        paraphrase_count = 0
        suspicious_count = 0
        no_leak_count = 0

        for s_idx, suspect in enumerate(suspect_questions):
            sus_norm = normalize_question_text(suspect.text)
            sus_traced = trace_watermarks(suspect.text)
            traced_all.update(sus_traced)
            scores = similarity_matrix[s_idx]
            ranked_indices = np.argsort(-scores)[: max(1, min(top_k, len(reference_questions)))]

            candidates: list[QuestionMatch] = []
            for r_idx in ranked_indices:
                r_int = int(r_idx)
                ref_q = reference_questions[r_int]
                score = float(np.clip(scores[r_int], -1.0, 1.0))
                is_exact = sus_norm == ref_normalized[r_int]
                classification = classify_similarity(score, is_exact, cfg)
                candidates.append(
                    QuestionMatch(
                        reference_question_id=ref_q.question_id,
                        reference_text=ref_q.text,
                        reference_section=ref_q.section,
                        similarity_score=round(score, 4),
                        normalized_text_exact=is_exact,
                        classification=classification,
                    )
                )

            best = candidates[0]
            if best.classification == LeakClassification.EXACT_MATCH:
                exact_count += 1
            elif best.classification == LeakClassification.PARAPHRASED_LEAK:
                paraphrase_count += 1
            elif best.classification == LeakClassification.SUSPICIOUS:
                suspicious_count += 1
            else:
                no_leak_count += 1

            findings.append(
                SuspectFinding(
                    suspect_id=suspect.suspect_id,
                    suspect_text=strip_watermarks(suspect.text),
                    source=suspect.source,
                    classification=best.classification,
                    highest_similarity=best.similarity_score,
                    best_match=best,
                    top_candidates=candidates,
                    traced_centres=sus_traced,
                )
            )

        confirmed = exact_count + paraphrase_count
        leak_pct = round((confirmed / len(suspect_questions)) * 100.0, 2)
        overall_risk = _compute_overall_risk(
            exact_count=exact_count,
            paraphrased_count=paraphrase_count,
            suspicious_count=suspicious_count,
            total_reference=len(reference_questions),
        )

        summary = ReportSummary(
            total_reference_questions=len(reference_questions),
            total_suspect_questions=len(suspect_questions),
            exact_match_count=exact_count,
            paraphrased_leak_count=paraphrase_count,
            suspicious_count=suspicious_count,
            no_leak_count=no_leak_count,
            confirmed_leak_count=confirmed,
            leak_percentage=leak_pct,
            overall_risk=overall_risk,
        )

        return LeakInvestigationReport(
            report_id=f"REP-{uuid.uuid4().hex[:12].upper()}",
            exam_id=exam_id,
            subject=subject,
            centre_id=centre_id,
            model_name=self.model_name,
            thresholds=cfg,
            generated_at=datetime.now(timezone.utc),
            summary=summary,
            findings=findings,
            recommendations=_build_recommendations(summary),
            traced_centres=sorted(traced_all),
        )

    def detect_from_paper(
        self,
        paper: QuestionPaper,
        suspect_questions: Sequence[SuspectQuestion],
        thresholds: ThresholdConfig | None = None,
        centre_id: str | None = None,
        top_k: int = 3,
    ) -> LeakInvestigationReport:
        """Run leak detection directly against a plaintext QuestionPaper."""
        refs = [
            ReferenceQuestion(
                question_id=q.question_id,
                text=q.text,
                section=q.section,
                marks=q.marks,
            )
            for q in paper.questions
        ]
        return self.detect(
            reference_questions=refs,
            suspect_questions=suspect_questions,
            exam_id=paper.exam_id,
            subject=paper.subject,
            thresholds=thresholds,
            centre_id=centre_id,
            top_k=top_k,
        )

    def detect_from_encrypted_package(
        self,
        package: EncryptedPackage,
        token: SignedAuthToken,
        expected_centre_id: str,
        aes_key_b64: str,
        authority_public_key_b64: str,
        suspect_questions: Sequence[SuspectQuestion],
        thresholds: ThresholdConfig | None = None,
        top_k: int = 3,
    ) -> LeakInvestigationReport:
        """Validate & decrypt a .ghostpkg package in-memory, then run leak detection."""
        validator = OfflinePackageValidator(authority_public_key_b64=authority_public_key_b64)
        validation = validator.validate_and_decrypt(
            package=package,
            token=token,
            expected_centre_id=expected_centre_id,
            aes_key_b64=aes_key_b64,
        )
        if not validation.valid or validation.paper is None:
            raise ValueError(
                f"Offline package validation failed ({validation.status_code.value}): {validation.reason}"
            )
        return self.detect_from_paper(
            paper=validation.paper,
            suspect_questions=suspect_questions,
            thresholds=thresholds,
            centre_id=expected_centre_id,
            top_k=top_k,
        )
