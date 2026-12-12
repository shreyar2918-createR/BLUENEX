"""Forensic leak investigation pipeline matching SHA-256 fingerprints, watermarks, and question stems."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timezone

from app.contracts.ai_leak_contracts import LeakMatchItem, LeakScanRequest, LeakTraceReportResponse
from app.core.roles import UserRole
from app.modules.ai_leak.detector import (
    ThresholdConfig,
    build_recommendations,
    classify_similarity,
    compute_overall_risk,
    cosine_token_similarity,
    extract_candidate_lines,
    extract_embedded_centres,
    normalize_for_matching,
)
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import get_watermark_store, strip_watermarks
from app.modules.security.audit_logger import get_security_audit_logger


def format_scan_report_markdown(scan_report: dict[str, object]) -> str:
    """Render a student/answer-key-safe forensic Markdown report for Investigation Team review."""
    lines = [
        f"# CIPHERVAULT — Leak Investigation Report (`{scan_report['scan_id']}`)",
        "",
        f"- **Exam ID:** `{scan_report['exam_id']}`",
        f"- **Document:** `{scan_report['document_name']}`",
        f"- **Generated At (UTC):** {scan_report.get('generated_at_utc', '')}",
        f"- **Investigation Status:** `{scan_report['investigation_status']}`",
        f"- **Overall Risk:** **{scan_report.get('overall_risk', 'LOW')}**",
        f"- **Detection Mode:** `{scan_report.get('detection_mode', 'token_cosine')}`",
        "",
        "## Matched Findings (Requires Mandatory Human Review)",
    ]
    matches = scan_report.get("matches") or []
    if not matches:
        lines.append("- No leak matches exceeded threshold.")
    else:
        for m in matches:
            if isinstance(m, dict):
                lines.append(
                    f"- Paper `{m.get('paper_id')}` | Question `{m.get('question_id') or 'N/A'}` | "
                    f"Centre `{m.get('centre_id') or 'Unknown'}` | "
                    f"Classification `{m.get('classification') or 'N/A'}` | "
                    f"Similarity `{m.get('similarity_score')}` | Confidence `{m.get('confidence_score')}`"
                )
    recs = scan_report.get("recommendations") or []
    if recs:
        lines.append("")
        lines.append("## Recommendations")
        for rec in recs:
            lines.append(f"- {rec}")
    return "\n".join(lines) + "\n"


def investigate_suspected_leak(
    payload: LeakScanRequest,
    *,
    actor_uid: str,
    actor_role: UserRole,
) -> LeakTraceReportResponse:
    """Inspect suspected leaked text or SHA-256 against registered variants and student papers only."""
    scan_id = f"SCN-{secrets.token_hex(6).upper()}"
    registry = get_fingerprint_registry()
    wm_store = get_watermark_store()
    repo = get_paper_repository()
    thresholds = ThresholdConfig()

    matches: list[LeakMatchItem] = []
    exact_count = 0
    paraphrased_count = 0
    suspicious_count = 0
    reference_count = 0

    suspected_sha256 = payload.document_sha256.strip().lower() if payload.document_sha256 else None
    if suspected_sha256 is None and payload.suspected_text:
        suspected_sha256 = hashlib.sha256(payload.suspected_text.encode("utf-8")).hexdigest()

    # 1. Exact document SHA-256 / registered variant fingerprint check
    if suspected_sha256:
        reg_hit = registry.lookup_by_hash(suspected_sha256)
        if reg_hit is not None:
            exact_count += 1
            matches.append(
                LeakMatchItem(
                    paper_id=reg_hit.paper_id,
                    question_id=None,
                    centre_id=reg_hit.centre_id,
                    candidate_source=f"Registered SHA-256 variant fingerprint ({reg_hit.centre_id})",
                    confidence_score=1.0,
                    similarity_score=1.0,
                    matched_fingerprint=reg_hit.variant_hash,
                    classification="EXACT_MATCH",
                )
            )

    # 2. Zero-width Unicode watermark trace & question-stem matching across student-safe papers
    embedded_centres: list[str] = []
    if payload.suspected_text:
        embedded_centres = extract_embedded_centres(payload.suspected_text)

        # Build bounded reference question index from generated papers + archive sets (no answer keys!)
        reference_items: list[tuple[str, str, str]] = []  # (paper_id, question_id, stem)
        for stored_paper in repo.list_generated_papers():
            if stored_paper.exam_id == payload.exam_id or not reference_items:
                for q in stored_paper.questions:
                    reference_items.append((stored_paper.paper_id, q.question_id, q.question))

        # Check Set_23 (original archive benchmark set) if exam_id references it or as baseline reference
        for set_id, loaded in repo.get_archive_sets().items():
            if set_id == "Set_23" or set_id == payload.exam_id:
                for q in loaded.questions:
                    reference_items.append((set_id, q.question_id, q.question))

        reference_count = len(reference_items)
        lines = extract_candidate_lines(payload.suspected_text)
        seen_pairs: set[tuple[str, str | None]] = {(m.paper_id, m.question_id) for m in matches}

        for line in lines[:50]:
            stripped_line = strip_watermarks(line)
            norm_line = normalize_for_matching(stripped_line)
            best_score = 0.0
            best_exact = False
            best_ref: tuple[str, str, str] | None = None

            for ref_pid, ref_qid, ref_stem in reference_items:
                if normalize_for_matching(ref_stem) == norm_line:
                    best_score = 1.0
                    best_exact = True
                    best_ref = (ref_pid, ref_qid, ref_stem)
                    break
                sim = cosine_token_similarity(stripped_line, ref_stem)
                if sim > best_score:
                    best_score = sim
                    best_ref = (ref_pid, ref_qid, ref_stem)

            if best_ref is not None and best_score >= thresholds.suspicious_threshold:
                classification = classify_similarity(best_score, best_exact, thresholds)
                if classification == "EXACT_MATCH":
                    exact_count += 1
                elif classification == "PARAPHRASED_LEAK":
                    paraphrased_count += 1
                elif classification == "SUSPICIOUS":
                    suspicious_count += 1

                ref_pid, ref_qid, _ = best_ref
                if (ref_pid, ref_qid) in seen_pairs:
                    continue
                seen_pairs.add((ref_pid, ref_qid))
                attributed_centre = embedded_centres[0] if len(embedded_centres) == 1 else None
                variant = wm_store.get_variant(ref_pid, attributed_centre) if attributed_centre else None
                matches.append(
                    LeakMatchItem(
                        paper_id=ref_pid,
                        question_id=ref_qid,
                        centre_id=attributed_centre,
                        candidate_source=(
                            f"Zero-width watermark attribution: {attributed_centre}"
                            if attributed_centre
                            else (
                                payload.source_label
                                or "Question-stem similarity match (requires human review)"
                            )
                        ),
                        confidence_score=round(min(0.99, best_score) if not attributed_centre else 0.99, 4),
                        similarity_score=round(best_score, 4),
                        matched_fingerprint=variant.variant_sha256 if variant else None,
                        classification=classification,  # type: ignore[arg-type]
                    )
                )

    # 3. If a zero-width watermark was embedded without a text hit, still report forensic trace
    if embedded_centres and not matches:
        exact_count += 1
        matches.append(
            LeakMatchItem(
                paper_id=payload.exam_id,
                question_id=None,
                centre_id=embedded_centres[0],
                candidate_source=f"Zero-width Unicode watermark detected ({', '.join(embedded_centres)})",
                confidence_score=0.95,
                similarity_score=0.0,
                matched_fingerprint=None,
                classification="EXACT_MATCH",
            )
        )

    leak_detected = len(matches) > 0
    max_conf = max((m.confidence_score for m in matches), default=0.0)
    if leak_detected and max_conf >= 0.9:
        inv_status = "confirmed_leak"
    elif leak_detected:
        inv_status = "inconclusive"
    else:
        inv_status = "completed"

    overall_risk = compute_overall_risk(
        exact_count=exact_count,
        paraphrased_count=paraphrased_count,
        suspicious_count=suspicious_count,
        total_reference=max(reference_count, 1),
    )
    recommendations = build_recommendations(overall_risk)
    detection_mode = "token_cosine" if payload.suspected_text else "fingerprint_only"

    report_payload = LeakTraceReportResponse(
        scan_id=scan_id,
        exam_id=payload.exam_id,
        document_name=payload.document_name,
        investigation_status=inv_status,  # type: ignore[arg-type]
        leak_detected=leak_detected,
        overall_risk=overall_risk,  # type: ignore[arg-type]
        detection_mode=detection_mode,  # type: ignore[arg-type]
        recommendations=recommendations,
        matches=matches,
    )
    registry.save_scan_report(
        {
            **report_payload.model_dump(mode="json"),
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "scanned_by_uid": actor_uid,
        }
    )

    get_security_audit_logger().log_event(
        actor_uid=actor_uid,
        actor_role=actor_role,
        action="AI_LEAK_SCAN_EXECUTED",
        resource_id=f"{scan_id}:{payload.exam_id}",
        outcome=f"{inv_status}:risk={overall_risk}:matches={len(matches)}",
    )

    return report_payload
