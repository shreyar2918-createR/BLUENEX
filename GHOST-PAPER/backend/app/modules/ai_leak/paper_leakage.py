"""Generated-paper vs source-question-bank leakage analysis engine."""

from __future__ import annotations

import re
import secrets
from collections import defaultdict
from datetime import datetime, timezone

from app.contracts.ai_leak_contracts import (
    BankReferenceQuestionInput,
    PaperLeakageAnalysisResponse,
    PaperLeakageAnalyzeRequest,
    QuestionLeakEvidenceItem,
    TopicLeakageBreakdown,
)
from app.core.roles import UserRole
from app.modules.ai_leak.detector import cosine_token_similarity, normalize_for_matching
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.security.audit_logger import get_security_audit_logger

_WORD_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    {
        "the",
        "is",
        "in",
        "of",
        "to",
        "a",
        "an",
        "and",
        "or",
        "for",
        "on",
        "across",
        "with",
        "by",
        "using",
        "which",
        "what",
        "how",
        "following",
    }
)


def _content_tokens(text: str) -> list[str]:
    norm = normalize_for_matching(text)
    words = _WORD_RE.findall(norm)
    filtered = [w for w in words if w not in _STOPWORDS and len(w) > 1]
    return filtered or words


def _content_cosine(tokens_a: list[str], tokens_b: list[str]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    from collections import Counter
    import math

    va = Counter(tokens_a)
    vb = Counter(tokens_b)
    shared = set(va.keys()) & set(vb.keys())
    dot = sum(va[t] * vb[t] for t in shared)
    mag_a = math.sqrt(sum(v * v for v in va.values()))
    mag_b = math.sqrt(sum(v * v for v in vb.values()))
    return min(1.0, max(0.0, dot / (mag_a * mag_b))) if mag_a and mag_b else 0.0


def _word_bigrams(tokens: list[str]) -> set[tuple[str, str]]:
    if len(tokens) < 2:
        return {(tokens[0], "")} if tokens else set()
    return {(tokens[i], tokens[i + 1]) for i in range(len(tokens) - 1)}


def _jaccard_bigram_similarity(tokens_a: list[str], tokens_b: list[str]) -> float:
    bg_a = _word_bigrams(tokens_a)
    bg_b = _word_bigrams(tokens_b)
    if not bg_a or not bg_b:
        return 0.0
    inter = len(bg_a & bg_b)
    union = len(bg_a | bg_b)
    return min(1.0, inter / union) if union else 0.0


def format_paper_analysis_markdown(analysis: dict[str, object]) -> str:
    """Render downloadable Markdown report for generated-paper vs bank leakage analysis."""
    lines = [
        f"# CIPHERVAULT — Question Paper Leakage Analysis (`{analysis['analysis_id']}`)",
        "",
        f"- **Exam ID:** `{analysis['exam_id']}`",
        f"- **Paper ID:** `{analysis['paper_id']}`",
        f"- **Generated At (UTC):** {analysis.get('generated_at_utc', '')}",
        f"- **Generated Paper Questions (Denominator):** {analysis['total_paper_questions']}",
        f"- **Reference Question Bank Size:** {analysis['total_bank_questions']}",
        f"- **Overall Textual Overlap (Exact + Near-Duplicate):** {analysis['overall_overlap_percentage']}%",
        f"- **Exact Matches:** {analysis['exact_match_count']} ({analysis['exact_match_percentage']}%)",
        f"- **Near-Duplicate Matches:** {analysis['near_duplicate_count']} ({analysis['near_duplicate_percentage']}%)",
        f"- **Conceptual / Semantic Similarity Only:** {analysis['semantic_similarity_count']} ({analysis['semantic_similarity_percentage']}%)",
        f"- **Detection Mode:** `{analysis.get('detection_mode')}`",
        "",
        f"> **Methodology & Disclaimer:** {analysis.get('evaluation_disclaimer', '')}",
        "",
        "## Topic-Wise Overlap Breakdown",
        "| Topic | Questions | Exact | Near-Duplicate | Semantic Only | Overlap % |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for tb in analysis.get("topic_breakdown") or []:
        if isinstance(tb, dict):
            lines.append(
                f"| {tb['topic']} | {tb['paper_questions_count']} | {tb['exact_count']} | "
                f"{tb['near_duplicate_count']} | {tb['semantic_count']} | {tb['overlap_percentage']}% |"
            )

    lines.extend(["", "## Question-Wise Evidence"])
    for ev in analysis.get("question_evidence") or []:
        if isinstance(ev, dict) and ev.get("match_category") != "no_match":
            lines.append(
                f"- **Q{ev['question_number']} (`{ev['question_id']}`, {ev['topic']}):** "
                f"**{ev['match_category']}** — cosine `{ev['similarity_score']}`, n-gram `{ev['ngram_overlap_score']}` | "
                f"Source `{ev.get('matched_source_set_id')}:{ev.get('matched_source_question_id')}` — {ev['evidence_note']}"
            )
    return "\n".join(lines) + "\n"


def analyze_paper_against_bank(
    payload: PaperLeakageAnalyzeRequest,
    *,
    actor_uid: str,
    actor_role: UserRole,
) -> PaperLeakageAnalysisResponse:
    """Compare all questions of a generated/archive paper against a question bank safely."""
    repo = get_paper_repository()

    # 1. Resolve target paper questions (never includes answer keys or explanations)
    paper_items: list[BankReferenceQuestionInput] = []
    if payload.paper_questions:
        paper_items = list(payload.paper_questions)
    else:
        stored = repo.get_generated_paper(payload.paper_id)
        if stored is not None:
            paper_items = [
                BankReferenceQuestionInput(
                    question_id=q.question_id,
                    set_id=stored.paper_id,
                    topic=q.topic,
                    question=q.question,
                )
                for q in stored.questions
            ]
        else:
            archive_set = repo.get_archive_set(payload.paper_id)
            if archive_set is None:
                raise KeyError(f"Paper '{payload.paper_id}' not found in generated repository or archive.")
            paper_items = [
                BankReferenceQuestionInput(
                    question_id=q.question_id,
                    set_id=archive_set.set_id,
                    topic=q.topic,
                    question=q.question,
                )
                for q in archive_set.questions
            ]

    # 2. Resolve source question bank (excluding identical set_id when inspecting archive sets alone)
    bank_items: list[BankReferenceQuestionInput] = []
    if payload.bank_questions:
        bank_items = list(payload.bank_questions)
    else:
        allowed_sets = set(payload.reference_set_ids) if payload.reference_set_ids else None
        for set_id, loaded in repo.get_archive_sets().items():
            if allowed_sets is not None and set_id not in allowed_sets:
                continue
            if not payload.paper_questions and set_id == payload.paper_id:
                continue
            for q in loaded.questions:
                bank_items.append(
                    BankReferenceQuestionInput(
                        question_id=q.question_id,
                        set_id=set_id,
                        topic=q.topic,
                        question=q.question,
                    )
                )

    if not paper_items:
        raise ValueError("Target paper contains zero questions to analyze.")
    if not bank_items:
        raise ValueError("Source question bank contains zero reference questions to compare against.")

    # 3. Build inverted index + exact-hash index to scale smoothly across large banks (e.g. 30,000 Qs)
    exact_map: dict[str, int] = {}
    token_index: dict[str, list[int]] = defaultdict(list)
    bank_tokens: list[list[str]] = []
    bank_norms: list[str] = []

    for b_idx, item in enumerate(bank_items):
        norm = normalize_for_matching(item.question)
        bank_norms.append(norm)
        if norm not in exact_map:
            exact_map[norm] = b_idx
        toks = _content_tokens(item.question)
        bank_tokens.append(toks)
        for tok in set(toks):
            token_index[tok].append(b_idx)

    th = payload.thresholds
    evidence_list: list[QuestionLeakEvidenceItem] = []
    topic_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "exact": 0, "near": 0, "semantic": 0}
    )

    exact_total = 0
    near_total = 0
    semantic_total = 0
    no_match_total = 0

    for q_idx, pq in enumerate(paper_items, start=1):
        p_norm = normalize_for_matching(pq.question)
        p_toks = _content_tokens(pq.question)

        best_b_idx: int | None = None
        best_cos = 0.0
        best_ngram = 0.0

        if p_norm in exact_map:
            best_b_idx = exact_map[p_norm]
            best_cos = 1.0
            best_ngram = 1.0
        else:
            candidate_counts: dict[int, int] = defaultdict(int)
            for tok in set(p_toks):
                for b_idx in token_index.get(tok, ()):
                    candidate_counts[b_idx] += 1
            # Inspect top shared-token candidates cleanly
            top_candidates = sorted(
                candidate_counts.items(),
                key=lambda kv: kv[1],
                reverse=True,
            )[:40]
            for b_idx, _ in top_candidates:
                raw_cos = cosine_token_similarity(pq.question, bank_items[b_idx].question)
                content_cos = _content_cosine(p_toks, bank_tokens[b_idx])
                cos = max(raw_cos, content_cos)
                ngram = _jaccard_bigram_similarity(p_toks, bank_tokens[b_idx])
                combined = (cos * 0.65) + (ngram * 0.35)
                best_combined = (best_cos * 0.65) + (best_ngram * 0.35)
                if combined > best_combined:
                    best_b_idx = b_idx
                    best_cos = cos
                    best_ngram = ngram

        topic_stats[pq.topic]["total"] += 1
        matched_ref = bank_items[best_b_idx] if best_b_idx is not None else None

        if best_b_idx is not None and (
            p_norm == bank_norms[best_b_idx]
            or (best_cos >= th.exact_threshold and best_ngram >= 0.85)
        ):
            category = "exact_match"
            exact_total += 1
            topic_stats[pq.topic]["exact"] += 1
            note = "Exact normalized question stem match found in source bank."
        elif best_b_idx is not None and (
            best_ngram >= 0.45 or (best_cos >= th.near_duplicate_threshold and best_ngram >= 0.30)
        ):
            category = "near_duplicate"
            near_total += 1
            topic_stats[pq.topic]["near"] += 1
            note = "Significant textual phrase/n-gram overlap suggests near-duplicate phrasing."
        elif best_b_idx is not None and best_cos >= th.semantic_threshold:
            category = "semantic_similarity"
            semantic_total += 1
            topic_stats[pq.topic]["semantic"] += 1
            note = (
                "Conceptual / vocabulary similarity only (low phrase overlap); NOT standalone proof of leakage."
            )
        else:
            category = "no_match"
            no_match_total += 1
            note = "Below similarity thresholds."

        evidence_list.append(
            QuestionLeakEvidenceItem(
                question_id=pq.question_id,
                question_number=q_idx,
                topic=pq.topic,
                question_stem=pq.question,
                match_category=category,  # type: ignore[arg-type]
                similarity_score=round(best_cos, 4),
                ngram_overlap_score=round(best_ngram, 4),
                matched_source_set_id=matched_ref.set_id if matched_ref and category != "no_match" else None,
                matched_source_question_id=matched_ref.question_id if matched_ref and category != "no_match" else None,
                matched_source_stem=matched_ref.question if matched_ref and category != "no_match" else None,
                evidence_note=note,
            )
        )

    total_p = len(paper_items)
    exact_pct = round((exact_total / total_p) * 100.0, 2)
    near_pct = round((near_total / total_p) * 100.0, 2)
    sem_pct = round((semantic_total / total_p) * 100.0, 2)
    overall_pct = round(((exact_total + near_total) / total_p) * 100.0, 2)

    breakdown = [
        TopicLeakageBreakdown(
            topic=t_name,
            paper_questions_count=st["total"],
            exact_count=st["exact"],
            near_duplicate_count=st["near"],
            semantic_count=st["semantic"],
            overlap_percentage=round(((st["exact"] + st["near"]) / st["total"]) * 100.0, 2),
        )
        for t_name, st in topic_stats.items()
    ]

    analysis_id = f"LKA-{secrets.token_hex(5).upper()}"
    response = PaperLeakageAnalysisResponse(
        analysis_id=analysis_id,
        exam_id=payload.exam_id,
        paper_id=payload.paper_id,
        total_paper_questions=total_p,
        total_bank_questions=len(bank_items),
        exact_match_count=exact_total,
        near_duplicate_count=near_total,
        semantic_similarity_count=semantic_total,
        no_match_count=no_match_total,
        exact_match_percentage=exact_pct,
        near_duplicate_percentage=near_pct,
        semantic_similarity_percentage=sem_pct,
        overall_overlap_percentage=overall_pct,
        denominator_definition=(
            f"All percentages use generated paper size (N={total_p} questions) as denominator. "
            "Overall overlap counts Exact + Near-Duplicate textual overlaps only; conceptual-only similarity is reported separately."
        ),
        thresholds_used=th,
        detection_mode="token_cosine_plus_bigram_jaccard",
        evaluation_disclaimer=(
            "Automated similarity metrics are investigative aids only: conceptual vocabulary overlap does not prove "
            "examination leakage, and no 100% detection accuracy is claimed without a labelled evaluation dataset."
        ),
        topic_breakdown=breakdown,
        question_evidence=evidence_list,
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
    )

    get_fingerprint_registry().save_paper_analysis(response.model_dump(mode="json"))
    get_security_audit_logger().log_event(
        actor_uid=actor_uid,
        actor_role=actor_role,
        action="PAPER_LEAKAGE_ANALYSIS_EXECUTED",
        resource_id=f"{analysis_id}:{payload.paper_id}",
        outcome=f"overlap={overall_pct}%:exact={exact_total}:near={near_total}:sem={semantic_total}",
    )
    return response
