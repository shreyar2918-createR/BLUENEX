from __future__ import annotations

import re
from collections import Counter

from app.modules.paper_engine.schemas import (
    AnswerKeyRecord,
    PaperQuestionRecord,
    PaperValidationReport,
    QuestionBankEntry,
    ValidationCheckItem,
)

VALID_ANSWER_OPTIONS = frozenset({"A", "B", "C", "D"})
VALID_DIFFICULTIES = ("Easy", "Medium", "Hard")


def normalize_question_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def validate_mcq_options(options: list[str]) -> tuple[bool, str | None]:
    if len(options) != 4:
        return False, "Expected exactly 4 MCQ options"
    cleaned = [opt.strip().lower() for opt in options]
    if any(not opt for opt in cleaned):
        return False, "One or more MCQ options are empty"
    if len(set(cleaned)) != 4:
        return False, "Duplicate MCQ options detected"
    return True, None


def validate_question_entry(entry: QuestionBankEntry) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not entry.question_id.strip():
        reasons.append("Missing question_id")
    if not entry.topic.strip():
        reasons.append("Missing topic")
    if not entry.question.strip():
        reasons.append("Empty question stem")

    options_ok, opt_err = validate_mcq_options(
        [entry.option_A, entry.option_B, entry.option_C, entry.option_D]
    )
    if not options_ok and opt_err:
        reasons.append(opt_err)

    if entry.correct_option not in VALID_ANSWER_OPTIONS:
        reasons.append(f"Invalid correct_option '{entry.correct_option}'")

    return len(reasons) == 0, reasons


def validate_paper_structure(
    questions: list[PaperQuestionRecord],
    answer_keys: list[AnswerKeyRecord],
    source_id: str,
    *,
    expected_total: int = 90,
    expected_topics: int = 10,
    expected_per_topic: int = 9,
    expected_per_difficulty: int = 3,
    max_per_setter: int = 6,
    require_difficulty: bool = True,
    require_setter: bool = True,
    reject_duplicate_texts: bool = True,
) -> PaperValidationReport:
    total = len(questions)
    qids = [q.question_id.strip() for q in questions]
    unique_qids = len(set(qids))
    dup_qids = total - unique_qids

    norm_texts = [normalize_question_text(q.question) for q in questions]
    unique_texts = len(set(norm_texts))
    dup_texts = total - unique_texts

    topic_counts = dict(Counter(q.topic.strip() for q in questions))

    invalid_options_count = 0
    for q in questions:
        ok, _ = validate_mcq_options([q.option_A, q.option_B, q.option_C, q.option_D])
        if not ok:
            invalid_options_count += 1

    key_map = {k.question_id.strip(): k for k in answer_keys}
    missing_or_invalid_answers_count = 0
    for qid in qids:
        k = key_map.get(qid)
        if k is None or k.correct_option not in VALID_ANSWER_OPTIONS:
            missing_or_invalid_answers_count += 1
    if len(answer_keys) != total:
        missing_or_invalid_answers_count = max(
            missing_or_invalid_answers_count, abs(total - len(answer_keys))
        )

    difficulty_present = total > 0 and all(q.difficulty in VALID_DIFFICULTIES for q in questions)
    setter_present = total > 0 and all(bool(q.setter_id and q.setter_id.strip()) for q in questions)

    checks: list[ValidationCheckItem] = [
        ValidationCheckItem(
            name=f"Exactly {expected_total} questions",
            passed=total == expected_total,
            detail=f"Found {total} questions",
        ),
        ValidationCheckItem(
            name=f"{expected_total} unique question IDs",
            passed=total == expected_total and dup_qids == 0,
            detail=f"{unique_qids} unique IDs ({dup_qids} duplicates)",
        ),
        ValidationCheckItem(
            name="No duplicate question texts",
            passed=(dup_texts == 0) if reject_duplicate_texts else True,
            detail=f"{unique_texts} unique question stems ({dup_texts} duplicates)",
        ),
        ValidationCheckItem(
            name=f"{expected_topics} topics with {expected_per_topic} questions each",
            passed=(
                len(topic_counts) == expected_topics
                and all(count == expected_per_topic for count in topic_counts.values())
            ),
            detail=f"{len(topic_counts)} topics observed",
        ),
        ValidationCheckItem(
            name="All 4 MCQ options present and distinct",
            passed=invalid_options_count == 0,
            detail=f"{invalid_options_count} questions with invalid or duplicate options",
        ),
        ValidationCheckItem(
            name="All answer keys present and valid (A/B/C/D)",
            passed=missing_or_invalid_answers_count == 0,
            detail=f"{missing_or_invalid_answers_count} missing or invalid answers",
        ),
    ]

    if difficulty_present:
        diff_ok = all(
            Counter(q.difficulty for q in questions if q.topic.strip() == t).get(d, 0)
            == expected_per_difficulty
            for t in topic_counts
            for d in VALID_DIFFICULTIES
        )
        checks.append(
            ValidationCheckItem(
                name=f"{expected_per_difficulty} Easy / Medium / Hard per topic",
                passed=diff_ok,
                detail="Difficulty balance verified per topic"
                if diff_ok
                else "Difficulty counts per topic do not match 3/3/3",
            )
        )
    elif require_difficulty:
        checks.append(
            ValidationCheckItem(
                name=f"{expected_per_difficulty} Easy / Medium / Hard per topic",
                passed=False,
                detail="Difficulty metadata absent in source records",
            )
        )

    if setter_present:
        setter_counts = Counter(q.setter_id.strip() for q in questions if q.setter_id)
        max_seen = max(setter_counts.values()) if setter_counts else 0
        checks.append(
            ValidationCheckItem(
                name=f"Maximum {max_per_setter} questions per setter",
                passed=max_seen <= max_per_setter,
                detail=f"Max {max_seen} questions from a single setter",
            )
        )
    elif require_setter:
        checks.append(
            ValidationCheckItem(
                name=f"Maximum {max_per_setter} questions per setter",
                passed=False,
                detail="Setter metadata absent in source records",
            )
        )

    all_passed = all(c.passed for c in checks)
    return PaperValidationReport(
        source_id=source_id,
        valid=all_passed,
        total_questions=total,
        unique_question_ids=unique_qids,
        unique_question_texts=unique_texts,
        duplicate_question_ids=dup_qids,
        duplicate_question_texts=dup_texts,
        invalid_options_count=invalid_options_count,
        missing_or_invalid_answers_count=missing_or_invalid_answers_count,
        topic_counts=topic_counts,
        difficulty_metadata_present=difficulty_present,
        setter_metadata_present=setter_present,
        checks=checks,
    )
