from __future__ import annotations

import hashlib
import json
import random
from collections import Counter, defaultdict
from datetime import datetime, timezone

from app.modules.paper_engine.schemas import (
    AnswerKeyRecord,
    PaperQuestionRecord,
    QuestionBankEntry,
    StoredGeneratedPaper,
)
from app.modules.paper_engine.validator import (
    VALID_DIFFICULTIES,
    normalize_question_text,
    validate_paper_structure,
    validate_question_entry,
)


class InsufficientValidQuestionsError(ValueError):
    """Raised when the source bank cannot satisfy strict paper-generation constraints."""


def generate_constrained_paper(
    question_pool: list[QuestionBankEntry],
    *,
    paper_id: str,
    exam_id: str,
    subject_code: str,
    expected_topics: int = 10,
    per_topic: int = 9,
    per_difficulty: int = 3,
    max_per_setter: int = 6,
    allowed_topics: list[str] | None = None,
    allowed_setters: list[str] | None = None,
    max_attempts: int = 5000,
    seed: int | None = None,
    created_by_uid: str = "system",
    assigned_centre_ids: list[str] | None = None,
    released: bool = False,
) -> tuple[StoredGeneratedPaper, list[AnswerKeyRecord]]:
    """
    Generate a strictly validated MCQ paper (90 Qs = 10 topics x 9 = 3 Easy/Medium/Hard,
    max 6 per setter, unique IDs and unique stems) without fabricating questions or answers.
    """
    rng = random.Random(seed)
    allowed_topic_set = set(allowed_topics) if allowed_topics else None
    allowed_setter_set = set(allowed_setters) if allowed_setters else None

    seen_ids: set[str] = set()
    seen_texts: set[str] = set()
    valid_pool: list[QuestionBankEntry] = []

    for entry in question_pool:
        ok, _ = validate_question_entry(entry)
        if not ok:
            continue
        if entry.difficulty not in VALID_DIFFICULTIES:
            continue
        if not entry.setter_id or not entry.setter_id.strip():
            continue
        if allowed_topic_set is not None and entry.topic not in allowed_topic_set:
            continue
        if allowed_setter_set is not None and entry.setter_id not in allowed_setter_set:
            continue

        norm = normalize_question_text(entry.question)
        if entry.question_id in seen_ids or norm in seen_texts:
            continue

        seen_ids.add(entry.question_id)
        seen_texts.add(norm)
        valid_pool.append(entry)

    buckets: dict[tuple[str, str], list[QuestionBankEntry]] = defaultdict(list)
    for item in valid_pool:
        buckets[(item.topic, str(item.difficulty))].append(item)

    topics = sorted({item.topic for item in valid_pool})
    if len(topics) < expected_topics:
        raise InsufficientValidQuestionsError(
            f"Need at least {expected_topics} topics with valid questions (found {len(topics)})."
        )

    eligible_topics = [
        t
        for t in topics
        if all(len(buckets[(t, d)]) >= per_difficulty for d in VALID_DIFFICULTIES)
    ]
    if len(eligible_topics) < expected_topics:
        raise InsufficientValidQuestionsError(
            f"Only {len(eligible_topics)} topics satisfy >= {per_difficulty} valid questions per "
            f"difficulty (need {expected_topics})."
        )

    chosen_topics = eligible_topics[:expected_topics]
    total_questions = expected_topics * per_topic

    distinct_setters = {
        item.setter_id
        for t in chosen_topics
        for d in VALID_DIFFICULTIES
        for item in buckets[(t, d)]
        if item.setter_id
    }
    if len(distinct_setters) * max_per_setter < total_questions:
        raise InsufficientValidQuestionsError(
            f"Insufficient setters ({len(distinct_setters)}) to pick {total_questions} questions "
            f"with max {max_per_setter} per setter."
        )

    bucket_keys = [(t, d) for t in chosen_topics for d in VALID_DIFFICULTIES]
    selected_entries: list[QuestionBankEntry] | None = None
    attempts_limit = min(max_attempts, 250)
    for _ in range(attempts_limit):
        shuffled_keys = list(bucket_keys)
        rng.shuffle(shuffled_keys)
        candidate: list[QuestionBankEntry] = []
        setter_counts: Counter[str] = Counter()
        failed_budget = False

        for t, d in shuffled_keys:
            pool_items = list(buckets[(t, d)])
            rng.shuffle(pool_items)
            # Prefer setters strictly under max_per_setter with lowest current allocation
            eligible = [
                q
                for q in pool_items
                if q.setter_id and setter_counts[q.setter_id] < max_per_setter
            ]
            if len(eligible) < per_difficulty:
                failed_budget = True
                break
            eligible.sort(key=lambda q: setter_counts[q.setter_id or ""])
            chosen = eligible[:per_difficulty]
            candidate.extend(chosen)
            for q in chosen:
                if q.setter_id:
                    setter_counts[q.setter_id] += 1

        if not failed_budget and setter_counts and max(setter_counts.values()) <= max_per_setter:
            rng.shuffle(candidate)
            selected_entries = candidate
            break

    if selected_entries is None:
        raise InsufficientValidQuestionsError(
            f"Could not satisfy max {max_per_setter} questions per setter within {max_attempts} attempts."
        )

    student_questions: list[PaperQuestionRecord] = []
    answer_keys: list[AnswerKeyRecord] = []
    for idx, item in enumerate(selected_entries, start=1):
        student_questions.append(
            PaperQuestionRecord(
                question_number=idx,
                question_id=item.question_id,
                subject=item.subject,
                topic=item.topic,
                question=item.question,
                option_A=item.option_A,
                option_B=item.option_B,
                option_C=item.option_C,
                option_D=item.option_D,
                difficulty=item.difficulty,
                setter_id=item.setter_id,
            )
        )
        answer_keys.append(
            AnswerKeyRecord(
                question_id=item.question_id,
                correct_option=item.correct_option,
                explanation=item.explanation,
            )
        )

    validation = validate_paper_structure(
        student_questions,
        answer_keys,
        source_id=paper_id,
        expected_total=total_questions,
        expected_topics=expected_topics,
        expected_per_topic=per_topic,
        expected_per_difficulty=per_difficulty,
        max_per_setter=max_per_setter,
        require_difficulty=True,
        require_setter=True,
        reject_duplicate_texts=True,
    )
    if not validation.valid:
        raise InsufficientValidQuestionsError("Generated paper failed structural validation")

    canonical_json = json.dumps(
        [q.model_dump() for q in student_questions],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    paper_sha256 = hashlib.sha256(canonical_json).hexdigest()

    topic_dist = dict(Counter(q.topic for q in student_questions))
    setter_dist = dict(Counter(q.setter_id for q in student_questions if q.setter_id))
    diff_dist = dict(Counter(q.difficulty for q in student_questions if q.difficulty))

    stored = StoredGeneratedPaper(
        paper_id=paper_id,
        exam_id=exam_id,
        subject_code=subject_code,
        version=1,
        status="validated",
        created_at_utc=datetime.now(timezone.utc),
        paper_sha256=paper_sha256,
        questions=student_questions,
        topic_distribution=topic_dist,
        setter_distribution=setter_dist,
        difficulty_distribution=diff_dist,
        validation=validation,
        created_by_uid=created_by_uid,
        assigned_centre_ids=list(assigned_centre_ids or []),
        released=released,
    )
    return stored, answer_keys
