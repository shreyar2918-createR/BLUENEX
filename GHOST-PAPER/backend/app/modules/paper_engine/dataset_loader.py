from __future__ import annotations

import csv
import hashlib
import io
import zipfile
from pathlib import Path

from app.core.config import Settings, get_settings
from app.modules.paper_engine.schemas import (
    AnswerKeyRecord,
    ArchiveSetMetadata,
    LoadedPaperSet,
    PaperQuestionRecord,
    QuestionBankEntry,
)
from app.modules.paper_engine.validator import normalize_question_text, validate_paper_structure

ORIGINAL_SET_NUMBER = 23


def resolve_archive_path(settings: Settings | None = None) -> Path:
    cfg = settings or get_settings()
    if cfg.paper_archive_path and cfg.paper_archive_path.strip():
        return Path(cfg.paper_archive_path)
    # backend/app/modules/paper_engine/dataset_loader.py -> GHOST-PAPER/
    ghost_paper_root = Path(__file__).resolve().parents[4]
    return ghost_paper_root / "GHOST_PAPER_All_33_Sets.zip"


def load_all_archive_sets(archive_path: Path | None = None) -> dict[str, LoadedPaperSet]:
    """Read all 33 sets directly from GHOST_PAPER_All_33_Sets.zip without modifying the archive."""
    path = archive_path or resolve_archive_path()
    if not path.is_file():
        raise FileNotFoundError(f"Paper archive not found at '{path}'")

    loaded: dict[str, LoadedPaperSet] = {}
    with zipfile.ZipFile(path, "r") as zf:
        set_names = sorted({name.split("/")[0] for name in zf.namelist() if "/" in name})
        for set_id in set_names:
            student_member = f"{set_id}/Student_Question_Paper.csv"
            key_member = f"{set_id}/Confidential_Answer_Key.csv"
            if student_member not in zf.namelist() or key_member not in zf.namelist():
                continue

            student_bytes = zf.read(student_member)
            key_bytes = zf.read(key_member)
            student_sha256 = hashlib.sha256(student_bytes).hexdigest()

            student_rows = list(csv.DictReader(io.StringIO(student_bytes.decode("utf-8"))))
            key_rows = list(csv.DictReader(io.StringIO(key_bytes.decode("utf-8"))))

            questions = [
                PaperQuestionRecord(
                    question_number=int(row["question_number"]),
                    question_id=row["question_id"].strip(),
                    subject=row["subject"].strip(),
                    topic=row["topic"].strip(),
                    question=row["question"].strip(),
                    option_A=row["option_A"].strip(),
                    option_B=row["option_B"].strip(),
                    option_C=row["option_C"].strip(),
                    option_D=row["option_D"].strip(),
                )
                for row in student_rows
            ]

            answer_keys = [
                AnswerKeyRecord(
                    question_id=row["question_id"].strip(),
                    correct_option=row["correct_option"].strip(),  # type: ignore[arg-type]
                    explanation=(row.get("explanation") or "").strip(),
                )
                for row in key_rows
            ]

            validation = validate_paper_structure(
                questions,
                answer_keys,
                source_id=set_id,
                require_difficulty=True,
                require_setter=True,
                reject_duplicate_texts=True,
            )

            set_num = int(set_id.split("_")[1]) if "_" in set_id and set_id.split("_")[1].isdigit() else 0
            metadata = ArchiveSetMetadata(
                set_id=set_id,
                set_number=set_num,
                is_original_set=(set_num == ORIGINAL_SET_NUMBER),
                question_count=len(questions),
                answer_key_count=len(answer_keys),
                topics_count=len(validation.topic_counts),
                duplicate_question_texts=validation.duplicate_question_texts,
                student_paper_sha256=student_sha256,
                validation_valid=validation.valid,
            )

            loaded[set_id] = LoadedPaperSet(
                metadata=metadata,
                questions=questions,
                answer_keys=answer_keys,
                validation=validation,
            )

    return loaded


def extract_deduplicated_entries(
    sets: dict[str, LoadedPaperSet],
) -> list[QuestionBankEntry]:
    """Collect unique-ID, unique-stem entries across loaded sets (preserving metadata limits)."""
    seen_ids: set[str] = set()
    seen_texts: set[str] = set()
    entries: list[QuestionBankEntry] = []

    for paper_set in sets.values():
        key_map = {k.question_id: k for k in paper_set.answer_keys}
        for q in paper_set.questions:
            norm = normalize_question_text(q.question)
            if q.question_id in seen_ids or norm in seen_texts:
                continue
            ans = key_map.get(q.question_id)
            if ans is None:
                continue
            seen_ids.add(q.question_id)
            seen_texts.add(norm)
            entries.append(
                QuestionBankEntry(
                    question_id=q.question_id,
                    subject=q.subject,
                    topic=q.topic,
                    question=q.question,
                    option_A=q.option_A,
                    option_B=q.option_B,
                    option_C=q.option_C,
                    option_D=q.option_D,
                    correct_option=ans.correct_option,
                    explanation=ans.explanation,
                    difficulty=q.difficulty,
                    setter_id=q.setter_id,
                )
            )
    return entries
