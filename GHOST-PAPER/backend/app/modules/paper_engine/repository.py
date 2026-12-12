from __future__ import annotations

from threading import Lock

from app.core.database import get_db
from app.modules.paper_engine.dataset_loader import load_all_archive_sets
from app.modules.paper_engine.schemas import (
    AnswerKeyRecord,
    ArchiveSetMetadata,
    LoadedPaperSet,
    StoredGeneratedPaper,
)


class PaperEngineRepository:
    """Thread-safe store keeping student papers strictly separated from confidential answer keys."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._archive_sets: dict[str, LoadedPaperSet] | None = None
        self._generated_papers: dict[str, StoredGeneratedPaper] = {}
        self._answer_keys: dict[str, list[AnswerKeyRecord]] = {}

    def get_archive_sets(self) -> dict[str, LoadedPaperSet]:
        with self._lock:
            if self._archive_sets is None:
                self._archive_sets = load_all_archive_sets()
            return self._archive_sets

    def list_archive_metadata(self) -> list[ArchiveSetMetadata]:
        sets = self.get_archive_sets()
        return [s.metadata for s in sets.values()]

    def get_archive_set(self, set_id: str) -> LoadedPaperSet | None:
        return self.get_archive_sets().get(set_id)

    def save_generated_paper(
        self,
        paper: StoredGeneratedPaper,
        answer_keys: list[AnswerKeyRecord],
    ) -> None:
        with self._lock:
            self._generated_papers[paper.paper_id] = paper
            self._answer_keys[paper.paper_id] = list(answer_keys)
        db = get_db()
        db.save_item("generated_papers", paper.paper_id, paper.model_dump(mode="json"))
        db.save_item(
            "answer_keys",
            paper.paper_id,
            [k.model_dump(mode="json") for k in answer_keys],
            encrypt_at_rest=True,
        )

    def reload_from_db(self) -> None:
        db = get_db()
        paper_rows = db.load_namespace("generated_papers")
        key_rows = db.load_namespace("answer_keys")
        with self._lock:
            self._generated_papers.clear()
            self._answer_keys.clear()
            for pid, p_data in paper_rows:
                self._generated_papers[pid] = StoredGeneratedPaper.model_validate(p_data)
            for pid, k_list in key_rows:
                self._answer_keys[pid] = [AnswerKeyRecord.model_validate(k) for k in k_list]

    def get_generated_paper(self, paper_id: str) -> StoredGeneratedPaper | None:
        with self._lock:
            return self._generated_papers.get(paper_id)

    def list_generated_papers(self) -> list[StoredGeneratedPaper]:
        with self._lock:
            return list(self._generated_papers.values())

    def get_answer_keys(self, paper_id: str) -> list[AnswerKeyRecord] | None:
        with self._lock:
            keys = self._answer_keys.get(paper_id)
            return list(keys) if keys is not None else None

    def set_release_assignment(
        self,
        paper_id: str,
        *,
        released: bool,
        assigned_centre_ids: list[str],
    ) -> StoredGeneratedPaper | None:
        with self._lock:
            paper = self._generated_papers.get(paper_id)
            if paper is None:
                return None
            updated = paper.model_copy(
                update={
                    "released": released,
                    "assigned_centre_ids": list(assigned_centre_ids),
                }
            )
            self._generated_papers[paper_id] = updated
        get_db().save_item("generated_papers", paper_id, updated.model_dump(mode="json"))
        return updated

    def reset_for_tests(self) -> None:
        with self._lock:
            self._generated_papers.clear()
            self._answer_keys.clear()
        db = get_db()
        db.clear_namespace("generated_papers")
        db.clear_namespace("answer_keys")


_repository = PaperEngineRepository()


def get_paper_repository() -> PaperEngineRepository:
    return _repository
