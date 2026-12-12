"""Modular ML question paper engine extracted from Member 4's notebook and 33-set archive."""

from app.modules.paper_engine.dataset_loader import (
    ORIGINAL_SET_NUMBER,
    extract_deduplicated_entries,
    load_all_archive_sets,
    resolve_archive_path,
)
from app.modules.paper_engine.generator import (
    InsufficientValidQuestionsError,
    generate_constrained_paper,
)
from app.modules.paper_engine.model_loader import (
    DEFAULT_HF_MODEL_NAME,
    T5ModelLoader,
    format_t5_prompt,
    get_model_loader,
)
from app.modules.paper_engine.repository import PaperEngineRepository, get_paper_repository
from app.modules.paper_engine.validator import (
    validate_mcq_options,
    validate_paper_structure,
    validate_question_entry,
)

__all__ = [
    "DEFAULT_HF_MODEL_NAME",
    "InsufficientValidQuestionsError",
    "ORIGINAL_SET_NUMBER",
    "PaperEngineRepository",
    "T5ModelLoader",
    "extract_deduplicated_entries",
    "format_t5_prompt",
    "generate_constrained_paper",
    "get_model_loader",
    "get_paper_repository",
    "load_all_archive_sets",
    "resolve_archive_path",
    "validate_mcq_options",
    "validate_paper_structure",
    "validate_question_entry",
]
